//! session 租约：限制每个 session 的 lane 数量，防止流编号重复使用。

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio_util::sync::CancellationToken;

const MAX_SESSIONS: usize = 4096;
const MAX_ACTIVE_LANES: usize = 128;
const MAX_LANES: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    /// 服务器的 session 数量已达上限。
    Full,
    /// session 已结束、流编号已用过，或 lane 数量已达上限。
    Conflict,
}

struct Lease {
    expires: u32,
    active: usize,
    used: HashSet<u32>,
    deleted: CancellationToken,
}

#[derive(Default)]
pub struct Leases(Mutex<HashMap<String, Lease>>);

impl Leases {
    /// 为已通过校验的 session 令牌登记一条 lane。
    pub fn open(
        self: &Arc<Self>,
        token: &str,
        expires: u32,
        sid: u32,
        now: Duration,
    ) -> Result<LaneGuard, Rejection> {
        let mut leases = self.lock_and_sweep(now);
        if leases.len() >= MAX_SESSIONS && !leases.contains_key(token) {
            return Err(Rejection::Full);
        }
        let lease = entry(&mut leases, token, expires);
        if lease.deleted.is_cancelled()
            || lease.active >= MAX_ACTIVE_LANES
            || lease.used.len() >= MAX_LANES
            || !lease.used.insert(sid)
        {
            return Err(Rejection::Conflict);
        }
        lease.active += 1;
        Ok(LaneGuard {
            leases: self.clone(),
            token: token.to_owned(),
            sid,
            deleted: lease.deleted.clone(),
        })
    }

    /// 结束 session，断开它的所有 lane，并拒绝之后的新 lane。
    pub fn delete(&self, token: &str, expires: u32, now: Duration) {
        entry(&mut self.lock_and_sweep(now), token, expires)
            .deleted
            .cancel();
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Lease>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_and_sweep(&self, now: Duration) -> MutexGuard<'_, HashMap<String, Lease>> {
        let mut leases = self.lock();
        leases.retain(|_, lease| lease.active > 0 || u64::from(lease.expires) > now.as_secs());
        leases
    }
}

fn entry<'a>(leases: &'a mut HashMap<String, Lease>, token: &str, expires: u32) -> &'a mut Lease {
    leases.entry(token.to_owned()).or_insert_with(|| Lease {
        expires,
        active: 0,
        used: HashSet::new(),
        deleted: CancellationToken::new(),
    })
}

/// 一条活动 lane 的登记，释放时自动归还名额。
pub struct LaneGuard {
    leases: Arc<Leases>,
    token: String,
    sid: u32,
    deleted: CancellationToken,
}

impl LaneGuard {
    pub fn sid(&self) -> u32 {
        self.sid
    }

    /// 等待所属 session 被删除。
    pub async fn deleted(&self) {
        self.deleted.cancelled().await;
    }
}

impl Drop for LaneGuard {
    fn drop(&mut self) {
        if let Some(lease) = self.leases.lock().get_mut(&self.token) {
            lease.active -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Duration = Duration::from_secs(100);

    #[test]
    fn sid_is_single_use() {
        let leases = Arc::new(Leases::default());
        drop(leases.open("a", 200, 1, NOW).ok().unwrap());
        assert_eq!(
            leases.open("a", 200, 1, NOW).err(),
            Some(Rejection::Conflict)
        );
        assert!(leases.open("b", 200, 1, NOW).is_ok());
    }

    #[test]
    fn limits_active_lanes() {
        let leases = Arc::new(Leases::default());
        let mut lanes: Vec<_> = (1..=MAX_ACTIVE_LANES as u32)
            .map(|sid| leases.open("a", 200, sid, NOW).ok().unwrap())
            .collect();
        assert_eq!(
            leases.open("a", 200, 1000, NOW).err(),
            Some(Rejection::Conflict)
        );
        lanes.pop();
        assert!(leases.open("a", 200, 1000, NOW).is_ok());
    }

    #[test]
    fn limits_sessions_and_sweeps_expired() {
        let leases = Arc::new(Leases::default());
        let held = leases.open("held", 200, 1, NOW).ok().unwrap();
        for i in 1..MAX_SESSIONS {
            drop(leases.open(&i.to_string(), 200, 1, NOW).ok().unwrap());
        }
        assert_eq!(leases.open("new", 300, 1, NOW).err(), Some(Rejection::Full));
        assert!(leases.open("held", 200, 2, NOW).is_ok());

        // 到期后清理空闲 session，仍有 lane 的 session 保留。
        assert!(leases.open("new", 300, 1, Duration::from_secs(200)).is_ok());
        assert_eq!(leases.lock().len(), 2);
        drop(held);
    }

    #[tokio::test]
    async fn delete_cancels_lanes() {
        let leases = Arc::new(Leases::default());
        let lane = leases.open("a", 200, 1, NOW).ok().unwrap();
        leases.delete("a", 200, NOW);
        lane.deleted().await;
        assert_eq!(
            leases.open("a", 200, 2, NOW).err(),
            Some(Rejection::Conflict)
        );
    }
}
