//! session 租约：限制每个 session 的连接数量，并在 session 结束时断开它的所有连接。

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio_util::sync::CancellationToken;

use crate::auth::{Claims, SESSION_LIFETIME, TokenId};

const MAX_SESSIONS: usize = 4096;
/// 桥接页面最多同时使用 5 条连接；网络中断后，旧连接要过一段时间才会被清理，因此留出余量。
const MAX_ACTIVE_LINKS: usize = 16;
const MAX_ACTIVE_LANES: usize = 128;
const MAX_LANES: usize = 4096;
/// 清理到期 session 的间隔。推迟清理只会让记录多保留一会儿，不影响判断结果。
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    /// 服务器的 session 数量已达上限。
    Full,
    /// session 已结束、流编号已用过，或连接数量已达上限。
    Conflict,
}

struct Lease {
    expires: u32,
    active: usize,
    /// 独立 lane 用过的流编号。
    used: HashSet<u32>,
    deleted: CancellationToken,
}

#[derive(Default)]
struct Table {
    sessions: HashMap<TokenId, Lease>,
    last_sweep: Duration,
}

#[derive(Default)]
pub struct Leases(Mutex<Table>);

impl Leases {
    /// 登记一条承载多个流的连接。
    pub fn open_link(self: &Arc<Self>, session: Claims, now: Duration) -> Result<Guard, Rejection> {
        self.open(session, now, |lease| lease.active < MAX_ACTIVE_LINKS)
    }

    /// 登记一条独立 lane，每个流编号只能使用一次。
    pub fn open_lane(
        self: &Arc<Self>,
        session: Claims,
        sid: u32,
        now: Duration,
    ) -> Result<Guard, Rejection> {
        self.open(session, now, |lease| {
            lease.active < MAX_ACTIVE_LANES
                && lease.used.len() < MAX_LANES
                && lease.used.insert(sid)
        })
    }

    fn open(
        self: &Arc<Self>,
        session: Claims,
        now: Duration,
        admit: impl FnOnce(&mut Lease) -> bool,
    ) -> Result<Guard, Rejection> {
        let sessions = &mut self.lock_and_sweep(now).sessions;
        if sessions.len() >= MAX_SESSIONS && !sessions.contains_key(&session.id) {
            return Err(Rejection::Full);
        }
        let lease = entry(sessions, session);
        if lease.deleted.is_cancelled() || !admit(lease) {
            return Err(Rejection::Conflict);
        }
        lease.active += 1;
        Ok(Guard {
            leases: self.clone(),
            session: session.id,
            deleted: lease.deleted.clone(),
        })
    }

    /// 结束 session，断开它的所有连接，并拒绝之后的新连接。
    pub fn delete(&self, session: Claims, now: Duration) {
        let sessions = &mut self.lock_and_sweep(now).sessions;
        let lease = entry(sessions, session);
        lease.deleted.cancel();
        // 续期过的令牌可能比 `session` 更晚到期，记录要保留到它们全部失效。
        lease.expires = (now + SESSION_LIFETIME).as_secs() as u32 + 1;
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 清理要遍历所有 session，因此只在间隔已到或名额用完时进行。
    fn lock_and_sweep(&self, now: Duration) -> MutexGuard<'_, Table> {
        let mut table = self.lock();
        // 系统时间可能被往回调，因此比较差的绝对值。
        let due = now.abs_diff(table.last_sweep) >= SWEEP_INTERVAL;
        if due || table.sessions.len() >= MAX_SESSIONS {
            table.last_sweep = now;
            table
                .sessions
                .retain(|_, lease| lease.active > 0 || u64::from(lease.expires) > now.as_secs());
        }
        table
    }
}

fn entry(sessions: &mut HashMap<TokenId, Lease>, session: Claims) -> &mut Lease {
    sessions.entry(session.id).or_insert_with(|| Lease {
        expires: session.expires,
        active: 0,
        used: HashSet::new(),
        deleted: CancellationToken::new(),
    })
}

/// 一条活动连接的登记，释放时自动归还名额。
pub struct Guard {
    leases: Arc<Leases>,
    session: TokenId,
    deleted: CancellationToken,
}

impl Guard {
    pub fn session(&self) -> TokenId {
        self.session
    }

    /// 等待所属 session 被删除。
    pub async fn deleted(&self) {
        self.deleted.cancelled().await;
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(lease) = self.leases.lock().sessions.get_mut(&self.session) {
            lease.active -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Duration = Duration::from_secs(100);

    fn session(id: usize, expires: u32) -> Claims {
        let mut bytes = TokenId::default();
        bytes[..8].copy_from_slice(&id.to_be_bytes());
        Claims { id: bytes, expires }
    }

    #[test]
    fn sid_is_single_use() {
        let leases = Arc::new(Leases::default());
        let (a, b) = (session(1, 200), session(2, 200));
        drop(leases.open_lane(a, 1, NOW).ok().unwrap());
        assert_eq!(leases.open_lane(a, 1, NOW).err(), Some(Rejection::Conflict));
        assert!(leases.open_lane(b, 1, NOW).is_ok());
    }

    #[test]
    fn limits_active_connections() {
        let leases = Arc::new(Leases::default());
        let a = session(1, 200);
        let mut lanes: Vec<_> = (1..=MAX_ACTIVE_LANES as u32)
            .map(|sid| leases.open_lane(a, sid, NOW).ok().unwrap())
            .collect();
        let full = Some(Rejection::Conflict);
        assert_eq!(leases.open_lane(a, 1000, NOW).err(), full);
        lanes.pop();
        assert!(leases.open_lane(a, 1000, NOW).is_ok());

        let b = session(2, 200);
        let mut links: Vec<_> = (0..MAX_ACTIVE_LINKS)
            .map(|_| leases.open_link(b, NOW).ok().unwrap())
            .collect();
        assert_eq!(leases.open_link(b, NOW).err(), full);
        links.pop();
        assert!(leases.open_link(b, NOW).is_ok());
    }

    #[test]
    fn limits_sessions_and_sweeps_expired() {
        let leases = Arc::new(Leases::default());
        let (held, new) = (session(0, 200), session(MAX_SESSIONS, 300));
        let guard = leases.open_link(held, NOW).ok().unwrap();
        for i in 1..MAX_SESSIONS {
            drop(leases.open_link(session(i, 200), NOW).ok().unwrap());
        }
        assert_eq!(leases.open_link(new, NOW).err(), Some(Rejection::Full));
        assert!(leases.open_link(held, NOW).is_ok());

        // 到期后清理空闲 session，仍有连接的 session 保留。
        assert!(leases.open_link(new, Duration::from_secs(200)).is_ok());
        assert_eq!(leases.lock().sessions.len(), 2);
        drop(guard);
    }

    #[test]
    fn sweeps_periodically() {
        let leases = Arc::new(Leases::default());
        let open = |id, now| drop(leases.open_link(session(id, 110), now).ok().unwrap());
        let count = || leases.lock().sessions.len();
        open(1, NOW);
        open(2, NOW + SWEEP_INTERVAL - Duration::from_secs(1));
        assert_eq!(count(), 2);
        open(3, NOW + SWEEP_INTERVAL);
        assert_eq!(count(), 1);
        // 时间被往回调之后仍会清理。
        open(4, Duration::from_secs(10));
        assert_eq!(leases.lock().last_sweep, Duration::from_secs(10));
    }

    #[tokio::test]
    async fn delete_covers_renewed_tokens() {
        let leases = Arc::new(Leases::default());
        let link = leases.open_link(session(1, 200), NOW).ok().unwrap();
        leases.delete(session(1, 200), NOW);
        link.deleted().await;
        drop(link);

        // 删除前刚续期的令牌在原令牌到期后仍未失效，必须继续拒绝。
        let expires = (NOW + SESSION_LIFETIME).as_secs() as u32;
        let rejected = leases.open_link(session(1, expires), Duration::from_secs(300));
        assert_eq!(rejected.err(), Some(Rejection::Conflict));
    }
}
