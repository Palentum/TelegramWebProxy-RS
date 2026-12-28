//! Telegram Web 代理：把客户端的 MTProto 混淆流量经浏览器页面和 WebSocket
//! 转发到 Telegram 的 `kwsN.web.telegram.org` 网关。

pub mod auth;
pub mod config;
pub mod fallback;
pub mod frame;
pub mod http;
pub mod lease;
pub mod link;
pub mod mtproto;
pub mod page;
pub mod server;
pub mod session;
pub mod upstream;

use std::ops::RangeInclusive;

/// 填充密码学安全的随机字节。系统随机源不可用时无法安全运行，直接 panic。
pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("系统随机源不可用");
    bytes
}

/// 在闭区间内均匀取一个随机数。
pub(crate) fn random_in(range: RangeInclusive<u32>) -> u32 {
    let (low, high) = range.into_inner();
    let span = u64::from(high - low) + 1;
    // 取乘积的高 32 位，把随机数缩放到区间内。
    let offset = (u64::from(u32::from_ne_bytes(random())) * span) >> 32;
    low + offset as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_in_covers_range() {
        let mut seen = [false; 4];
        for _ in 0..1000 {
            seen[random_in(3..=6) as usize - 3] = true;
        }
        assert_eq!(seen, [true; 4]);
        assert_eq!(random_in(5..=5), 5);
        random_in(0..=u32::MAX);
    }
}
