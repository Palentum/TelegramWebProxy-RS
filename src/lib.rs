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

use rand::Rng;

/// 直接从系统取随机字节，用于密钥、令牌和 nonce。系统随机源不可用时无法安全运行，直接 panic。
pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("系统随机源不可用");
    bytes
}

/// 在闭区间内均匀取一个随机数，用于长度和时间。
///
/// 使用线程内的随机数生成器，很少需要系统调用。它同样不可预测：
/// 否则观察到的消息长度可能暴露之后的长度，成为识别特征。
pub(crate) fn random_in(range: RangeInclusive<u32>) -> u32 {
    rand::rng().random_range(range)
}

/// 用随机字节填满 `out`，用于没有意义的填充内容。随机源与 `random_in` 相同。
pub(crate) fn fill_noise(out: &mut [u8]) {
    rand::rng().fill(out);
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
