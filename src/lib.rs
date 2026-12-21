//! Telegram Web 代理：把客户端的 MTProto 混淆流量经浏览器页面和 WebSocket
//! 转发到 Telegram 的 `kwsN.web.telegram.org` 网关。

pub mod auth;
pub mod config;
pub mod frame;
pub mod http;
pub mod lease;
pub mod mtproto;
pub mod page;
pub mod session;
pub mod upstream;

/// 填充密码学安全的随机字节。系统随机源不可用时无法安全运行，直接 panic。
pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("系统随机源不可用");
    bytes
}
