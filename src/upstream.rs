//! 到 Telegram WebSocket 网关的连接。

use std::{sync::Arc, time::Duration};

use anyhow::{Context, anyhow, ensure};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{HeaderValue, header::SEC_WEBSOCKET_PROTOCOL},
        protocol::WebSocketConfig,
    },
};

use crate::mtproto::Target;

const DIAL_TIMEOUT: Duration = Duration::from_millis(7500);
const PROTOCOL: &str = "binary";
/// 每个连接的读缓冲；默认的 128 KiB 在 lane 较多时占用内存过大。
pub const READ_BUFFER: usize = 32 * 1024;

pub type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub struct Upstream {
    /// 所有连接共用一份配置，以便复用 TLS 会话。
    tls: Arc<ClientConfig>,
    fixed_url: Option<String>,
}

impl Upstream {
    pub fn telegram() -> Self {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs 支持默认 TLS 版本")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            tls: Arc::new(tls),
            fixed_url: None,
        }
    }

    /// 所有数据中心都连接到同一地址，供测试使用。
    pub fn fixed(url: impl Into<String>) -> Self {
        Self {
            fixed_url: Some(url.into()),
            ..Self::telegram()
        }
    }

    /// 依次尝试各个网关，返回第一个可用的连接。
    pub async fn dial(&self, target: Target) -> anyhow::Result<Socket> {
        let mut last_error = anyhow!("没有可用的网关");
        for url in self.urls(target) {
            match timeout(DIAL_TIMEOUT, self.connect(&url)).await {
                Ok(Ok(socket)) => return Ok(socket),
                Ok(Err(error)) => last_error = error.context(format!("连接 {url} 失败")),
                Err(_) => last_error = anyhow!("连接 {url} 超时"),
            }
            tracing::debug!("{last_error:#}");
        }
        Err(last_error)
    }

    fn urls(&self, target: Target) -> Vec<String> {
        if let Some(url) = &self.fixed_url {
            return vec![url.clone()];
        }
        let Target { dc, media, .. } = target;
        let suffixes = if media { ["-1", ""] } else { ["", "-1"] };
        suffixes
            .map(|suffix| format!("wss://kws{dc}{suffix}.web.telegram.org/apiws"))
            .into()
    }

    async fn connect(&self, url: &str) -> anyhow::Result<Socket> {
        let mut request = url.into_client_request()?;
        request
            .headers_mut()
            .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(PROTOCOL));
        let config = WebSocketConfig::default().read_buffer_size(READ_BUFFER);
        let connector = Connector::Rustls(self.tls.clone());
        let (socket, response) =
            connect_async_tls_with_config(request, Some(config), true, Some(connector)).await?;
        let protocol = response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .context("网关没有选择子协议")?;
        ensure!(protocol == PROTOCOL, "网关选择了错误的子协议");
        Ok(socket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtproto::Mode;

    #[test]
    fn gateway_order() {
        let urls = |dc, media| {
            Upstream::telegram().urls(Target {
                mode: Mode::Padded,
                dc,
                media,
            })
        };
        let plain = "wss://kws2.web.telegram.org/apiws";
        let media = "wss://kws2-1.web.telegram.org/apiws";
        assert_eq!(urls(2, false), [plain, media]);
        assert_eq!(urls(2, true), [media, plain]);
    }
}
