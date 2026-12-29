//! 到 Telegram WebSocket 网关的连接。

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, anyhow, ensure};
use futures_util::{StreamExt, stream::FuturesUnordered};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};
use tokio::{
    net::{TcpStream, lookup_host},
    time::{Instant, sleep, timeout},
};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config,
    tungstenite::{
        client::IntoClientRequest,
        http::{HeaderValue, Uri, header::SEC_WEBSOCKET_PROTOCOL},
        protocol::WebSocketConfig,
    },
};

use crate::mtproto::Target;

/// 每个数据中心的两个网关：普通连接和媒体连接的首选，互为备用。
const GATEWAYS: [[&str; 2]; 5] = [
    [
        "wss://kws1.web.telegram.org/apiws",
        "wss://kws1-1.web.telegram.org/apiws",
    ],
    [
        "wss://kws2.web.telegram.org/apiws",
        "wss://kws2-1.web.telegram.org/apiws",
    ],
    [
        "wss://kws3.web.telegram.org/apiws",
        "wss://kws3-1.web.telegram.org/apiws",
    ],
    [
        "wss://kws4.web.telegram.org/apiws",
        "wss://kws4-1.web.telegram.org/apiws",
    ],
    [
        "wss://kws5.web.telegram.org/apiws",
        "wss://kws5-1.web.telegram.org/apiws",
    ],
];
/// 单个网关从解析域名到完成握手的时限。
const DIAL_TIMEOUT: Duration = Duration::from_millis(7500);
/// 首选网关多久没有完成握手就同时尝试备用网关。握手需要约 4 个往返，
/// 太短会使距离较远的网关每次都多建一条连接。
const GATEWAY_STAGGER: Duration = Duration::from_millis(1500);
/// 同一网关的一个地址多久没有连通就同时尝试下一个，例如 IPv6 不可用时改用 IPv4。
const ADDRESS_STAGGER: Duration = Duration::from_millis(300);
/// 域名解析结果的缓存时间；连接失败时提前失效。
const DNS_TTL: Duration = Duration::from_secs(300);
const PROTOCOL: &str = "binary";
/// 每个连接的读缓冲。默认的 128 KiB 在 lane 较多时占用内存过大，实测也不会更快。
pub const READ_BUFFER: usize = 32 * 1024;

pub type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub struct Upstream {
    /// 所有连接共用一份配置，以便复用 TLS 会话。
    tls: Arc<ClientConfig>,
    fixed_url: Option<String>,
    /// 各个网关 URL 的地址和过期时间。
    addresses: Mutex<HashMap<String, (Vec<SocketAddr>, Instant)>>,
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
            addresses: Mutex::default(),
        }
    }

    /// 所有数据中心都连接到同一地址，供测试使用。
    pub fn fixed(url: impl Into<String>) -> Self {
        Self {
            fixed_url: Some(url.into()),
            ..Self::telegram()
        }
    }

    /// 错峰尝试各个网关，返回最先可用的连接。
    pub async fn dial(&self, target: Target) -> anyhow::Result<Socket> {
        self.dial_any(self.urls(target)).await
    }

    fn urls(&self, target: Target) -> Vec<&str> {
        if let Some(url) = &self.fixed_url {
            return vec![url];
        }
        let [plain, media] = GATEWAYS[usize::from(target.dc) - 1];
        if target.media {
            vec![media, plain]
        } else {
            vec![plain, media]
        }
    }

    async fn dial_any(&self, urls: Vec<&str>) -> anyhow::Result<Socket> {
        let attempts = urls.into_iter().map(|url| async move {
            let result = match timeout(DIAL_TIMEOUT, self.connect(url)).await {
                Ok(result) => result.with_context(|| format!("连接 {url} 失败")),
                Err(_) => Err(anyhow!("连接 {url} 超时")),
            };
            if let Err(error) = &result {
                tracing::debug!("{error:#}");
                // 网关的地址可能已经改变，下次重新解析。
                self.addresses.lock().unwrap().remove(url);
            }
            result
        });
        race(attempts, GATEWAY_STAGGER).await
    }

    async fn connect(&self, url: &str) -> anyhow::Result<Socket> {
        let mut request = url.into_client_request()?;
        request
            .headers_mut()
            .insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(PROTOCOL));
        let addresses = self.resolve(url, request.uri()).await?;
        let attempts = addresses.into_iter().map(|address| async move {
            let stream = TcpStream::connect(address).await;
            stream.with_context(|| format!("无法连接 {address}"))
        });
        let stream = race(attempts, ADDRESS_STAGGER).await?;
        stream.set_nodelay(true)?;

        let config = WebSocketConfig::default().read_buffer_size(READ_BUFFER);
        let connector = Connector::Rustls(self.tls.clone());
        let (socket, response) =
            client_async_tls_with_config(request, stream, Some(config), Some(connector)).await?;
        let protocol = response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .context("网关没有选择子协议")?;
        ensure!(protocol == PROTOCOL, "网关选择了错误的子协议");
        Ok(socket)
    }

    /// 解析网关的域名，优先使用缓存。
    async fn resolve(&self, url: &str, uri: &Uri) -> anyhow::Result<Vec<SocketAddr>> {
        if let Some((addresses, expires)) = self.addresses.lock().unwrap().get(url)
            && Instant::now() < *expires
        {
            return Ok(addresses.clone());
        }
        let host = uri.host().context("URL 中没有主机名")?;
        let default_port = if uri.scheme_str() == Some("ws") {
            80
        } else {
            443
        };
        let port = uri.port_u16().unwrap_or(default_port);
        let addresses: Vec<_> = lookup_host((host, port)).await?.collect();
        let entry = (addresses.clone(), Instant::now() + DNS_TTL);
        self.addresses.lock().unwrap().insert(url.to_owned(), entry);
        Ok(addresses)
    }
}

/// 错峰并发执行：前面的尝试失败，或者超过 `stagger` 仍未完成时，开始下一个尝试。
/// 返回最先成功的结果，并取消其余尝试；全部失败时返回最后一个错误。
async fn race<T>(
    mut attempts: impl ExactSizeIterator<Item = impl Future<Output = anyhow::Result<T>>>,
    stagger: Duration,
) -> anyhow::Result<T> {
    let mut running = FuturesUnordered::new();
    let mut last_error = anyhow!("没有可用的地址");
    loop {
        running.extend(attempts.next());
        tokio::select! {
            Some(result) = running.next() => match result {
                Ok(value) => return Ok(value),
                Err(error) => last_error = error,
            },
            () = sleep(stagger), if attempts.len() > 0 => {}
            else => return Err(last_error),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;
    use tokio_tungstenite::{
        accept_hdr_async,
        tungstenite::handshake::server::{Request, Response},
    };

    use super::*;
    use crate::mtproto::Mode;

    #[test]
    fn gateway_order() {
        let upstream = Upstream::telegram();
        for dc in 1..=5 {
            let urls = |media| {
                upstream.urls(Target {
                    mode: Mode::Padded,
                    dc,
                    media,
                })
            };
            let plain = format!("wss://kws{dc}.web.telegram.org/apiws");
            let media = format!("wss://kws{dc}-1.web.telegram.org/apiws");
            assert_eq!(urls(false), [&plain, &media]);
            assert_eq!(urls(true), [&media, &plain]);
        }
    }

    /// 依次执行各个尝试，返回结果和耗时（毫秒）。每个尝试是耗时和是否成功。
    async fn race_all(attempts: &[(u64, bool)]) -> (Result<usize, String>, u128) {
        let started = Instant::now();
        let attempts = attempts
            .iter()
            .enumerate()
            .map(|(i, &(delay, ok))| async move {
                sleep(Duration::from_millis(delay)).await;
                ensure!(ok, "{i}");
                Ok(i)
            });
        let result = race(attempts, Duration::from_millis(300)).await;
        let result = result.map_err(|error| error.to_string());
        (result, started.elapsed().as_millis())
    }

    #[tokio::test(start_paused = true)]
    async fn staggers_attempts() {
        let error = |i: &str| Err(i.to_owned());
        // 首个尝试及时完成时不开始其他尝试。
        assert_eq!(race_all(&[(200, true), (0, true)]).await, (Ok(0), 200));
        // 太慢时开始下一个，但先完成的仍然胜出。
        assert_eq!(race_all(&[(9000, true), (50, true)]).await, (Ok(1), 350));
        assert_eq!(race_all(&[(400, true), (200, true)]).await, (Ok(0), 400));
        // 失败时立即开始下一个。
        assert_eq!(race_all(&[(10, false), (20, true)]).await, (Ok(1), 30));
        assert_eq!(
            race_all(&[(9000, true), (50, false), (20, true)]).await,
            (Ok(2), 370)
        );
        // 全部失败时等到最后一个结束。
        assert_eq!(
            race_all(&[(500, false), (10, false)]).await,
            (error("0"), 500)
        );
        assert_eq!(race_all(&[]).await, (error("没有可用的地址"), 0));
    }

    /// 接受连接并完成握手的假网关，返回 URL。
    async fn gateway() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/apiws", listener.local_addr().unwrap());
        tokio::spawn(async move {
            #[allow(clippy::result_large_err)]
            let select_protocol = |_: &Request, mut response: Response| {
                let headers = response.headers_mut();
                headers.insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(PROTOCOL));
                Ok(response)
            };
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                accept_hdr_async(stream, select_protocol).await.unwrap();
            }
        });
        url
    }

    /// 没有程序监听的地址，连接会立即被拒绝。
    async fn refused() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    #[tokio::test]
    async fn falls_back_to_next_gateway() {
        let upstream = Upstream::telegram();
        let (bad, good) = (format!("ws://{}/apiws", refused().await), gateway().await);
        assert!(upstream.dial_any(vec![&bad]).await.is_err());
        assert!(upstream.dial_any(vec![&bad, &good]).await.is_ok());
    }

    #[tokio::test]
    async fn caches_addresses_until_failure() {
        let upstream = Upstream::telegram();
        let url = gateway().await;
        let cached = || {
            let addresses = upstream.addresses.lock().unwrap();
            addresses.get(&url).map(|(addresses, _)| addresses.clone())
        };
        assert!(upstream.dial_any(vec![&url]).await.is_ok());
        let real = cached().unwrap();
        assert_eq!(real.len(), 1);

        // 首个地址不可用时使用下一个。
        let set = |addresses: Vec<SocketAddr>, ttl| {
            let entry = (addresses, Instant::now() + ttl);
            upstream
                .addresses
                .lock()
                .unwrap()
                .insert(url.clone(), entry);
        };
        let bad = refused().await;
        set(vec![bad, real[0]], DNS_TTL);
        assert!(upstream.dial_any(vec![&url]).await.is_ok());
        assert_eq!(cached().unwrap(), [bad, real[0]]);

        // 使用未过期的缓存；失败后重新解析。
        set(vec![bad], DNS_TTL);
        assert!(upstream.dial_any(vec![&url]).await.is_err());
        assert_eq!(cached(), None);
        assert!(upstream.dial_any(vec![&url]).await.is_ok());

        set(vec![bad], Duration::ZERO);
        assert!(upstream.dial_any(vec![&url]).await.is_ok());
        assert_eq!(cached().unwrap(), real);
    }
}
