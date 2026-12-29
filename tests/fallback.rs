//! 验证探测者看到的始终是伪装站点本身。

use std::{future::pending, time::Duration};

use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{AppendHeaders, IntoResponse},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use telegram_webproxy::{
    config::{Config, Secret},
    http, server,
    upstream::Upstream,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use tokio_tungstenite::tungstenite::ClientRequestBuilder;

const SECRET: &str = "00112233445566778899aabbccddeeff";
const BOOT: &str = "test-boot";
const SOON: Duration = Duration::from_secs(5);
const HOST: &str = "www.example.com";
const HELLO: &str = "\x10\0\0\0\0\0\0\x01\x01";

async fn serve(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(server::serve(listener, router, pending()));
    address
}

async fn proxy(site: Option<&str>) -> String {
    proxy_with(site, true).await
}

async fn proxy_with(site: Option<&str>, legacy_api: bool) -> String {
    let config = Config {
        secret: Secret::parse(SECRET).unwrap(),
        boot: BOOT.into(),
        listen: "127.0.0.1:0".parse().unwrap(),
        fallback: site.map(|site| site.parse().unwrap()),
        health_listen: None,
        api_prefix: "/events".into(),
        legacy_api,
    };
    serve(http::router(&config, Upstream::telegram())).await
}

/// 把收到的请求写进响应，用于确认转发时没有改动。
async fn site() -> String {
    async fn echo(method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
        let status = match uri.path() {
            "/" => StatusCode::OK,
            _ => StatusCode::NOT_FOUND,
        };
        let headers: Vec<_> = headers
            .iter()
            .filter(|(name, _)| !matches!(name.as_str(), "connection" | "upgrade"))
            .collect();
        (
            status,
            [("content-type", "text/html")],
            AppendHeaders([
                ("server", "site"),
                ("set-cookie", "a=1"),
                ("set-cookie", "b=2"),
                ("etag", "\"1\""),
            ]),
            format!("<!-- {method} {uri} {headers:?} {body:?} -->"),
        )
    }
    serve(Router::new().fallback(echo)).await
}

/// 发送原始请求，返回去掉 `date` 后的完整响应。
async fn send(address: &str, line: &str, headers: &[&str], body: &str) -> String {
    let mut request = format!("{line} HTTP/1.1\r\nHost: {HOST}\r\n");
    for header in headers {
        request += &format!("{header}\r\n");
    }
    if !headers
        .iter()
        .any(|header| header.starts_with("Connection"))
    {
        request += "Connection: close\r\n";
    }
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(format!("{request}\r\n{body}").as_bytes())
        .await
        .unwrap();
    let mut response = String::new();
    timeout(SOON, stream.read_to_string(&mut response))
        .await
        .expect("操作超时")
        .unwrap();
    response
        .split_inclusive("\r\n")
        .filter(|line| !line.starts_with("Date:"))
        .collect()
}

fn bridge() -> String {
    let key = Secret::parse(SECRET).unwrap().bridge_key;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
    mac.update(format!("tdesktop-web-proxy-bridge-v1\n{HOST}").as_bytes());
    format!(
        "/?bridge={}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

#[tokio::test]
async fn probes_see_the_site_itself() {
    let site = site().await;
    let proxy = proxy(Some(&site)).await;

    let boot = format!("Authorization: Bearer {BOOT}");
    let binary = "Content-Type: application/octet-stream";
    let upgrade = [
        "Connection: Upgrade, close",
        "Upgrade: websocket",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Protocol: tproxy-lane-v1.token.1",
    ];
    let mut link_upgrade = upgrade;
    link_upgrade[4] = "Sec-WebSocket-Protocol: events.v1, token";
    let head = format!("HEAD {}", bridge());
    let probes: &[(&str, &[&str], &str)] = &[
        ("GET /", &[], ""),
        ("HEAD /", &[], ""),
        ("GET /?bridge=invalid", &[], ""),
        (&head, &[], ""),
        ("POST /", &["Content-Length: 3"], "a=1"),
        ("GET /health", &[], ""),
        ("GET /missing?a=%20b", &["Cookie: a=1", "Cookie: b=2"], ""),
        ("OPTIONS /api/v1/session", &[], ""),
        ("GET /api/v1/session", &[&boot], ""),
        (
            "POST /api/v1/session",
            &["Content-Length: 9", binary],
            HELLO,
        ),
        ("POST /api/v1/session", &["Content-Length: 9", &boot], HELLO),
        (
            "POST /missing",
            &["Transfer-Encoding: chunked"],
            "3\r\nabc\r\n0\r\n\r\n",
        ),
        ("DELETE /api/v1/session", &[&boot], ""),
        ("GET /api/v1/ws", &[], ""),
        ("GET /api/v1/ws", &upgrade, ""),
        ("OPTIONS /events/bootstrap", &[], ""),
        ("GET /events/bootstrap", &[&boot], ""),
        (
            "POST /events/bootstrap",
            &["Content-Length: 9", binary],
            HELLO,
        ),
        ("DELETE /events/bootstrap", &[&boot], ""),
        ("GET /events/stream", &[], ""),
        ("GET /events/stream", &link_upgrade, ""),
        ("GET /events", &[], ""),
    ];
    for (line, headers, body) in probes {
        let expected = send(&site, line, headers, body).await;
        let actual = send(&proxy, line, headers, body).await;
        // 代理重新分块，因此不能要求站点看到相同的 Transfer-Encoding；其余必须一致。
        assert_eq!(actual, expected, "{line} {headers:?}");
        assert!(actual.contains("Server: site\r\n"), "{actual}");
    }

    // 通过鉴权但正文不对时，正文已被读取，只要求仍由站点响应。
    for body in ["x", &"x".repeat(100_000)] {
        let length = format!("Content-Length: {}", body.len());
        let headers = [&boot, binary, &length];
        let response = send(&proxy, "POST /api/v1/session", &headers, body).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        assert!(response.contains("Server: site\r\n"), "{response}");
    }
}

/// 头的名称、顺序和有无都与站点的原始响应一致。
#[tokio::test]
async fn relays_messages_verbatim() {
    let end = "Connection: close\r\n\r\n";
    let cases = [
        (
            "GET /a?b",
            format!(
                "404 Nope\r\nServer: nginx\r\nContent-Length: 2\r\nETag: 1\r\nx-a: 1\r\n{end}hi"
            ),
        ),
        // 没有正文的响应不应多出 Content-Length。
        ("HEAD /", format!("200 OK\r\nServer: nginx\r\n{end}")),
        ("HEAD /", format!("200 OK\r\nContent-Length: 64\r\n{end}")),
        ("GET /", format!("304 Not Modified\r\nETag: 1\r\n{end}")),
        ("GET /", format!("204 No Content\r\nServer: nginx\r\n{end}")),
    ];
    for (line, response) in cases {
        let response = format!("HTTP/1.1 {response}");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let site = tokio::spawn({
            let response = response.clone();
            async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let size = stream.read(&mut request).await.unwrap();
                stream.write_all(response.as_bytes()).await.unwrap();
                String::from_utf8(request[..size].to_vec()).unwrap()
            }
        });
        let proxy = proxy(Some(&address)).await;
        let received = send(&proxy, line, &["X-CuStOm: 1"], "").await;
        assert_eq!(received, response);
        assert_eq!(
            site.await.unwrap(),
            format!("{line} HTTP/1.1\r\nHost: {HOST}\r\nX-CuStOm: 1\r\n\r\n")
        );
    }
}

/// 分块响应末尾的 trailer 只对单段连接有效，去掉后响应仍要正常结束。
#[tokio::test]
async fn drops_trailers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(stream.read(&mut [0; 4096]).await.unwrap() > 0);
        let response = "HTTP/1.1 200 OK\r\nTrailer: X-Sum\r\nTransfer-Encoding: chunked\r\n\r\n\
                        2\r\nhi\r\n0\r\nX-Sum: 1\r\n\r\n";
        stream.write_all(response.as_bytes()).await.unwrap();
        pending::<()>().await;
    });
    let proxy = proxy(Some(&address)).await;
    let response = send(&proxy, "GET /", &["TE: trailers"], "").await;
    assert!(
        response.ends_with("\r\n\r\n2\r\nhi\r\n0\r\n\r\n"),
        "{response}"
    );
    assert!(!response.contains("X-Sum"), "{response}");
}

#[tokio::test]
async fn shutdown_finishes_running_requests() {
    let (started, mut requests) = mpsc::channel(1);
    let slow = async move || {
        started.send(()).await.unwrap();
        sleep(Duration::from_millis(300)).await;
        "done"
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(server::serve(
        listener,
        Router::new().fallback(slow),
        async move { stopped.await.unwrap() },
    ));
    // 空闲的长连接不应阻碍退出。
    let _idle = TcpStream::connect(&address).await.unwrap();
    let request = tokio::spawn({
        let address = address.clone();
        async move { send(&address, "GET /", &["Connection: keep-alive"], "").await }
    });
    requests.recv().await.unwrap();
    stop.send(()).unwrap();
    assert!(request.await.unwrap().ends_with("done"));
    timeout(SOON, server).await.expect("操作超时").unwrap();
    assert!(TcpStream::connect(&address).await.is_err());
}

#[tokio::test]
async fn valid_client_never_reaches_the_site() {
    let site = site().await;
    let proxy = proxy(Some(&site)).await;

    let page = send(&proxy, &format!("GET {}", bridge()), &[], "").await;
    assert!(page.starts_with("HTTP/1.1 200") && !page.contains("Server: site"));
    assert!(page.contains("Content-Security-Policy: "));
    let token = page.split("boot=\"").nth(1).unwrap();
    let token = token.split('"').next().unwrap();

    let headers = [
        &format!("Authorization: Bearer {token}"),
        "Content-Type: application/octet-stream",
        "Content-Length: 9",
    ];
    let session = send(&proxy, "POST /api/v1/session", &headers, HELLO).await;
    assert!(session.starts_with("HTTP/1.1 200"), "{session}");
    let token = session.split("X-Session-Token: ").nth(1).unwrap();
    let token = token.split("\r\n").next().unwrap();

    let (mut lane, response) = tokio_tungstenite::connect_async(
        ClientRequestBuilder::new(format!("ws://{proxy}/api/v1/ws").parse().unwrap())
            .with_sub_protocol(format!("tproxy-lane-v1.{token}.1")),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 101);
    lane.close(None).await.unwrap();
}

#[tokio::test]
async fn without_site_every_path_is_the_same_404() {
    let proxy = proxy(None).await;
    let missing = send(&proxy, "GET /missing", &[], "").await;
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    assert!(missing.contains("Content-Type: "), "{missing}");
    assert!(missing.ends_with("404 page not found\n"), "{missing}");
    for line in [
        "GET /",
        "GET /?bridge=invalid",
        "GET /health",
        "POST /health",
        "POST /api/v1/session",
        "DELETE /api/v1/session",
        "GET /api/v1/ws",
    ] {
        assert_eq!(send(&proxy, line, &[], "").await, missing, "{line}");
    }
}

/// 关闭兼容接口后，即使凭据有效，旧路径也与不存在的路径相同。
#[tokio::test]
async fn legacy_api_can_be_disabled() {
    let proxy = proxy_with(None, false).await;
    let missing = send(&proxy, "GET /missing", &[], "").await;
    let headers = [
        &format!("Authorization: Bearer {BOOT}"),
        "Content-Type: application/octet-stream",
        "Content-Length: 9",
    ];
    let session = send(&proxy, "POST /api/v1/session", &headers, HELLO).await;
    assert_eq!(session, missing);
}

#[tokio::test]
async fn unreachable_site_is_a_bad_gateway() {
    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = unused.local_addr().unwrap().to_string();
    drop(unused);
    let proxy = proxy(Some(&address)).await;
    let home = send(&proxy, "GET /", &[], "").await;
    assert!(home.starts_with("HTTP/1.1 502"), "{home}");
    assert_eq!(send(&proxy, "POST /api/v1/session", &[], "").await, home);
}

#[tokio::test]
async fn health_has_its_own_router() {
    let health = serve(http::health_router()).await;
    let response = send(&health, "GET /health", &[], "").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("{\"ok\":true}"), "{response}");
}
