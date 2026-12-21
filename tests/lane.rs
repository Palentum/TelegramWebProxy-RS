//! 用假的 Telegram 网关验证 lane 的转发、流控和关闭语义。

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ctr::cipher::StreamCipher;
use futures_util::{SinkExt, StreamExt};
use telegram_webproxy::{
    config::{Config, Secret},
    frame, http,
    mtproto::{self, Ciphers, Mode, Target},
    upstream::Upstream,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, accept_hdr_async, connect_async,
    tungstenite::{
        Error, Message,
        client::IntoClientRequest,
        handshake::server::{Request, Response},
        protocol::frame::coding::CloseCode,
    },
};

const SECRET: &str = "00112233445566778899aabbccddeeff";
const BOOT: &str = "test-boot";
const WINDOW: usize = 4 * 1024 * 1024;
const SOON: Duration = Duration::from_secs(5);

const PADDED: Target = Target {
    mode: Mode::Padded,
    dc: 2,
    media: false,
};

async fn soon<T>(future: impl Future<Output = T>) -> T {
    timeout(SOON, future).await.expect("操作超时")
}

/// 从代理到假网关的一条连接。
struct Gateway {
    socket: WebSocketStream<TcpStream>,
    target: Target,
    ciphers: Ciphers,
}

impl Gateway {
    async fn accept(stream: TcpStream) -> Self {
        #[allow(clippy::result_large_err)]
        let select_protocol = |request: &Request, mut response: Response| {
            let protocol = request.headers()["sec-websocket-protocol"].clone();
            assert_eq!(protocol, "binary");
            response
                .headers_mut()
                .insert("sec-websocket-protocol", protocol);
            Ok(response)
        };
        let mut socket = accept_hdr_async(stream, select_protocol).await.unwrap();
        let header = socket.next().await.unwrap().unwrap().into_data();
        let header = header[..].try_into().expect("首条消息应为 64 字节握手头");
        let (target, ciphers) = mtproto::accept(header, &[]).unwrap();
        Self {
            socket,
            target,
            ciphers,
        }
    }

    async fn receive(&mut self) -> Vec<u8> {
        let mut data = soon(self.socket.next())
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .to_vec();
        self.ciphers.decrypt.apply_keystream(&mut data);
        data
    }

    async fn send(&mut self, data: &[u8]) {
        let mut data = data.to_vec();
        self.ciphers.encrypt.apply_keystream(&mut data);
        self.socket.send(Message::binary(data)).await.unwrap();
    }
}

struct Proxy {
    address: String,
    gateways: mpsc::UnboundedReceiver<TcpStream>,
}

impl Proxy {
    async fn start() -> Self {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/apiws", upstream.local_addr().unwrap());
        let (sender, gateways) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = upstream.accept().await {
                let _ = sender.send(stream);
            }
        });

        let config = Config {
            secret: Secret::parse(SECRET).unwrap(),
            boot: BOOT.into(),
            listen: "127.0.0.1:0".parse().unwrap(),
        };
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let router = http::router(&config, Upstream::fixed(url));
        tokio::spawn(async move { axum::serve(listener, router).await });
        Self { address, gateways }
    }

    async fn tcp(&mut self) -> TcpStream {
        soon(self.gateways.recv()).await.unwrap()
    }

    async fn gateway(&mut self) -> Gateway {
        let stream = self.tcp().await;
        soon(Gateway::accept(stream)).await
    }

    /// 发送一个 HTTP 请求，返回完整响应文本。
    async fn request(&self, line: &str, token: &str, body: &[u8]) -> String {
        let mut stream = TcpStream::connect(&self.address).await.unwrap();
        let head = format!(
            "{line} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            self.address,
            body.len()
        );
        stream
            .write_all(&[head.as_bytes(), body].concat())
            .await
            .unwrap();
        let mut response = Vec::new();
        soon(stream.read_to_end(&mut response)).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    async fn session(&self) -> String {
        let hello = [0x10, 0, 0, 0, 0, 0, 0, 1, 1];
        let response = self.request("POST /api/v1/session", BOOT, &hello).await;
        let token = response
            .lines()
            .find_map(|line| line.strip_prefix("x-session-token: "))
            .expect("响应中应有 session 令牌");
        token.to_owned()
    }

    async fn delete(&self, token: &str) -> String {
        self.request("DELETE /api/v1/session", token, b"").await
    }

    async fn connect(&self, token: &str, sid: u32, origin: Option<&str>) -> Result<Client, u16> {
        let mut request = format!("ws://{}/api/v1/ws", self.address)
            .into_client_request()
            .unwrap();
        let protocol = format!("tproxy-lane-v1.{token}.{sid}");
        let headers = request.headers_mut();
        headers.insert("sec-websocket-protocol", protocol.parse().unwrap());
        if let Some(origin) = origin {
            headers.insert("origin", origin.parse().unwrap());
        }
        match soon(connect_async(request)).await {
            Ok((socket, response)) => {
                assert_eq!(response.headers()["sec-websocket-protocol"], protocol);
                Ok(Client { socket, sid })
            }
            Err(Error::Http(response)) => Err(response.status().as_u16()),
            Err(error) => panic!("{error}"),
        }
    }

    async fn client(&self) -> Client {
        self.connect(&self.session().await, 1, None).await.unwrap()
    }
}

struct Client {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    sid: u32,
}

#[derive(Debug, PartialEq)]
enum Event {
    Frame(u8, Bytes),
    Closed(CloseCode),
}

impl Client {
    async fn send(&mut self, kind: u8, payload: &[u8]) {
        let frame = frame::encode(kind, self.sid, payload);
        self.socket.send(Message::Binary(frame)).await.unwrap();
    }

    async fn grant(&mut self, credit: usize) {
        self.send(frame::WINDOW, &(credit as u32).to_be_bytes())
            .await;
    }

    /// 打开流并发送握手头。
    async fn open(&mut self, target: Target, secret: &str) -> Ciphers {
        let secret = Secret::parse(secret).unwrap();
        let (header, ciphers) = mtproto::initiate(target, &secret.key);
        self.send(frame::OPEN, b"").await;
        self.send(frame::DATA, &header).await;
        ciphers
    }

    async fn event(&mut self) -> Event {
        loop {
            match soon(self.socket.next()).await.expect("连接已断开").unwrap() {
                Message::Binary(mut data) => {
                    let payload = data.split_off(frame::HEADER_LEN);
                    assert_eq!(data[4..], (payload.len() as u32).to_be_bytes());
                    assert_eq!(data[1..4], self.sid.to_be_bytes()[1..]);
                    return Event::Frame(data[0], payload);
                }
                Message::Close(close) => return Event::Closed(close.unwrap().code),
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("意外的消息 {other:?}"),
            }
        }
    }

    /// 接收并解密恰好 `size` 字节的下行数据，忽略窗口帧。
    async fn receive(&mut self, ciphers: &mut Ciphers, size: usize) -> Vec<u8> {
        let mut out = BytesMut::new();
        while out.len() < size {
            match self.event().await {
                Event::Frame(frame::DATA, data) => out.extend_from_slice(&data),
                Event::Frame(frame::WINDOW, _) => {}
                other => panic!("意外的事件 {other:?}"),
            }
        }
        assert_eq!(out.len(), size);
        ciphers.decrypt.apply_keystream(&mut out);
        out.to_vec()
    }

    /// 确认短时间内没有下行数据。
    async fn assert_quiet(&mut self) {
        let wait = async { while matches!(self.event().await, Event::Frame(frame::WINDOW, _)) {} };
        assert!(timeout(Duration::from_millis(200), wait).await.is_err());
    }
}

fn pattern(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 31 + i / 251) as u8).collect()
}

fn packet(mode: Mode, payload: &[u8]) -> Vec<u8> {
    let head = match (mode, payload.len() / 4) {
        (Mode::Abridged, words @ 0..0x7f) => vec![words as u8],
        (Mode::Abridged, words) => [&[0x7f], &(words as u32).to_le_bytes()[..3]].concat(),
        _ => (payload.len() as u32).to_le_bytes().to_vec(),
    };
    [&head, payload].concat()
}

#[tokio::test]
async fn forwards_abridged_packets() {
    check_forwarding(Mode::Abridged, 1, false).await;
}

#[tokio::test]
async fn forwards_intermediate_packets() {
    check_forwarding(Mode::Intermediate, 5, true).await;
}

#[tokio::test]
async fn forwards_padded_packets() {
    check_forwarding(Mode::Padded, 2, false).await;
}

async fn check_forwarding(mode: Mode, dc: u8, media: bool) {
    let mut proxy = Proxy::start().await;
    let target = Target { mode, dc, media };
    let mut client = proxy.client().await;
    let mut ciphers = client.open(target, SECRET).await;
    let mut gateway = proxy.gateway().await;
    assert_eq!(gateway.target, target);

    // 总量远超窗口，只有窗口正确返还才能完成。
    let packets: Vec<_> = [8, 1000, 600_000]
        .into_iter()
        .cycle()
        .take(60)
        .map(|size| packet(mode, &pattern(size)))
        .collect();
    let expected = packets.clone();
    let echo = tokio::spawn(async move {
        for packet in expected {
            // 每个传输包单独占一条消息。
            assert!(gateway.receive().await == packet);
            gateway.send(&packet).await;
        }
        gateway
    });

    let sent = packets.concat();
    let mut encrypted = sent.clone();
    ciphers.encrypt.apply_keystream(&mut encrypted);
    let mut rest = &encrypted[..];
    let mut credit = WINDOW - mtproto::HEADER_LEN;
    let mut received = Vec::new();
    while received.len() < sent.len() {
        while credit > 0 && !rest.is_empty() {
            let (chunk, tail) = rest.split_at(rest.len().min(credit).min(50_001));
            client.send(frame::DATA, chunk).await;
            credit -= chunk.len();
            rest = tail;
        }
        match client.event().await {
            Event::Frame(frame::WINDOW, value) => {
                credit += u32::from_be_bytes(value[..].try_into().unwrap()) as usize;
            }
            Event::Frame(frame::DATA, data) => {
                client.grant(data.len()).await;
                received.extend_from_slice(&data);
            }
            other => panic!("意外的事件 {other:?}"),
        }
    }
    ciphers.decrypt.apply_keystream(&mut received);
    assert!(received == sent);
    drop(echo.await.unwrap());
}

#[tokio::test]
async fn respects_client_window() {
    let mut proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    let mut ciphers = client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;

    let data = pattern(WINDOW + 1_000_000);
    gateway.send(&data).await;
    let mut received = client.receive(&mut ciphers, WINDOW).await;
    client.assert_quiet().await;
    client.grant(1).await;
    received.extend(client.receive(&mut ciphers, 1).await);
    client.assert_quiet().await;
    client.grant(WINDOW).await;
    received.extend(client.receive(&mut ciphers, 999_999).await);
    assert!(received == data);
}

/// 上行被上游阻塞时，下行仍能依靠 WINDOW 帧继续。
#[tokio::test]
async fn blocked_upload_does_not_stall_download() {
    let mut proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    let mut ciphers = client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;

    // 网关不读取，这些数据会填满套接字缓冲并留在队列中。
    let mut upload = packet(Mode::Padded, &pattern(WINDOW - 100));
    ciphers.encrypt.apply_keystream(&mut upload);
    for chunk in upload.chunks(1 << 20) {
        client.send(frame::DATA, chunk).await;
    }
    let data = pattern(3 * WINDOW);
    let expected = data.clone();
    let sender = tokio::spawn(async move {
        gateway.send(&data).await;
        gateway
    });
    for part in expected.chunks(WINDOW) {
        assert!(client.receive(&mut ciphers, part.len()).await == part);
        client.grant(part.len()).await;
    }
    drop(sender.await.unwrap());
}

#[tokio::test]
async fn closes_on_protocol_violation() {
    let proxy = Proxy::start().await;
    let token = proxy.session().await;
    let open = |sid| Message::Binary(frame::encode(frame::OPEN, sid, b""));
    let data = |sid| Message::Binary(frame::encode(frame::DATA, sid, b"x"));
    let cases = [
        vec![Message::text("x")],
        vec![Message::binary(Bytes::new())],
        vec![data(3)],
        vec![open(4), open(4)],
        vec![open(5), data(99)],
        vec![open(6), Message::binary(vec![0; 2 * 1024 * 1024 + 1])],
    ];
    for (sid, messages) in (1..).zip(cases) {
        let mut client = proxy.connect(&token, sid, None).await.unwrap();
        for message in messages {
            client.socket.send(message).await.unwrap();
        }
        assert_eq!(
            client.event().await,
            Event::Closed(CloseCode::Policy),
            "{sid}"
        );
    }
}

#[tokio::test]
async fn rejects_data_beyond_window() {
    let mut proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    client.open(PADDED, SECRET).await;
    // 网关不完成握手，因此没有窗口返还。
    let _pending = proxy.tcp().await;
    for _ in 0..3 {
        client.send(frame::DATA, &vec![0; 1 << 20]).await;
    }
    client.send(frame::DATA, &vec![0; (1 << 20) - 64]).await;
    client.assert_quiet().await;
    client.send(frame::DATA, b"x").await;
    assert_eq!(client.event().await, Event::Closed(CloseCode::Policy));
}

#[tokio::test]
async fn delivers_remaining_data_before_close() {
    let mut proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    let mut ciphers = client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;

    let data = pattern(3_000_000);
    for chunk in data.chunks(100_000) {
        gateway.send(chunk).await;
    }
    gateway.socket.close(None).await.unwrap();
    assert!(client.receive(&mut ciphers, data.len()).await == data);
    assert_eq!(
        client.event().await,
        Event::Frame(frame::CLOSE, Bytes::new())
    );
    assert_eq!(client.event().await, Event::Closed(CloseCode::Normal));
}

#[tokio::test]
async fn closes_stream_on_invalid_handshake_or_packet() {
    let mut proxy = Proxy::start().await;
    let token = proxy.session().await;
    let closed = [
        Event::Frame(frame::CLOSE, Bytes::new()),
        Event::Closed(CloseCode::Normal),
    ];

    let mut client = proxy.connect(&token, 1, None).await.unwrap();
    client.open(PADDED, &"0".repeat(32)).await;
    assert_eq!([client.event().await, client.event().await], closed);

    let mut client = proxy.connect(&token, 2, None).await.unwrap();
    let mut ciphers = client.open(PADDED, SECRET).await;
    let _gateway = proxy.gateway().await;
    let mut empty_packet = [0; 4];
    ciphers.encrypt.apply_keystream(&mut empty_packet);
    client.send(frame::DATA, &empty_packet).await;
    let credit = Bytes::copy_from_slice(&64u32.to_be_bytes());
    assert_eq!(client.event().await, Event::Frame(frame::WINDOW, credit));
    assert_eq!([client.event().await, client.event().await], closed);
}

#[tokio::test]
async fn client_close_ends_upstream() {
    let mut proxy = Proxy::start().await;
    let token = proxy.session().await;

    let mut client = proxy.connect(&token, 1, None).await.unwrap();
    client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;
    client.send(frame::CLOSE, b"").await;
    loop {
        match client.event().await {
            Event::Frame(frame::WINDOW, _) => {}
            other => break assert_eq!(other, Event::Closed(CloseCode::Normal)),
        }
    }
    assert!(!matches!(
        soon(gateway.socket.next()).await,
        Some(Ok(Message::Binary(_)))
    ));

    // 连接上游期间断开时立即取消，不等拨号超时。
    let mut client = proxy.connect(&token, 2, None).await.unwrap();
    client.open(PADDED, SECRET).await;
    let mut pending = proxy.tcp().await;
    drop(client);
    soon(pending.read_to_end(&mut Vec::new())).await.unwrap();
}

#[tokio::test]
async fn delete_closes_active_lanes() {
    let mut proxy = Proxy::start().await;
    let token = proxy.session().await;
    let mut client = proxy.connect(&token, 1, None).await.unwrap();
    client.open(PADDED, SECRET).await;
    let _gateway = proxy.gateway().await;

    assert!(proxy.delete(&token).await.starts_with("HTTP/1.1 204"));
    loop {
        match client.event().await {
            Event::Frame(frame::WINDOW, _) => {}
            other => break assert_eq!(other, Event::Closed(CloseCode::Normal)),
        }
    }
    assert_eq!(proxy.connect(&token, 2, None).await.err(), Some(409));
    assert!(proxy.delete("invalid").await.starts_with("HTTP/1.1 404"));
}

#[tokio::test]
async fn checks_lane_request() {
    let proxy = Proxy::start().await;
    let token = proxy.session().await;
    let status = async |token: &str, sid, origin| {
        proxy
            .connect(token, sid, origin)
            .await
            .map(|_| 101)
            .unwrap_or_else(|status| status)
    };
    let origin = format!("https://{}", proxy.address);
    assert_eq!(status(&token, 1, Some(&origin)).await, 101);
    assert_eq!(status(&token, 1, None).await, 409);
    assert_eq!(status(&token, 2, Some("https://evil.example")).await, 404);
    assert_eq!(status(&token, 0, None).await, 404);
    assert_eq!(status(&"A".repeat(43), 2, None).await, 404);
    assert_eq!(status(&token, 2, None).await, 101);
}

#[tokio::test]
async fn wrong_method_looks_like_missing_page() {
    let proxy = Proxy::start().await;
    let missing = proxy.request("GET /missing", BOOT, b"").await;
    assert!(missing.starts_with("HTTP/1.1 404"));
    let without_date = |response: &str| -> Vec<String> {
        let lines = response.lines().filter(|line| !line.starts_with("date:"));
        lines.map(str::to_owned).collect()
    };
    for line in [
        "POST /",
        "GET /api/v1/session",
        "POST /api/v1/ws",
        "GET /api/v1/ws",
    ] {
        let response = proxy.request(line, BOOT, b"").await;
        assert_eq!(without_date(&response), without_date(&missing), "{line}");
    }
}

/// 时间由测试控制，不需要真实等待。
#[tokio::test]
async fn pings_clients_and_drops_idle_ones() {
    let proxy = Proxy::start().await;
    let token = proxy.session().await;
    let mut alive = proxy.connect(&token, 1, None).await.unwrap();
    let mut stalled = proxy.connect(&token, 2, None).await.unwrap();

    tokio::time::pause();
    let mut pings = 0;
    // 读取时 tungstenite 会自动回复 pong；`stalled` 不读取，因此不回复。
    let _ = timeout(Duration::from_secs(301), async {
        while let Some(message) = alive.socket.next().await {
            assert!(matches!(message, Ok(Message::Ping(_))), "{message:?}");
            pings += 1;
        }
    })
    .await;
    tokio::time::resume();
    assert_eq!(pings, 10);

    // 服务端已断开 `stalled`；读完积压的 ping 后，连接应当结束而不是继续等待。
    alive.send(frame::OPEN, b"").await;
    soon(async { while let Some(Ok(_)) = stalled.socket.next().await {} }).await;
}
