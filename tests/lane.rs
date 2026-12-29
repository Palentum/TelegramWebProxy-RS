//! 用假的 Telegram 网关验证 lane 的转发、流控和关闭语义。
//!
//! 这里使用 Worker 版接口，每条 lane 一个 WebSocket；多路复用的测试在子模块 `link` 中。

use std::{collections::VecDeque, time::Duration};

use axum::serve::ListenerExt;
use bytes::{Buf, Bytes, BytesMut};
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
    time::{Instant, sleep, timeout},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, accept_hdr_async, connect_async_with_config,
    tungstenite::{
        Error, Message,
        client::IntoClientRequest,
        handshake::server::{Request, Response},
        protocol::frame::coding::CloseCode,
    },
};

#[path = "lane/link.rs"]
mod link;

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
                stream.set_nodelay(true).unwrap();
                let _ = sender.send(stream);
            }
        });

        let config = Config {
            secret: Secret::parse(SECRET).unwrap(),
            boot: BOOT.into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            fallback: None,
            health_listen: None,
            api_prefix: "/events".into(),
            legacy_api: true,
        };
        let listener = TcpListener::bind(config.listen).await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let listener = listener.tap_io(|stream| stream.set_nodelay(true).unwrap());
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
        match soon(connect_async_with_config(request, None, true)).await {
            Ok((socket, response)) => {
                assert_eq!(response.headers()["sec-websocket-protocol"], protocol);
                Ok(Client {
                    socket,
                    sid,
                    frames: VecDeque::new(),
                })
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
    /// 已收到但还没有由 `event` 返回的帧。
    frames: VecDeque<(u8, Bytes)>,
}

#[derive(Debug, PartialEq)]
enum Event {
    Frame(u8, Bytes),
    Closed(CloseCode),
}

impl Client {
    async fn send(&mut self, kind: u8, payload: &[u8]) {
        let frame = frame::encode(kind, self.sid, payload);
        self.socket.send(Message::binary(frame)).await.unwrap();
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

    /// 接收一条消息中的所有帧；连接关闭时返回关闭码。
    async fn message(&mut self) -> Result<Vec<(u8, Bytes)>, CloseCode> {
        loop {
            match soon(self.socket.next()).await.expect("连接已断开").unwrap() {
                Message::Binary(mut data) => {
                    let mut frames = Vec::new();
                    while !data.is_empty() {
                        let head = data.get_u32();
                        assert_eq!(head & 0xff_ffff, self.sid);
                        let size = data.get_u32() as usize;
                        frames.push(((head >> 24) as u8, data.split_to(size)));
                    }
                    assert!(!frames.is_empty());
                    return Ok(frames);
                }
                Message::Close(close) => return Err(close.unwrap().code),
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("意外的消息 {other:?}"),
            }
        }
    }

    async fn event(&mut self) -> Event {
        if self.frames.is_empty() {
            match self.message().await {
                Ok(frames) => self.frames.extend(frames),
                Err(code) => return Event::Closed(code),
            }
        }
        let (kind, payload) = self.frames.pop_front().unwrap();
        Event::Frame(kind, payload)
    }

    /// 下一个窗口帧以外的事件。
    async fn event_after_windows(&mut self) -> Event {
        loop {
            match self.event().await {
                Event::Frame(frame::WINDOW, _) => {}
                other => return other,
            }
        }
    }

    /// 接收并解密恰好 `size` 字节的下行数据，忽略窗口帧。
    async fn receive(&mut self, ciphers: &mut Ciphers, size: usize) -> Vec<u8> {
        let mut out = BytesMut::new();
        while out.len() < size {
            match self.event_after_windows().await {
                Event::Frame(frame::DATA, data) => out.extend_from_slice(&data),
                other => panic!("意外的事件 {other:?}"),
            }
        }
        assert_eq!(out.len(), size);
        ciphers.decrypt.apply_keystream(&mut out);
        out.to_vec()
    }

    /// 确认短时间内没有下行数据。
    async fn assert_quiet(&mut self) {
        let wait = timeout(Duration::from_millis(200), self.event_after_windows());
        assert!(wait.await.is_err());
    }
}

/// WINDOW 帧返还的字节数。
fn credit_of(payload: &[u8]) -> usize {
    u32::from_be_bytes(payload.try_into().unwrap()) as usize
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
                credit += credit_of(&value);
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

/// 连续的上行小包不会各自引出一个 WINDOW 帧，但额度最终会全部返还。
#[tokio::test]
async fn batches_window_credit() {
    const PACKETS: usize = 50;
    let mut proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    let mut ciphers = client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;

    let packet = packet(Mode::Padded, &pattern(100));
    for _ in 0..PACKETS {
        let mut data = packet.clone();
        ciphers.encrypt.apply_keystream(&mut data);
        client.send(frame::DATA, &data).await;
        assert!(gateway.receive().await == packet);
    }
    let expected = mtproto::HEADER_LEN + PACKETS * packet.len();
    let (mut credit, mut count) = (0, 0);
    while credit < expected {
        match client.event().await {
            Event::Frame(frame::WINDOW, value) => credit += credit_of(&value),
            other => panic!("意外的事件 {other:?}"),
        }
        count += 1;
    }
    assert_eq!(credit, expected);
    assert!(count <= PACKETS / 5, "{count}");
}

/// 大量上行时，额度累计到上限就返还，不等延迟到期。
#[tokio::test]
async fn returns_credit_early_when_large() {
    let mut proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    let mut ciphers = client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;

    let packet = packet(Mode::Padded, &pattern(128 * 1024));
    let mut data = packet.clone();
    ciphers.encrypt.apply_keystream(&mut data);

    // 运行时始终有任务可执行，暂停的时钟就不会自动推进，延迟永远不会到期。
    tokio::time::pause();
    let started = std::time::Instant::now();
    let busy = async {
        while started.elapsed() < SOON {
            tokio::task::yield_now().await;
        }
    };
    let exchange = async {
        client.send(frame::DATA, &data).await;
        assert!(gateway.receive().await == packet);
        client.event().await
    };
    tokio::select! {
        event = exchange => assert!(matches!(event, Event::Frame(frame::WINDOW, _)), "{event:?}"),
        () = busy => panic!("额度没有提前返还"),
    }
}

#[tokio::test]
async fn piggybacks_credit_on_data() {
    let mut proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    let mut ciphers = client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;

    let packet = packet(Mode::Padded, &pattern(100));
    let mut data = packet.clone();
    ciphers.encrypt.apply_keystream(&mut data);
    client.send(frame::DATA, &data).await;
    gateway.receive().await;
    gateway.send(b"reply").await;

    let frames = client.message().await.unwrap();
    let [(frame::WINDOW, credit), (frame::DATA, reply)] = &frames[..] else {
        panic!("意外的帧 {frames:?}");
    };
    assert_eq!(credit_of(credit), mtproto::HEADER_LEN + packet.len());
    let mut reply = reply.to_vec();
    ciphers.decrypt.apply_keystream(&mut reply);
    assert_eq!(reply, b"reply");
}

#[tokio::test]
async fn varies_download_frame_size() {
    let mut proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;

    let total = 2_000_000;
    gateway.send(&pattern(total)).await;
    let mut sizes = Vec::new();
    while sizes.iter().sum::<usize>() < total {
        match client.event_after_windows().await {
            Event::Frame(frame::DATA, data) => sizes.push(data.len()),
            other => panic!("意外的事件 {other:?}"),
        }
    }
    // 最后一帧是余数，可能更短。
    sizes.pop();
    let range = 16 * 1024..=64 * 1024;
    assert!(sizes.iter().all(|size| range.contains(size)), "{sizes:?}");
    sizes.sort();
    sizes.dedup();
    assert!(sizes.len() > 10, "{sizes:?}");
}

#[tokio::test]
async fn closes_on_protocol_violation() {
    let proxy = Proxy::start().await;
    let token = proxy.session().await;
    let open = |sid| Message::binary(frame::encode(frame::OPEN, sid, b""));
    let data = |sid| Message::binary(frame::encode(frame::DATA, sid, b"x"));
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
    assert_eq!(
        [
            client.event_after_windows().await,
            client.event_after_windows().await
        ],
        closed
    );
}

#[tokio::test]
async fn client_close_ends_upstream() {
    let mut proxy = Proxy::start().await;
    let token = proxy.session().await;

    let mut client = proxy.connect(&token, 1, None).await.unwrap();
    client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;
    client.send(frame::CLOSE, b"").await;
    assert_eq!(
        client.event_after_windows().await,
        Event::Closed(CloseCode::Normal)
    );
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
    assert_eq!(
        client.event_after_windows().await,
        Event::Closed(CloseCode::Normal)
    );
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

/// 暂停时钟，由测试运行时自动推进，不需要真实等待。
///
/// 自动推进会直接跳到下一个定时器，不等套接字事件；因此用小步定时器限制每次跳跃的幅度，
/// 并在每一步留出少量真实时间，让内核送达数据。
fn pause_time() {
    tokio::time::pause();
    tokio::spawn(async {
        loop {
            sleep(Duration::from_millis(200)).await;
            std::thread::sleep(Duration::from_micros(50));
        }
    });
}

#[tokio::test]
async fn pings_clients_and_drops_idle_ones() {
    let proxy = Proxy::start().await;
    let token = proxy.session().await;
    let mut alive = proxy.connect(&token, 1, None).await.unwrap();
    let mut stalled = proxy.connect(&token, 2, None).await.unwrap();

    pause_time();
    let mut last = Instant::now();
    let (mut gaps, mut sizes) = (Vec::new(), Vec::new());
    // 读取时 tungstenite 会自动回复 pong；`stalled` 不读取，因此不回复。
    let _ = timeout(Duration::from_secs(1000), async {
        while let Some(message) = alive.socket.next().await {
            let Ok(Message::Ping(payload)) = message else {
                panic!("意外的消息 {message:?}");
            };
            gaps.push(last.elapsed().as_secs_f32());
            sizes.push(payload.len());
            last = Instant::now();
        }
    })
    .await;
    tokio::time::resume();
    // 间隔在 25 到 55 秒之间变化，允许少量误差。
    assert!(gaps.len() >= 17, "{gaps:?}");
    assert!(
        gaps.iter().all(|gap| (24.0..=56.0).contains(gap)),
        "{gaps:?}"
    );
    let spread = |values: &[f32]| {
        values.iter().copied().fold(f32::MIN, f32::max)
            - values.iter().copied().fold(f32::MAX, f32::min)
    };
    assert!(spread(&gaps) > 2.0, "{gaps:?}");
    assert!(sizes.iter().all(|size| *size <= 64), "{sizes:?}");
    sizes.dedup();
    assert!(sizes.len() > 1, "{sizes:?}");

    // 服务端已断开 `stalled`；读完积压的 ping 后，连接应当结束而不是继续等待。
    alive.send(frame::OPEN, b"").await;
    soon(async { while let Some(Ok(_)) = stalled.socket.next().await {} }).await;
}

#[tokio::test]
async fn active_clients_are_not_pinged() {
    let proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    client.send(frame::OPEN, b"").await;

    pause_time();
    for _ in 0..30 {
        client.grant(1).await;
        let message = timeout(Duration::from_secs(10), client.socket.next()).await;
        assert!(message.is_err(), "{message:?}");
    }
}

/// 只有下行数据时仍要发送 ping，否则收不到 pong，会误判客户端断线。
#[tokio::test]
async fn download_only_lane_stays_alive() {
    let mut proxy = Proxy::start().await;
    let mut client = proxy.client().await;
    let mut ciphers = client.open(PADDED, SECRET).await;
    let mut gateway = proxy.gateway().await;

    pause_time();
    for _ in 0..100 {
        sleep(Duration::from_secs(4)).await;
        gateway.send(b"x").await;
        assert_eq!(client.receive(&mut ciphers, 1).await, b"x");
    }
}
