//! 桥接页面使用的多路复用连接。

use std::collections::BTreeSet;

use super::*;

const HELLO: [u8; 9] = [0x10, 0, 0, 0, 0, 0, 0, 1, 1];

struct Link {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    /// 已收到但还没有返回的帧，不含填充和令牌。
    frames: VecDeque<(u32, u8, Bytes)>,
    tokens: Vec<String>,
    /// 收到的每条消息的长度。
    sizes: Vec<usize>,
}

/// 解析一条消息，返回各帧的流编号、类型和负载。
fn split(mut message: Bytes) -> Vec<(u32, u8, Bytes)> {
    let mut frames = Vec::new();
    while !message.is_empty() {
        let head = message.get_u32();
        let size = message.get_u32() as usize;
        frames.push((head & 0xff_ffff, (head >> 24) as u8, message.split_to(size)));
    }
    frames
}

impl Proxy {
    /// 按桥接页面的方式创建 session，返回令牌和响应长度。
    async fn bootstrap(&self) -> (String, usize) {
        let body = [&HELLO[..], &frame::encode(frame::PAD, 0, b"noise")].concat();
        let mut stream = TcpStream::connect(&self.address).await.unwrap();
        let head = format!(
            "POST /events/bootstrap HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\
             Authorization: Bearer {BOOT}\r\nContent-Type: application/octet-stream\r\n\
             Content-Length: {}\r\n\r\n",
            self.address,
            body.len()
        );
        let request = [head.as_bytes(), &body].concat();
        stream.write_all(&request).await.unwrap();
        let mut response = Vec::new();
        soon(stream.read_to_end(&mut response)).await.unwrap();

        let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let body = Bytes::from(response.split_off(end + 4));
        let head = String::from_utf8(response).unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(!head.contains("x-"), "{head}");
        let size = body.len();
        let frames = split(body);
        let [
            (0, frame::WELCOME, welcome),
            (0, frame::TOKEN, token),
            (0, frame::PAD, _),
        ] = &frames[..]
        else {
            panic!("意外的帧 {frames:?}");
        };
        assert!(welcome.is_empty());
        (String::from_utf8(token.to_vec()).unwrap(), size)
    }

    async fn try_link(&self, token: &str) -> Result<Link, u16> {
        let mut request = format!("ws://{}/events/stream", self.address)
            .into_client_request()
            .unwrap();
        let offers = format!("events.v1, {token}").parse().unwrap();
        request
            .headers_mut()
            .insert("sec-websocket-protocol", offers);
        match soon(connect_async_with_config(request, None, true)).await {
            Ok((socket, response)) => {
                assert_eq!(response.headers()["sec-websocket-protocol"], "events.v1");
                Ok(Link {
                    socket,
                    frames: VecDeque::new(),
                    tokens: Vec::new(),
                    sizes: Vec::new(),
                })
            }
            Err(Error::Http(response)) => Err(response.status().as_u16()),
            Err(error) => panic!("{error}"),
        }
    }

    async fn link(&self) -> Link {
        self.try_link(&self.bootstrap().await.0).await.unwrap()
    }

    async fn delete_session(&self, token: &str) -> String {
        self.request("DELETE /events/bootstrap", token, b"").await
    }
}

impl Link {
    async fn send(&mut self, frames: &[(u32, u8, &[u8])]) {
        let frames = frames
            .iter()
            .map(|(sid, kind, payload)| frame::encode(*kind, *sid, payload));
        let message: Vec<_> = frames.collect();
        let message = Message::binary(message.concat());
        self.socket.send(message).await.unwrap();
    }

    /// 像桥接页面一样，把 OPEN、握手头和填充合并成一条消息。
    async fn open(&mut self, sid: u32, target: Target) -> Ciphers {
        let secret = Secret::parse(SECRET).unwrap();
        let (header, ciphers) = mtproto::initiate(target, &secret.key);
        self.send(&[
            (sid, frame::OPEN, b""),
            (sid, frame::DATA, &header),
            (0, frame::PAD, &[0; 99]),
        ])
        .await;
        ciphers
    }

    /// 加密并发送一个传输包。
    async fn upload(&mut self, sid: u32, ciphers: &mut Ciphers, packet: &[u8]) {
        let mut data = packet.to_vec();
        ciphers.encrypt.apply_keystream(&mut data);
        for chunk in data.chunks(1 << 20) {
            self.send(&[(sid, frame::DATA, chunk)]).await;
        }
    }

    /// 下一个帧；连接关闭时返回关闭码。
    async fn next(&mut self) -> Result<(u32, u8, Bytes), CloseCode> {
        loop {
            if let Some(frame) = self.frames.pop_front() {
                return Ok(frame);
            }
            match soon(self.socket.next()).await.expect("连接已断开").unwrap() {
                Message::Binary(message) => self.accept(message),
                Message::Close(close) => return Err(close.unwrap().code),
                Message::Ping(_) => {}
                other => panic!("意外的消息 {other:?}"),
            }
        }
    }

    fn accept(&mut self, message: Bytes) {
        self.sizes.push(message.len());
        for (sid, kind, payload) in split(message) {
            match kind {
                frame::PAD => assert_eq!(sid, 0),
                frame::TOKEN => self
                    .tokens
                    .push(String::from_utf8(payload.to_vec()).unwrap()),
                _ => self.frames.push_back((sid, kind, payload)),
            }
        }
    }

    async fn next_after_windows(&mut self) -> Result<(u32, u8, Bytes), CloseCode> {
        loop {
            match self.next().await {
                Ok((_, frame::WINDOW, _)) => {}
                other => return other,
            }
        }
    }

    /// 接收并解密 `sid` 的恰好 `size` 字节数据，期间不应有其他流的数据。
    async fn download(&mut self, sid: u32, ciphers: &mut Ciphers, size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < size {
            let (from, kind, payload) = self.next_after_windows().await.unwrap();
            assert_eq!((from, kind), (sid, frame::DATA));
            out.extend_from_slice(&payload);
        }
        assert_eq!(out.len(), size);
        ciphers.decrypt.apply_keystream(&mut out);
        out
    }

    async fn assert_quiet(&mut self) {
        let wait = timeout(Duration::from_millis(200), self.next_after_windows());
        assert!(wait.await.is_err());
    }
}

const MEDIA: Target = Target {
    mode: Mode::Abridged,
    dc: 4,
    media: true,
};

#[tokio::test]
async fn streams_share_one_connection() {
    let mut proxy = Proxy::start().await;
    let mut link = proxy.link().await;
    let mut lanes = Vec::new();
    for (sid, target) in [(7, PADDED), (8, MEDIA)] {
        let ciphers = link.open(sid, target).await;
        let gateway = proxy.gateway().await;
        assert_eq!(gateway.target, target);
        lanes.push((sid, target.mode, ciphers, gateway));
    }

    for round in 1..=20 {
        // 两个流的数据放在同一条消息中。
        let mut message = Vec::new();
        for (sid, mode, ciphers, _) in &mut lanes {
            let mut data = packet(*mode, &pattern(round * 400));
            ciphers.encrypt.apply_keystream(&mut data);
            message.push((*sid, data));
        }
        let frames: Vec<_> = message
            .iter()
            .map(|(sid, data)| (*sid, frame::DATA, &data[..]))
            .collect();
        link.send(&frames).await;
        for (sid, mode, ciphers, gateway) in &mut lanes {
            let packet = packet(*mode, &pattern(round * 400));
            assert!(gateway.receive().await == packet);
            gateway.send(&packet).await;
            assert!(link.download(*sid, ciphers, packet.len()).await == packet);
        }
    }
}

/// 一个流的上行和下行都停滞时，其他流不受影响。
#[tokio::test]
async fn stalled_stream_does_not_block_others() {
    let mut proxy = Proxy::start().await;
    let mut link = proxy.link().await;
    let mut stalled = link.open(1, PADDED).await;
    let mut stalled_gateway = proxy.gateway().await;
    let mut active = link.open(2, PADDED).await;
    let mut gateway = proxy.gateway().await;

    // 流 1 用完下行窗口，网关也不再读取它的上行数据。
    let data = pattern(WINDOW + 1000);
    stalled_gateway.send(&data).await;
    assert!(link.download(1, &mut stalled, WINDOW).await == data[..WINDOW]);
    let upload = packet(Mode::Padded, &pattern(WINDOW - 100));
    link.upload(1, &mut stalled, &upload).await;

    for _ in 0..3 {
        let packet = packet(Mode::Padded, &pattern(1_000_000));
        link.upload(2, &mut active, &packet).await;
        assert!(gateway.receive().await == packet);
        gateway.send(&packet).await;
        assert!(link.download(2, &mut active, packet.len()).await == packet);
        let credit = (packet.len() as u32).to_be_bytes();
        link.send(&[(2, frame::WINDOW, &credit)]).await;
    }

    link.assert_quiet().await;
    link.send(&[(1, frame::WINDOW, &1000u32.to_be_bytes())])
        .await;
    assert!(link.download(1, &mut stalled, 1000).await == data[WINDOW..]);
    assert!(stalled_gateway.receive().await == upload);
}

#[tokio::test]
async fn streams_close_independently() {
    let mut proxy = Proxy::start().await;
    let mut link = proxy.link().await;
    link.open(1, PADDED).await;
    let mut first = proxy.gateway().await;
    let mut ciphers = link.open(2, PADDED).await;
    let mut second = proxy.gateway().await;

    // 由客户端关闭：上游随之断开，迟到的帧被忽略。
    link.send(&[
        (1, frame::CLOSE, b""),
        (1, frame::DATA, b"late"),
        (1, frame::WINDOW, &[1; 4]),
    ])
    .await;
    assert!(!matches!(
        soon(first.socket.next()).await,
        Some(Ok(Message::Binary(_)))
    ));
    second.send(b"still open").await;
    assert_eq!(link.download(2, &mut ciphers, 10).await, b"still open");

    // 由上游关闭：先送达剩余数据，再通知客户端。
    let data = pattern(300_000);
    second.send(&data).await;
    second.socket.close(None).await.unwrap();
    assert!(link.download(2, &mut ciphers, data.len()).await == data);
    let close = Ok((2, frame::CLOSE, Bytes::new()));
    assert_eq!(link.next_after_windows().await, close);
    link.send(&[(2, frame::DATA, b"late")]).await;

    // 握手无效只影响所在的流。
    link.send(&[(3, frame::OPEN, b""), (3, frame::DATA, &[0; 64])])
        .await;
    let close = Ok((3, frame::CLOSE, Bytes::new()));
    assert_eq!(link.next_after_windows().await, close);

    let mut ciphers = link.open(4, PADDED).await;
    proxy.gateway().await.send(b"x").await;
    assert_eq!(link.download(4, &mut ciphers, 1).await, b"x");
}

#[tokio::test]
async fn protocol_violation_closes_the_connection() {
    let proxy = Proxy::start().await;
    let (token, _) = proxy.bootstrap().await;
    let cases: [&[(u32, u8, &[u8])]; 4] = [
        &[(0, frame::OPEN, b"")],
        &[(1, frame::OPEN, b""), (1, frame::OPEN, b"")],
        &[(0, frame::TOKEN, b"x")],
        &[(1, frame::OPEN, b""), (1, frame::DATA, b"")],
    ];
    for frames in cases {
        let mut link = proxy.try_link(&token).await.unwrap();
        link.send(frames).await;
        assert_eq!(link.next().await, Err(CloseCode::Policy), "{frames:?}");
    }
}

/// 令牌在连接期间不断更新，新旧令牌属于同一个 session。
#[tokio::test]
async fn renews_token_while_connected() {
    let proxy = Proxy::start().await;
    let (token, _) = proxy.bootstrap().await;
    let mut link = proxy.try_link(&token).await.unwrap();

    pause_time();
    let mut last = Instant::now();
    let mut gaps = Vec::new();
    // 客户端没有任何流也不主动发送数据，靠自动回复的 pong 保持连接。
    while gaps.len() < 20 {
        match timeout(Duration::from_secs(60), link.socket.next()).await {
            Ok(Some(Ok(Message::Binary(message)))) => {
                link.accept(message);
                gaps.push(last.elapsed().as_secs());
                last = Instant::now();
            }
            Ok(Some(Ok(Message::Ping(_)))) => {}
            other => panic!("意外的消息 {other:?}"),
        }
    }
    tokio::time::resume();
    assert!(gaps.iter().all(|gap| (24..=56).contains(gap)), "{gaps:?}");
    assert!(BTreeSet::from_iter(&gaps).len() > 1, "{gaps:?}");
    assert!(BTreeSet::from_iter(&link.sizes).len() > 1);
    assert_eq!(link.tokens.len(), 20);
    assert!(link.frames.is_empty());

    let renewed = link.tokens.pop().unwrap();
    let mut other = proxy.try_link(&renewed).await.unwrap();
    assert!(proxy.delete_session(&token).await.contains(" 204 "));
    for link in [&mut link, &mut other] {
        assert_eq!(link.next().await, Err(CloseCode::Normal));
    }
    for token in [token, renewed] {
        assert_eq!(proxy.try_link(&token).await.err(), Some(409));
    }
}

/// 从创建 session 到关闭流，固定内容的消息都没有固定长度。
#[tokio::test]
async fn varies_message_sizes() {
    let proxy = Proxy::start().await;
    let mut sessions = BTreeSet::new();
    let mut closes = BTreeSet::new();
    for _ in 0..10 {
        let (token, size) = proxy.bootstrap().await;
        sessions.insert(size);
        let mut link = proxy.try_link(&token).await.unwrap();
        link.send(&[(1, frame::OPEN, b""), (1, frame::DATA, &[0; 64])])
            .await;
        let close = Ok((1, frame::CLOSE, Bytes::new()));
        assert_eq!(link.next().await, close);
        closes.insert(link.sizes[0]);
    }
    assert!(sessions.len() > 5, "{sessions:?}");
    assert!(closes.len() > 5, "{closes:?}");
}

#[tokio::test]
async fn rejects_invalid_requests() {
    let proxy = Proxy::start().await;
    let long = frame::encode(frame::PAD, 0, &[0; frame::MAX_PADDING + 1]);
    for tail in [&b""[..], b"x", &frame::encode(frame::OPEN, 1, b""), &long] {
        let body = [&HELLO, tail].concat();
        let response = proxy.request("POST /events/bootstrap", BOOT, &body).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    }
    let (token, _) = proxy.bootstrap().await;
    assert!(proxy.try_link(&token).await.is_ok());
    // 引导令牌不能用来打开连接。
    assert_eq!(proxy.try_link(&"A".repeat(43)).await.err(), Some(404));
    assert_eq!(proxy.try_link("").await.err(), Some(404));
}
