//! 单条 lane：客户端的一个流对应一条到 Telegram 的连接。
//!
//! `run` 让一个 WebSocket 只承载一条 lane，供 Worker 版协议使用；多路复用见 `link`。

use std::{
    ops::RangeInclusive,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering::Relaxed},
    },
    time::Duration,
};

use anyhow::{anyhow, bail};
use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use bytes::{Buf, Bytes, BytesMut};
use ctr::cipher::StreamCipher;
use futures_util::{
    FutureExt, SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite;

use crate::{
    frame::{self, Frame, Violation},
    lease::Guard,
    mtproto::{self, Cipher, Ciphers, HEADER_LEN, Packets},
    random, random_in,
    upstream::{Socket, Upstream},
};

const WINDOW: u32 = 4 * 1024 * 1024;
pub(crate) const MAX_PENDING: usize = 16384;
/// 下行单帧负载上限的随机范围，每帧重新选取，避免大量等长的帧。
const DOWN_FRAME: RangeInclusive<u32> = 16 * 1024..=64 * 1024;
/// 下行合并的目标大小。
const DOWN_PACK: usize = 32 * 1024;
/// 等待写入客户端的消息数，写满后对上游形成背压。
const OUTGOING: usize = 16;
/// 待返还的窗口额度累计到此范围内的随机值时立即返还。必须远小于 `WINDOW`，以免拖慢上传。
const CREDIT_LIMIT: RangeInclusive<u32> = 32 * 1024..=128 * 1024;
/// 额度等待下行数据捎带的最长时间（毫秒），超过后单独返还。
const CREDIT_DELAY_MS: RangeInclusive<u32> = 200..=1000;
/// 客户端静默多久后发送 ping（毫秒），每次重新选取。
/// 上限低于 60 秒，即 nginx 默认的 `proxy_read_timeout`。
const PING_INTERVAL_MS: RangeInclusive<u32> = 25_000..=55_000;
/// ping 随机负载的最大长度；协议规定控制帧负载不能超过 125 字节。
const PING_PAYLOAD: usize = 64;
/// 超过此时间没有收到任何数据（包括 pong）即视为断线。要容得下两次间隔最长的 ping。
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// 客户端连接结束的原因，决定关闭码。
#[derive(Debug)]
pub(crate) enum End {
    /// 客户端关闭了流或连接。
    Client,
    /// 客户端长时间没有响应。
    Idle,
    /// 客户端违反协议。
    Violation,
    /// session 已被删除。
    Deleted,
    /// 上游结束，且剩余数据和 CLOSE 帧已写给客户端。
    Upstream,
    /// 无法继续写入客户端。
    Write,
}

impl From<Violation> for End {
    fn from(_: Violation) -> Self {
        Self::Violation
    }
}

pub async fn run(
    socket: WebSocket,
    sid: u32,
    key: [u8; 16],
    upstream: Arc<Upstream>,
    guard: Guard,
) {
    let (mut sink, mut stream) = socket.split();
    let (pending_tx, pending_rx) = mpsc::channel(MAX_PENDING);
    let (outgoing_tx, outgoing_rx) = mpsc::channel(OUTGOING);
    let lane = Lane::new(sid);

    let forward = async {
        lane.forward(&key, &upstream, pending_rx, &outgoing_tx)
            .await;
        // 释放发送端，让写入方在排空队列后结束。
        drop(outgoing_tx);
        Ok(())
    };
    let end = tokio::select! {
        () = guard.deleted() => End::Deleted,
        Err(end) = lane.read_client(&mut stream, pending_tx) => end,
        result = async { tokio::try_join!(forward, lane.write_client(&mut sink, outgoing_rx)) } => {
            result.map_or(End::Write, |_| End::Upstream)
        }
    };
    tracing::debug!(sid, ?end, "lane 关闭");
    drop(guard);
    close(sink, stream, end).await;
}

/// 发送关闭帧，然后断开连接。
pub(crate) async fn close(
    mut sink: SplitSink<WebSocket, Message>,
    mut stream: SplitStream<WebSocket>,
    end: End,
) {
    let code = match end {
        End::Violation => close_code::POLICY,
        _ => close_code::NORMAL,
    };
    // 等对端确认关闭后再断开 TCP，否则未读数据会触发 RST，使对端丢失最后的帧。
    let _ = timeout(CLOSE_TIMEOUT, async {
        let reason = "".into();
        let _ = sink
            .send(Message::Close(Some(CloseFrame { code, reason })))
            .await;
        while let Some(Ok(_)) = stream.next().await {}
    })
    .await;
}

/// 读取客户端的下一条二进制消息。
pub(crate) async fn read_message(stream: &mut SplitStream<WebSocket>) -> Result<Bytes, End> {
    loop {
        match timeout(IDLE_TIMEOUT, stream.next()).await {
            Err(_) => return Err(End::Idle),
            Ok(None | Some(Ok(Message::Close(_)))) => return Err(End::Client),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
            Ok(Some(Ok(Message::Binary(message)))) => return Ok(message),
            Ok(Some(Ok(Message::Text(_)) | Err(_))) => return Err(End::Violation),
        }
    }
}

pub(crate) struct Lane {
    sid: u32,
    /// 客户端还可以发送的字节数。
    receive_window: AtomicU32,
    /// 已处理完、但还没有通过 WINDOW 帧返还给客户端的字节数。
    credit: watch::Sender<u32>,
    /// 还可以向客户端发送的字节数。
    send_window: watch::Sender<u32>,
    /// 最近一次收到客户端数据的时间，不含 pong。
    last_received: watch::Sender<Instant>,
}

impl Lane {
    pub(crate) fn new(sid: u32) -> Self {
        Self {
            sid,
            receive_window: AtomicU32::new(WINDOW),
            credit: watch::Sender::new(0),
            send_window: watch::Sender::new(WINDOW),
            last_received: watch::Sender::new(Instant::now()),
        }
    }

    /// 读取客户端的帧，直到 lane 结束。
    ///
    /// 这里不能等待上游：上行阻塞时仍要处理 WINDOW 帧，否则两个方向会互相等待。
    async fn read_client(
        &self,
        stream: &mut SplitStream<WebSocket>,
        pending: mpsc::Sender<Bytes>,
    ) -> Result<(), End> {
        let mut opened = false;
        loop {
            let message = read_message(stream).await?;
            self.last_received.send_replace(Instant::now());
            for frame in frame::parse(message)? {
                let (sid, frame) = frame?;
                if sid != self.sid {
                    return Err(End::Violation);
                }
                match (frame, opened) {
                    (Frame::Open, false) => opened = true,
                    (Frame::Open | Frame::Pad, true) | (_, false) => return Err(End::Violation),
                    (Frame::Close, true) => return Err(End::Client),
                    (Frame::Window(credit), true) => self.grant(credit),
                    (Frame::Data(data), true) => self.enqueue(&pending, data)?,
                }
            }
        }
    }

    /// 客户端允许再向它发送 `credit` 字节。
    pub(crate) fn grant(&self, credit: u32) {
        self.send_window
            .send_modify(|window| *window = window.saturating_add(credit));
    }

    /// 把客户端发来的数据交给 `forward` 处理。
    pub(crate) fn enqueue(
        &self,
        pending: &mpsc::Sender<Bytes>,
        data: Bytes,
    ) -> Result<(), Violation> {
        // 上游已结束，正在向客户端排空数据，此时忽略迟到的帧。
        if pending.is_closed() {
            return Ok(());
        }
        let size = data.len() as u32;
        if size > self.receive_window.load(Relaxed) {
            return Err(Violation);
        }
        self.receive_window.fetch_sub(size, Relaxed);
        match pending.try_send(data) {
            Err(mpsc::error::TrySendError::Full(_)) => Err(Violation),
            _ => Ok(()),
        }
    }

    /// 连接上游并双向转发，结束后通知客户端关闭流。
    pub(crate) async fn forward(
        &self,
        key: &[u8; 16],
        upstream: &Upstream,
        pending: mpsc::Receiver<Bytes>,
        outgoing: &mpsc::Sender<Bytes>,
    ) {
        if let Err(error) = self.relay(key, upstream, pending, outgoing).await {
            tracing::debug!(sid = self.sid, "转发结束：{error:#}");
        }
        let close = frame::encode(frame::CLOSE, self.sid, &[]);
        let _ = outgoing.send(close).await;
    }

    /// 完成两侧的混淆握手，然后双向转发，直到上游关闭或出错。
    async fn relay(
        &self,
        key: &[u8; 16],
        upstream: &Upstream,
        mut pending: mpsc::Receiver<Bytes>,
        outgoing: &mpsc::Sender<Bytes>,
    ) -> anyhow::Result<()> {
        let mut header = BytesMut::with_capacity(HEADER_LEN);
        let (first, size) = loop {
            let mut data = next_pending(&mut pending).await?;
            let size = data.len();
            header.extend_from_slice(&data.split_to(size.min(HEADER_LEN - header.len())));
            if header.len() == HEADER_LEN {
                break (data, size);
            }
            self.add_credit(size);
        };
        let header = header[..].try_into().expect("长度已检查");

        let (target, client) = mtproto::accept(header, key)?;
        let (header, server) = mtproto::initiate(target, &[]);
        tracing::debug!(sid = self.sid, ?target, "连接上游");
        let (mut sink, stream) = upstream.dial(target).await?.split();
        sink.send(tungstenite::Message::Binary(Bytes::copy_from_slice(
            &header,
        )))
        .await?;

        let from_client = Ciphers {
            decrypt: client.decrypt,
            encrypt: server.encrypt,
        };
        let from_server = Ciphers {
            decrypt: server.decrypt,
            encrypt: client.encrypt,
        };
        let packets = Packets::new(target.mode);
        tokio::select! {
            result = self.upload((first, size), pending, packets, from_client, sink) => result,
            result = self.download(stream, from_server, outgoing) => result,
            result = self.flush_credit(outgoing) => result,
        }
    }

    async fn upload(
        &self,
        (mut data, mut size): (Bytes, usize),
        mut pending: mpsc::Receiver<Bytes>,
        mut packets: Packets,
        mut ciphers: Ciphers,
        mut sink: SplitSink<Socket, tungstenite::Message>,
    ) -> anyhow::Result<()> {
        loop {
            packets.push(&data, &mut ciphers.decrypt);
            if send_packets(&mut packets, &mut ciphers.encrypt, &mut sink)
                .await?
                .is_err()
            {
                // 上游已不可写，但可能还有未读完的数据，由下行方向决定何时结束。
                return std::future::pending().await;
            }
            self.add_credit(size);
            data = next_pending(&mut pending).await?;
            size = data.len();
        }
    }

    async fn download(
        &self,
        mut stream: SplitStream<Socket>,
        mut ciphers: Ciphers,
        outgoing: &mpsc::Sender<Bytes>,
    ) -> anyhow::Result<()> {
        let mut window = self.send_window.subscribe();
        let mut open = true;
        while open {
            let mut buffer = BytesMut::from(next_binary(&mut stream).await?);
            // 顺带取走已经到达的消息，减少帧数；不为此额外等待。
            while buffer.len() < DOWN_PACK {
                match next_binary(&mut stream).now_or_never() {
                    Some(Ok(more)) => buffer.extend_from_slice(&more),
                    Some(Err(_)) => {
                        open = false;
                        break;
                    }
                    None => break,
                }
            }
            ciphers.decrypt.apply_keystream(&mut buffer);
            ciphers.encrypt.apply_keystream(&mut buffer);

            while !buffer.is_empty() {
                let available = *window.wait_for(|window| *window > 0).await?;
                let limit = random_in(DOWN_FRAME).min(available);
                let size = buffer.len().min(limit as usize);
                self.send_window
                    .send_modify(|window| *window -= size as u32);
                let message = self.encode_data(&buffer[..size]);
                outgoing.send(message).await?;
                buffer.advance(size);
            }
        }
        Ok(())
    }

    /// 编码 DATA 帧；有待返还的额度时，在同一条消息中捎带 WINDOW 帧。
    fn encode_data(&self, payload: &[u8]) -> Bytes {
        let mut message =
            BytesMut::with_capacity(2 * frame::HEADER_LEN + size_of::<u32>() + payload.len());
        if let Some(credit) = self.take_credit() {
            frame::append(&mut message, frame::WINDOW, self.sid, &credit.to_be_bytes());
        }
        frame::append(&mut message, frame::DATA, self.sid, payload);
        message.freeze()
    }

    /// 数据处理完毕，稍后允许客户端继续发送同样多的字节。
    ///
    /// 不立即返还，否则每个上行包都会引出一个固定长度的下行小包。
    fn add_credit(&self, size: usize) {
        self.credit.send_modify(|credit| *credit += size as u32);
    }

    /// 取走待返还的额度，调用方必须随即把它写入 WINDOW 帧。
    fn take_credit(&self) -> Option<u32> {
        if *self.credit.borrow() == 0 {
            return None;
        }
        let credit = self.credit.send_replace(0);
        self.receive_window.fetch_add(credit, Relaxed);
        Some(credit)
    }

    /// 单独返还没能及时由下行数据捎带的额度。
    async fn flush_credit(&self, outgoing: &mpsc::Sender<Bytes>) -> anyhow::Result<()> {
        let mut credit = self.credit.subscribe();
        loop {
            credit.wait_for(|credit| *credit > 0).await?;
            let limit = random_in(CREDIT_LIMIT);
            let delay = random_millis(CREDIT_DELAY_MS);
            // 额度降为零表示已被捎带，此时重新开始计时。
            let ready = credit.wait_for(|credit| *credit == 0 || *credit >= limit);
            let _ = timeout(delay, ready).await;
            // 先等到队列有空位再取额度：排队期间仍可能被捎带。
            let permit = outgoing.reserve().await?;
            if let Some(credit) = self.take_credit() {
                let frame = frame::encode(frame::WINDOW, self.sid, &credit.to_be_bytes());
                permit.send(frame);
            }
        }
    }

    /// 唯一的客户端写入方，同时负责在客户端静默时发送 ping。
    ///
    /// 只有收到数据才推迟 ping，发送数据不算：否则在持续下行、客户端无需回应时，
    /// 会因为没有 ping 也就没有 pong，把正常的连接误判为断线。
    async fn write_client(
        &self,
        sink: &mut SplitSink<WebSocket, Message>,
        mut outgoing: mpsc::Receiver<Bytes>,
    ) -> Result<(), axum::Error> {
        let mut last_ping = Instant::now();
        let mut interval = random_millis(PING_INTERVAL_MS);
        loop {
            let ping_at = last_ping.max(*self.last_received.borrow()) + interval;
            if ping_at <= Instant::now() {
                sink.send(Message::Ping(ping_payload())).await?;
                last_ping = Instant::now();
                interval = random_millis(PING_INTERVAL_MS);
                continue;
            }
            tokio::select! {
                message = outgoing.recv() => {
                    let Some(message) = message else { return Ok(()) };
                    sink.feed(Message::Binary(message)).await?;
                    while let Ok(message) = outgoing.try_recv() {
                        sink.feed(Message::Binary(message)).await?;
                    }
                    sink.flush().await?;
                }
                // 等待期间可能收到过数据，回到循环开头重新计算。
                () = sleep_until(ping_at) => {}
            }
        }
    }
}

pub(crate) fn random_millis(range: RangeInclusive<u32>) -> Duration {
    Duration::from_millis(random_in(range).into())
}

/// 长度和内容都随机的 ping 负载，对端会在 pong 中原样返回。
pub(crate) fn ping_payload() -> Bytes {
    let size = random_in(0..=PING_PAYLOAD as u32) as usize;
    Bytes::copy_from_slice(&random::<PING_PAYLOAD>()[..size])
}

async fn next_pending(pending: &mut mpsc::Receiver<Bytes>) -> anyhow::Result<Bytes> {
    pending.recv().await.ok_or_else(|| anyhow!("客户端已断开"))
}

/// 发送所有完整的包。外层错误表示数据无效，内层错误表示上游不可写。
async fn send_packets(
    packets: &mut Packets,
    encrypt: &mut Cipher,
    sink: &mut SplitSink<Socket, tungstenite::Message>,
) -> anyhow::Result<Result<(), tungstenite::Error>> {
    while let Some(mut packet) = packets.next_packet()? {
        encrypt.apply_keystream(&mut packet);
        let message = tungstenite::Message::Binary(packet.freeze());
        if let Err(error) = sink.feed(message).await {
            return Ok(Err(error));
        }
    }
    Ok(sink.flush().await)
}

/// 读取上游的下一条非空二进制消息；连接结束时返回错误。
async fn next_binary(stream: &mut SplitStream<Socket>) -> anyhow::Result<Bytes> {
    loop {
        match stream.next().await {
            Some(Ok(tungstenite::Message::Binary(data))) if !data.is_empty() => return Ok(data),
            Some(Ok(tungstenite::Message::Close(_))) | None => bail!("上游已关闭"),
            Some(Ok(tungstenite::Message::Text(_))) => bail!("上游发送了文本消息"),
            Some(Ok(_)) => {}
            Some(Err(error)) => return Err(error.into()),
        }
    }
}
