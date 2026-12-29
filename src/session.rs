//! 单条 lane：客户端的一个流对应一条到 Telegram 的连接。
//!
//! `run` 让一个 WebSocket 只承载一条 lane，供 Worker 版协议使用；多路复用见 `link`。

use std::{
    ops::RangeInclusive,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use anyhow::{anyhow, bail};
use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use bytes::{BufMut, Bytes, BytesMut};
use ctr::cipher::StreamCipher;
use futures_util::{
    FutureExt, SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use tokio::{
    sync::{Notify, mpsc},
    time::{Instant, Sleep, sleep, sleep_until, timeout, timeout_at},
};
use tokio_tungstenite::tungstenite;

use crate::{
    fill_noise,
    frame::{self, Frame, Violation},
    lease::Guard,
    mtproto::{self, Cipher, Ciphers, HEADER_LEN, Packets},
    random_in,
    upstream::{Socket, Upstream},
};

const WINDOW: u32 = 4 * 1024 * 1024;
pub(crate) const MAX_PENDING: usize = 16384;
/// 下行单帧负载上限的随机范围，每帧重新选取，避免大量等长的帧。
const DOWN_FRAME: RangeInclusive<u32> = 16 * 1024..=64 * 1024;
/// 下行消息中负载以外的长度：DATA 帧头，以及可能捎带的 WINDOW 帧。
const DOWN_OVERHEAD: usize = 2 * frame::HEADER_LEN + size_of::<u32>();
/// 上行合并的目标大小。额度在整批发出后才返还，因此不能太大。
const UP_PACK: usize = 128 * 1024;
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
    let last_received = LastReceived::new();

    let forward = async {
        lane.forward(&key, &upstream, pending_rx, &outgoing_tx)
            .await;
        // 释放发送端，让写入方在排空队列后结束。
        drop(outgoing_tx);
        Ok(())
    };
    let end = tokio::select! {
        () = guard.deleted() => End::Deleted,
        Err(end) = lane.read_client(&mut stream, pending_tx, &last_received) => end,
        result = async {
            tokio::try_join!(forward, write_client(&mut sink, outgoing_rx, &last_received))
        } => result.map_or(End::Write, |_| End::Upstream),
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

/// 读取客户端的消息，并判断客户端是否已经断线。
pub(crate) struct Reader<'a> {
    stream: &'a mut SplitStream<WebSocket>,
    /// 最近一次收到数据的时间，包括 pong。
    last_seen: Instant,
    /// 到期时才根据 `last_seen` 重新设置，避免每条消息都操作定时器。
    idle: Pin<Box<Sleep>>,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(stream: &'a mut SplitStream<WebSocket>) -> Self {
        Self {
            stream,
            last_seen: Instant::now(),
            idle: Box::pin(sleep(IDLE_TIMEOUT)),
        }
    }

    /// 读取下一条二进制消息。中途取消不会丢失消息，也不影响断线的判断。
    pub(crate) async fn next(&mut self) -> Result<Bytes, End> {
        loop {
            let message = tokio::select! {
                // 先读取消息：进程被挂起后恢复时，定时器可能与积压的消息同时就绪。
                biased;
                message = self.stream.next() => message,
                () = &mut self.idle => {
                    let deadline = self.last_seen + IDLE_TIMEOUT;
                    if deadline <= Instant::now() {
                        return Err(End::Idle);
                    }
                    self.idle.as_mut().reset(deadline);
                    continue;
                }
            };
            self.last_seen = Instant::now();
            match message {
                None | Some(Ok(Message::Close(_))) => return Err(End::Client),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Binary(message))) => return Ok(message),
                Some(Ok(Message::Text(_)) | Err(_)) => return Err(End::Violation),
            }
        }
    }
}

/// 最近一次收到客户端数据的时间，不含 pong。
struct LastReceived {
    start: Instant,
    /// 距 `start` 的毫秒数。
    millis: AtomicU64,
}

impl LastReceived {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            millis: AtomicU64::new(0),
        }
    }

    fn update(&self) {
        let millis = self.start.elapsed().as_millis() as u64;
        self.millis.store(millis, Relaxed);
    }

    fn get(&self) -> Instant {
        self.start + Duration::from_millis(self.millis.load(Relaxed))
    }
}

pub(crate) struct Lane {
    sid: u32,
    /// 客户端还可以发送的字节数。
    receive_window: AtomicU32,
    /// 已处理完、但还没有通过 WINDOW 帧返还给客户端的字节数。
    credit: AtomicU32,
    /// `credit` 达到此值时立即返还，每次重新选取。
    credit_limit: AtomicU32,
    /// `credit` 不再为零，或达到 `credit_limit`。
    credit_changed: Notify,
    /// 还可以向客户端发送的字节数。
    send_window: AtomicU32,
    /// `send_window` 不再为零。
    window_opened: Notify,
}

impl Lane {
    pub(crate) fn new(sid: u32) -> Self {
        Self {
            sid,
            receive_window: AtomicU32::new(WINDOW),
            credit: AtomicU32::new(0),
            credit_limit: AtomicU32::new(0),
            credit_changed: Notify::new(),
            send_window: AtomicU32::new(WINDOW),
            window_opened: Notify::new(),
        }
    }

    /// 读取客户端的帧，直到 lane 结束。
    ///
    /// 这里不能等待上游：上行阻塞时仍要处理 WINDOW 帧，否则两个方向会互相等待。
    async fn read_client(
        &self,
        stream: &mut SplitStream<WebSocket>,
        pending: mpsc::Sender<Bytes>,
        last_received: &LastReceived,
    ) -> Result<(), End> {
        let mut reader = Reader::new(stream);
        let mut opened = false;
        loop {
            let message = reader.next().await?;
            last_received.update();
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
        // 只有这里会增大窗口，因此相加时不会溢出。
        let room = u32::MAX - self.send_window.load(Relaxed);
        let before = self.send_window.fetch_add(credit.min(room), Relaxed);
        // 只有窗口为零时 `download` 才会等待。
        if before == 0 {
            self.window_opened.notify_one();
        }
    }

    /// 等到可以向客户端发送数据，返回允许发送的字节数。
    async fn wait_window(&self) -> u32 {
        loop {
            match self.send_window.load(Relaxed) {
                0 => self.window_opened.notified().await,
                window => return window,
            }
        }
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
        outgoing: &mpsc::Sender<BytesMut>,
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
        outgoing: &mpsc::Sender<BytesMut>,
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
            // 随即释放对客户端读缓冲的引用，读取下一条消息时才能复用这块内存。
            packets.push(&std::mem::take(&mut data), &mut ciphers.decrypt);
            // 顺带取走已经到达的数据，一起写给上游；不为此额外等待。
            while size < UP_PACK
                && let Ok(more) = pending.try_recv()
            {
                size += more.len();
                packets.push(&more, &mut ciphers.decrypt);
            }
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
        outgoing: &mpsc::Sender<BytesMut>,
    ) -> anyhow::Result<()> {
        // 最近一条上游消息中还没有转发的部分。
        let mut rest = Bytes::new();
        let mut open = true;
        while open || !rest.is_empty() {
            if rest.is_empty() {
                rest = next_binary(&mut stream).await?;
            }
            let available = self.wait_window().await;
            let limit = random_in(DOWN_FRAME).min(available) as usize;

            // 上游数据直接写入要发送的消息，再就地加解密，只复制一次。
            let mut message = frame::with_capacity(DOWN_OVERHEAD + rest.len().min(limit));
            // 有待返还的额度时，在同一条消息中捎带 WINDOW 帧。
            if let Some(credit) = self.take_credit() {
                frame::append(&mut message, frame::WINDOW, self.sid, &credit.to_be_bytes());
            }
            let payload = frame::append_with(&mut message, frame::DATA, self.sid, |out| {
                let mut room = limit;
                loop {
                    let size = rest.len().min(room);
                    // 随即释放对上游读缓冲的引用，读取下一条消息时才能复用这块内存。
                    out.put(rest.split_to(size));
                    room -= size;
                    if room == 0 {
                        break;
                    }
                    // 顺带取走已经到达的消息，减少帧数；不为此额外等待。
                    match next_binary(&mut stream).now_or_never() {
                        Some(Ok(more)) => rest = more,
                        Some(Err(_)) => {
                            open = false;
                            break;
                        }
                        None => break,
                    }
                }
            });
            ciphers.decrypt.apply_keystream(payload);
            ciphers.encrypt.apply_keystream(payload);
            let size = payload.len() as u32;
            self.send_window.fetch_sub(size, Relaxed);
            outgoing.send(message).await?;
        }
        Ok(())
    }

    /// 数据处理完毕，稍后允许客户端继续发送同样多的字节。
    ///
    /// 不立即返还，否则每个上行包都会引出一个固定长度的下行小包。
    fn add_credit(&self, size: usize) {
        let before = self.credit.fetch_add(size as u32, Relaxed);
        let limit = self.credit_limit.load(Relaxed);
        // 其余变化不影响 `flush_credit`，不必唤醒它。
        if before == 0 || (before < limit && before + size as u32 >= limit) {
            self.credit_changed.notify_one();
        }
    }

    /// 取走待返还的额度，调用方必须随即把它写入 WINDOW 帧。
    fn take_credit(&self) -> Option<u32> {
        let credit = self.credit.swap(0, Relaxed);
        if credit == 0 {
            return None;
        }
        self.receive_window.fetch_add(credit, Relaxed);
        Some(credit)
    }

    /// 单独返还没能及时由下行数据捎带的额度。
    async fn flush_credit(&self, outgoing: &mpsc::Sender<BytesMut>) -> anyhow::Result<()> {
        loop {
            if self.credit.load(Relaxed) == 0 {
                self.credit_changed.notified().await;
                continue;
            }
            let limit = random_in(CREDIT_LIMIT);
            self.credit_limit.store(limit, Relaxed);
            if self.credit.load(Relaxed) < limit {
                let deadline = Instant::now() + random_millis(CREDIT_DELAY_MS);
                let changed = timeout_at(deadline, self.credit_changed.notified()).await;
                let credit = self.credit.load(Relaxed);
                // 收到通知却没有达到上限，说明之前的额度已被捎带，现在的是重新累计的，要重新计时。
                if credit == 0 || (changed.is_ok() && credit < limit) {
                    continue;
                }
            }
            // 先等到队列有空位再取额度：排队期间仍可能被捎带。
            let permit = outgoing.reserve().await?;
            if let Some(credit) = self.take_credit() {
                let frame = frame::encode(frame::WINDOW, self.sid, &credit.to_be_bytes());
                permit.send(frame);
            }
        }
    }
}

/// 唯一的客户端写入方，同时负责在客户端静默时发送 ping。
///
/// 只有收到数据才推迟 ping，发送数据不算：否则在持续下行、客户端无需回应时，
/// 会因为没有 ping 也就没有 pong，把正常的连接误判为断线。
async fn write_client(
    sink: &mut SplitSink<WebSocket, Message>,
    mut outgoing: mpsc::Receiver<BytesMut>,
    last_received: &LastReceived,
) -> Result<(), axum::Error> {
    let mut last_ping = Instant::now();
    let mut interval = random_millis(PING_INTERVAL_MS);
    loop {
        let ping_at = last_ping.max(last_received.get()) + interval;
        if ping_at <= Instant::now() {
            sink.send(Message::Ping(ping_payload())).await?;
            last_ping = Instant::now();
            interval = random_millis(PING_INTERVAL_MS);
            continue;
        }
        tokio::select! {
            message = outgoing.recv() => {
                let Some(message) = message else { return Ok(()) };
                sink.feed(Message::Binary(message.freeze())).await?;
                while let Ok(message) = outgoing.try_recv() {
                    sink.feed(Message::Binary(message.freeze())).await?;
                }
                sink.flush().await?;
            }
            // 等待期间可能收到过数据，回到循环开头重新计算。
            () = sleep_until(ping_at) => {}
        }
    }
}

pub(crate) fn random_millis(range: RangeInclusive<u32>) -> Duration {
    Duration::from_millis(random_in(range).into())
}

/// 长度和内容都随机的 ping 负载，对端会在 pong 中原样返回。
pub(crate) fn ping_payload() -> Bytes {
    let mut payload = vec![0; random_in(0..=PING_PAYLOAD as u32) as usize];
    fill_noise(&mut payload);
    payload.into()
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
    let mut sent = false;
    while let Some(mut packet) = packets.next_packet()? {
        encrypt.apply_keystream(&mut packet);
        let message = tungstenite::Message::Binary(packet.freeze());
        if let Err(error) = sink.feed(message).await {
            return Ok(Err(error));
        }
        sent = true;
    }
    // 大的包要分多次收齐，期间没有内容可写。
    Ok(if sent { sink.flush().await } else { Ok(()) })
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

#[cfg(test)]
mod tests {
    use tokio::time::sleep;

    use super::*;

    #[test]
    fn window_does_not_overflow() {
        let lane = Lane::new(1);
        lane.grant(u32::MAX);
        lane.grant(1);
        assert_eq!(lane.send_window.load(Relaxed), u32::MAX);
    }

    /// 窗口反复耗尽时，每次增大都能唤醒等待方。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn window_wakeups_are_not_lost() {
        const GRANTS: u32 = 100_000;
        let lane = Arc::new(Lane::new(1));
        let consumer = tokio::spawn({
            let lane = lane.clone();
            async move {
                let mut consumed = 0;
                while consumed < WINDOW + GRANTS {
                    let window = lane.wait_window().await;
                    lane.send_window.fetch_sub(window, Relaxed);
                    consumed += window;
                }
                consumed
            }
        });
        let producer = tokio::spawn(async move {
            for _ in 0..GRANTS {
                lane.grant(1);
                tokio::task::yield_now().await;
            }
        });
        let both = async { (consumer.await.unwrap(), producer.await.unwrap()) };
        let (consumed, ()) = timeout(Duration::from_secs(10), both).await.unwrap();
        assert_eq!(consumed, WINDOW + GRANTS);
    }

    /// 额度被捎带后重新计时：总能及时捎带时，不会单独返还。
    #[tokio::test(start_paused = true)]
    async fn credit_delay_restarts_after_piggyback() {
        let lane = Lane::new(1);
        let (outgoing, mut sent) = mpsc::channel(OUTGOING);
        let piggyback = async {
            for _ in 0..100 {
                lane.add_credit(1);
                sleep(Duration::from_millis(u64::from(
                    CREDIT_DELAY_MS.start() - 10,
                )))
                .await;
                assert_eq!(lane.take_credit(), Some(1));
            }
            assert!(sent.try_recv().is_err());
            lane.add_credit(7);
            sent.recv().await.unwrap()
        };
        tokio::select! {
            result = lane.flush_credit(&outgoing) => panic!("{result:?}"),
            frame = piggyback => {
                assert_eq!(frame, frame::encode(frame::WINDOW, 1, &7u32.to_be_bytes()));
            }
        }
    }
}
