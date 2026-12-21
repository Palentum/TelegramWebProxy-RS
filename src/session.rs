//! 单条 lane：一个客户端 WebSocket 对应一条到 Telegram 的连接。

use std::{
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
    time::{Instant, interval_at, timeout},
};
use tokio_tungstenite::tungstenite;

use crate::{
    frame::{self, Frame, Violation},
    lease::LaneGuard,
    mtproto::{self, Cipher, Ciphers, HEADER_LEN, Packets},
    upstream::{Socket, Upstream},
};

const WINDOW: u32 = 4 * 1024 * 1024;
const MAX_PENDING: usize = 16384;
/// 下行单帧负载上限。
const DOWN_FRAME: usize = 64 * 1024;
/// 下行合并的目标大小。
const DOWN_PACK: usize = 32 * 1024;
/// 等待写入客户端的消息数，写满后对上游形成背压。
const OUTGOING: usize = 16;
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// 超过此时间没有收到任何数据（包括 pong）即视为断线。
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// lane 结束的原因，决定关闭码。
#[derive(Debug)]
enum End {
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

pub async fn run(socket: WebSocket, key: [u8; 16], upstream: Arc<Upstream>, guard: LaneGuard) {
    let sid = guard.sid();
    let (mut sink, mut stream) = socket.split();
    let (pending_tx, pending_rx) = mpsc::channel(MAX_PENDING);
    let (outgoing_tx, outgoing_rx) = mpsc::channel(OUTGOING);
    let lane = Lane {
        sid,
        receive_window: AtomicU32::new(WINDOW),
        send_window: watch::Sender::new(WINDOW),
    };

    let forward = async {
        if let Err(error) = lane.relay(&key, &upstream, pending_rx, &outgoing_tx).await {
            tracing::debug!(sid, "转发结束：{error:#}");
        }
        let close = frame::encode(frame::CLOSE, sid, &[]);
        let _ = outgoing_tx.send(Message::Binary(close)).await;
        // 释放发送端，让写入方在排空队列后结束。
        drop(outgoing_tx);
        Ok(())
    };
    let end = tokio::select! {
        () = guard.deleted() => End::Deleted,
        Err(end) = lane.read_client(&mut stream, pending_tx) => end,
        result = async { tokio::try_join!(forward, write_client(&mut sink, outgoing_rx)) } => {
            result.map_or(End::Write, |_| End::Upstream)
        }
    };
    tracing::debug!(sid, ?end, "lane 关闭");
    drop(guard);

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

struct Lane {
    sid: u32,
    /// 客户端还可以发送的字节数。
    receive_window: AtomicU32,
    /// 还可以向客户端发送的字节数。
    send_window: watch::Sender<u32>,
}

impl Lane {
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
            let message = match timeout(IDLE_TIMEOUT, stream.next()).await {
                Err(_) => return Err(End::Idle),
                Ok(None | Some(Ok(Message::Close(_)))) => return Err(End::Client),
                Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
                Ok(Some(Ok(Message::Binary(message)))) => message,
                Ok(Some(Ok(Message::Text(_)) | Err(_))) => return Err(End::Violation),
            };
            for frame in frame::parse(message, self.sid)? {
                match (frame?, opened) {
                    (Frame::Open, false) => opened = true,
                    (Frame::Open, true) | (_, false) => return Err(End::Violation),
                    (Frame::Close, true) => return Err(End::Client),
                    (Frame::Window(credit), true) => self
                        .send_window
                        .send_modify(|window| *window = window.saturating_add(credit)),
                    (Frame::Data(data), true) => self.enqueue(&pending, data)?,
                }
            }
        }
    }

    fn enqueue(&self, pending: &mpsc::Sender<Bytes>, data: Bytes) -> Result<(), Violation> {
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

    /// 完成两侧的混淆握手，然后双向转发，直到上游关闭或出错。
    async fn relay(
        &self,
        key: &[u8; 16],
        upstream: &Upstream,
        mut pending: mpsc::Receiver<Bytes>,
        outgoing: &mpsc::Sender<Message>,
    ) -> anyhow::Result<()> {
        let mut header = BytesMut::with_capacity(HEADER_LEN);
        let (first, size) = loop {
            let mut data = next_pending(&mut pending).await?;
            let size = data.len();
            header.extend_from_slice(&data.split_to(size.min(HEADER_LEN - header.len())));
            if header.len() == HEADER_LEN {
                break (data, size);
            }
            self.restore_window(outgoing, size).await?;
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
            result = self.upload((first, size), pending, packets, from_client, sink, outgoing) => result,
            result = self.download(stream, from_server, outgoing) => result,
        }
    }

    async fn upload(
        &self,
        (mut data, mut size): (Bytes, usize),
        mut pending: mpsc::Receiver<Bytes>,
        mut packets: Packets,
        mut ciphers: Ciphers,
        mut sink: SplitSink<Socket, tungstenite::Message>,
        outgoing: &mpsc::Sender<Message>,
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
            self.restore_window(outgoing, size).await?;
            data = next_pending(&mut pending).await?;
            size = data.len();
        }
    }

    async fn download(
        &self,
        mut stream: SplitStream<Socket>,
        mut ciphers: Ciphers,
        outgoing: &mpsc::Sender<Message>,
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
                let size = buffer.len().min(DOWN_FRAME).min(available as usize);
                self.send_window
                    .send_modify(|window| *window -= size as u32);
                let frame = frame::encode(frame::DATA, self.sid, &buffer[..size]);
                outgoing.send(Message::Binary(frame)).await?;
                buffer.advance(size);
            }
        }
        Ok(())
    }

    /// 数据处理完毕，允许客户端继续发送同样多的字节。
    async fn restore_window(
        &self,
        outgoing: &mpsc::Sender<Message>,
        size: usize,
    ) -> anyhow::Result<()> {
        let size = size as u32;
        self.receive_window.fetch_add(size, Relaxed);
        let frame = frame::encode(frame::WINDOW, self.sid, &size.to_be_bytes());
        Ok(outgoing.send(Message::Binary(frame)).await?)
    }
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

/// 唯一的客户端写入方，同时负责定期发送 ping。
async fn write_client(
    sink: &mut SplitSink<WebSocket, Message>,
    mut outgoing: mpsc::Receiver<Message>,
) -> Result<(), axum::Error> {
    let mut ping = interval_at(Instant::now() + PING_INTERVAL, PING_INTERVAL);
    loop {
        tokio::select! {
            message = outgoing.recv() => {
                let Some(message) = message else { return Ok(()) };
                sink.feed(message).await?;
                while let Ok(message) = outgoing.try_recv() {
                    sink.feed(message).await?;
                }
                sink.flush().await?;
            }
            _ = ping.tick() => sink.send(Message::Ping(Bytes::new())).await?,
        }
    }
}
