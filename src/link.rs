//! 多路复用连接：桥接页面的一个 WebSocket 承载同一 session 的多条 lane。
//!
//! 服务器每隔一段随机时间在连接上下发新的 session 令牌。这样只要页面还有连接，令牌就不会过期；
//! 浏览器不会把 ping 告诉脚本，页面也靠它判断连接是否已经中断。

use std::{collections::HashMap, ops::RangeInclusive, panic::resume_unwind, sync::Arc};

use axum::extract::ws::{Message, WebSocket};
use bytes::{Bytes, BytesMut};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use tokio::{
    sync::mpsc,
    task::{AbortHandle, JoinSet},
    time::{Instant, sleep},
};

use crate::{
    auth::{Auth, now},
    frame::{self, Frame, Violation},
    lease::Guard,
    session::{self, End, Lane, MAX_PENDING, Reader, ping_payload, random_millis},
    upstream::Upstream,
};

/// 桥接页面把整个 session 限制在 128 条；留出余量，因为页面可能先于服务器得知 lane 已结束。
const MAX_LANES: usize = 256;
/// 等待写入客户端的消息数。所有 lane 共用一个队列，太长会让小消息排在大量下载数据后面。
const OUTGOING: usize = 4;
/// 下发令牌的间隔（毫秒），每次重新选取。
/// 上限低于 60 秒，即 nginx 默认的 `proxy_read_timeout`；页面在两次最长间隔后判定连接中断。
const TOKEN_INTERVAL_MS: RangeInclusive<u32> = 25_000..=55_000;

pub async fn run(
    socket: WebSocket,
    key: [u8; 16],
    upstream: Arc<Upstream>,
    auth: Arc<Auth>,
    guard: Guard,
) {
    let (mut sink, mut stream) = socket.split();
    let (outgoing_tx, outgoing_rx) = mpsc::channel(OUTGOING);
    let mut link = Link {
        key,
        upstream,
        outgoing: outgoing_tx,
        lanes: HashMap::new(),
        tasks: JoinSet::new(),
    };
    let new_token = || auth.renew(guard.session(), now());
    let end = tokio::select! {
        () = guard.deleted() => End::Deleted,
        Err(end) = link.read_client(&mut stream) => end,
        _ = write_client(&mut sink, outgoing_rx, new_token) => End::Write,
    };
    tracing::debug!(lanes = link.lanes.len(), ?end, "连接关闭");
    drop(link);
    drop(guard);
    session::close(sink, stream, end).await;
}

struct Link {
    key: [u8; 16],
    upstream: Arc<Upstream>,
    outgoing: mpsc::Sender<BytesMut>,
    lanes: HashMap<u32, Handle>,
    /// 每条 lane 一个任务，结束时返回流编号；随 `Link` 一起取消。
    tasks: JoinSet<u32>,
}

struct Handle {
    lane: Arc<Lane>,
    pending: mpsc::Sender<Bytes>,
    task: AbortHandle,
}

impl Link {
    /// 读取客户端的帧并分发给各条 lane，直到连接结束。这里同样不能等待上游。
    async fn read_client(&mut self, stream: &mut SplitStream<WebSocket>) -> Result<(), End> {
        let mut reader = Reader::new(stream);
        loop {
            let message = tokio::select! {
                Some(result) = self.tasks.join_next_with_id() => {
                    match result {
                        Ok((task, sid)) => {
                            // 客户端可能已经关闭这条 lane，并用同一编号打开了新的。
                            if self.lanes.get(&sid).is_some_and(|lane| lane.task.id() == task) {
                                self.lanes.remove(&sid);
                            }
                        }
                        Err(error) if error.is_panic() => resume_unwind(error.into_panic()),
                        Err(_) => {}
                    }
                    continue;
                }
                message = reader.next() => message?,
            };
            for frame in frame::parse(message)? {
                let (sid, frame) = frame?;
                match (frame, self.lanes.get(&sid)) {
                    (Frame::Pad, _) => {}
                    (Frame::Open, None) => self.open(sid)?,
                    (Frame::Open, Some(_)) => return Err(End::Violation),
                    (Frame::Data(data), Some(handle)) => {
                        handle.lane.enqueue(&handle.pending, data)?;
                    }
                    (Frame::Window(credit), Some(handle)) => handle.lane.grant(credit),
                    (Frame::Close, Some(handle)) => {
                        handle.task.abort();
                        self.lanes.remove(&sid);
                    }
                    // lane 已由服务器一侧结束，这些帧在客户端得知之前就已发出。
                    (Frame::Data(_) | Frame::Window(_) | Frame::Close, None) => {}
                }
            }
        }
    }

    fn open(&mut self, sid: u32) -> Result<(), Violation> {
        if sid == 0 || self.lanes.len() >= MAX_LANES {
            return Err(Violation);
        }
        let lane = Arc::new(Lane::new(sid));
        let (pending, pending_rx) = mpsc::channel(MAX_PENDING);
        let task = self.tasks.spawn({
            let (lane, key) = (lane.clone(), self.key);
            let (upstream, outgoing) = (self.upstream.clone(), self.outgoing.clone());
            async move {
                lane.forward(&key, &upstream, pending_rx, &outgoing).await;
                sid
            }
        });
        let handle = Handle {
            lane,
            pending,
            task,
        };
        self.lanes.insert(sid, handle);
        Ok(())
    }
}

/// 唯一的客户端写入方，同时负责定期下发令牌和 ping。
///
/// 两者一起发送：页面收到令牌说明下行畅通，服务器收到浏览器自动回复的 pong 说明上行畅通。
async fn write_client(
    sink: &mut SplitSink<WebSocket, Message>,
    mut outgoing: mpsc::Receiver<BytesMut>,
    new_token: impl Fn() -> String,
) -> Result<(), axum::Error> {
    let timer = sleep(random_millis(TOKEN_INTERVAL_MS));
    tokio::pin!(timer);
    let mut batch = Vec::with_capacity(OUTGOING);
    loop {
        tokio::select! {
            // 每次取出的数量有限，否则持续下载时轮不到下面的定时器。
            count = outgoing.recv_many(&mut batch, OUTGOING) => {
                if count == 0 {
                    return Ok(());
                }
                for mut message in batch.drain(..) {
                    frame::pad(&mut message);
                    sink.feed(Message::Binary(message.freeze())).await?;
                }
            }
            () = &mut timer => {
                let mut token = frame::encode(frame::TOKEN, 0, new_token().as_bytes());
                frame::pad(&mut token);
                sink.feed(Message::Binary(token.freeze())).await?;
                sink.feed(Message::Ping(ping_payload())).await?;
                timer.as_mut().reset(Instant::now() + random_millis(TOKEN_INTERVAL_MS));
            }
        }
        sink.flush().await?;
    }
}
