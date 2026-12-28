//! HTTP/1 服务循环。
//!
//! 不使用 `axum::serve`，因为它总是把响应头的名称改成小写。伪装站点返回的 `ETag` 等
//! 头经过转发后会变成 `etag`，与 nginx 自己提供的网站不同，可以据此识别。

use std::pin::pin;

use axum::{Router, serve::Listener};
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use tokio::sync::watch;

/// 提供服务，直到 `shutdown` 完成且正在处理的请求全部结束。已升级的 WebSocket 不在等待之列。
pub async fn serve(
    mut listener: impl Listener,
    router: Router,
    shutdown: impl Future<Output = ()>,
) {
    let mut http = http1::Builder::new();
    // 转发的响应使用站点原本的写法，其余响应使用 `Content-Type` 这样的常见写法。
    http.preserve_header_case(true).title_case_headers(true);
    // 每个连接持有一个接收端：收到消息时停止接受新请求，处理完毕后释放。
    let (stop, stopping) = watch::channel(());

    let mut shutdown = pin!(shutdown);
    loop {
        let stream = tokio::select! {
            () = &mut shutdown => break,
            (stream, _) = listener.accept() => stream,
        };
        let service = TowerToHyperService::new(router.clone());
        let connection = http
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades();
        let mut stopping = stopping.clone();
        tokio::spawn(async move {
            let mut connection = pin!(connection);
            let result = tokio::select! {
                result = &mut connection => result,
                _ = stopping.changed() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            };
            if let Err(error) = result {
                tracing::debug!("客户端连接异常结束：{error}");
            }
        });
    }

    drop((listener, stopping));
    stop.send_replace(());
    stop.closed().await;
}
