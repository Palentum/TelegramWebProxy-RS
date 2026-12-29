use std::io::IsTerminal;

use anyhow::Context;
use axum::serve::ListenerExt;
use telegram_webproxy::{config::Config, http, server, upstream::Upstream};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};
use tracing_subscriber::EnvFilter;

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_ansi(std::io::stdout().is_terminal())
        .init();

    let config = Config::from_env()?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("无法监听 {}", config.listen))?;
    if let Some(address) = config.health_listen {
        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("无法监听 {address}"))?;
        tokio::spawn(async move { axum::serve(listener, http::health_router()).await });
    }
    if config.fallback.is_none() {
        tracing::warn!("没有设置 FALLBACK_UPSTREAM：网站的所有页面都是 404，容易引起怀疑");
    }
    tracing::info!(listen = %listener.local_addr()?, "服务已启动");

    let listener = listener.tap_io(|stream| {
        let _ = stream.set_nodelay(true);
    });
    let mut terminate = signal(SignalKind::terminate())?;
    let shutdown = async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        tracing::info!("收到退出信号");
    };
    let router = http::router(&config, Upstream::telegram());
    server::serve(listener, router, shutdown).await;
    Ok(())
}
