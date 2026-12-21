//! HTTP 路由。除下列接口外，任何不符合要求的请求都返回空的 404。

use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, State, WebSocketUpgrade, rejection::BytesRejection,
        ws::rejection::WebSocketUpgradeRejection,
    },
    http::{
        HeaderMap, Method, StatusCode, Uri,
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, ORIGIN,
            REFERRER_POLICY, SEC_WEBSOCKET_PROTOCOL, X_CONTENT_TYPE_OPTIONS,
        },
    },
    response::{IntoResponse, Response},
    routing::any,
};

use crate::{
    auth::{Auth, TokenKind, now},
    config::Config,
    frame,
    lease::{Leases, Rejection},
    page, session,
    upstream::{READ_BUFFER, Upstream},
};

const HTML: &str = "text/html; charset=utf-8";
const PLACEHOLDER: &str = "<!doctype html><meta charset=\"utf-8\"><title>Connection</title>";
const LANE_PROTOCOL: &str = "tproxy-lane-v1";
/// 创建 session 时客户端发送的固定握手帧：类型 0x10，长度 1，协议版本 1。
const HELLO: [u8; 9] = [0x10, 0, 0, 0, 0, 0, 0, 1, 1];

struct App {
    key: [u8; 16],
    auth: Auth,
    leases: Arc<Leases>,
    upstream: Arc<Upstream>,
}

pub fn router(config: &Config, upstream: Upstream) -> Router {
    let app = App {
        key: config.secret.key,
        auth: Auth::new(config.boot.clone(), config.secret.bridge_key.clone()),
        leases: Arc::default(),
        upstream: Arc::new(upstream),
    };
    // 以 `any(not_found)` 打底：axum 默认会在方法不匹配时附带 Allow 头，暴露接口的存在。
    let hidden = || any(not_found);
    Router::new()
        .route("/", hidden().get(index))
        .route("/health", any(health))
        .route(
            "/api/v1/session",
            hidden().post(create_session).delete(delete_session),
        )
        .route("/api/v1/ws", hidden().get(open_lane))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(1024))
        .with_state(Arc::new(app))
}

async fn not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

async fn health() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "application/json; charset=utf-8")],
        "{\"ok\":true}",
    )
}

/// 带有效 `bridge` 签名时返回桥接页面，否则返回占位页面。
async fn index(
    State(app): State<Arc<App>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let host = bridge_host(&headers).filter(|host| {
        method == Method::GET
            && uri
                .query()
                .and_then(|query| query.strip_prefix("bridge="))
                .is_some_and(|signature| app.auth.verify_bridge(signature, host))
    });
    let Some(host) = host else {
        return ([(CONTENT_TYPE, HTML)], PLACEHOLDER).into_response();
    };
    let page = page::render(&host, &app.auth.issue(TokenKind::Bootstrap, now()));
    let headers = [
        (CONTENT_TYPE, HTML),
        (CONTENT_SECURITY_POLICY, &page.csp),
        (CACHE_CONTROL, "no-store"),
        (REFERRER_POLICY, "no-referrer"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    let permissions = [("permissions-policy", page::PERMISSIONS_POLICY)];
    (headers, permissions, page.body).into_response()
}

async fn create_session(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let now = now();
    let binary = header(&headers, CONTENT_TYPE).is_some_and(|value| {
        value
            .trim()
            .eq_ignore_ascii_case("application/octet-stream")
    });
    let authorized = bearer(&headers).is_some_and(|value| app.auth.may_create_session(value, now));
    if !binary || !authorized || !body.is_ok_and(|body| body[..] == HELLO) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let token = app.auth.issue(TokenKind::Session, now);
    (
        [
            (CONTENT_TYPE, "application/octet-stream"),
            (CACHE_CONTROL, "no-store"),
        ],
        [
            ("x-session-token", token.as_str()),
            ("x-carrier-mode", "websocket-lanes"),
        ],
        frame::encode(frame::WELCOME, 0, &[]),
    )
        .into_response()
}

async fn delete_session(State(app): State<Arc<App>>, headers: HeaderMap) -> StatusCode {
    let now = now();
    let session = bearer(&headers)
        .and_then(|token| Some((token, app.auth.verify(TokenKind::Session, token, now)?)));
    let Some((token, expires)) = session else {
        return StatusCode::NOT_FOUND;
    };
    app.leases.delete(token, expires, now);
    StatusCode::NO_CONTENT
}

async fn open_lane(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let now = now();
    let Ok(upgrade) = upgrade else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if headers.contains_key(ORIGIN) && header(&headers, ORIGIN) != origin(&headers).as_deref() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let request = lane_request(&headers).and_then(|(protocol, token, sid)| {
        let expires = app.auth.verify(TokenKind::Session, token, now)?;
        Some((protocol, token, sid, expires))
    });
    let Some((protocol, token, sid, expires)) = request else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let guard = match app.leases.open(token, expires, sid, now) {
        Ok(guard) => guard,
        Err(Rejection::Full) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(Rejection::Conflict) => return StatusCode::CONFLICT.into_response(),
    };
    let (key, upstream) = (app.key, app.upstream.clone());
    upgrade
        .protocols([protocol.to_owned()])
        .max_message_size(frame::MAX_MESSAGE)
        .max_frame_size(frame::MAX_MESSAGE)
        .read_buffer_size(READ_BUFFER)
        .on_upgrade(move |socket| session::run(socket, key, upstream, guard))
}

/// 从唯一的子协议 `tproxy-lane-v1.<token>.<sid>` 中取出 lane 参数。
fn lane_request(headers: &HeaderMap) -> Option<(&str, &str, u32)> {
    let mut offers = headers
        .get_all(SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .flat_map(|value| value.to_str().unwrap_or_default().split(','))
        .map(str::trim)
        .filter(|offer| !offer.is_empty());
    let protocol = offers.next()?;
    if offers.next().is_some() {
        return None;
    }
    let mut parts = protocol.split('.');
    let (kind, token, sid) = (parts.next()?, parts.next()?, parts.next()?);
    if kind != LANE_PROTOCOL || parts.next().is_some() {
        return None;
    }
    let canonical = sid.bytes().all(|b| b.is_ascii_digit()) && !sid.starts_with('0');
    let sid = sid.parse().ok().filter(|sid| *sid <= 0xff_ffff)?;
    canonical.then_some((protocol, token, sid))
}

fn header(headers: &HeaderMap, name: axum::http::HeaderName) -> Option<&str> {
    headers.get(name)?.to_str().ok()
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    header(headers, AUTHORIZATION)?
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty() && !token.contains(char::is_whitespace))
}

/// 浏览器看到的来源。TLS 由反向代理终止，因此总是 `https`。
fn origin(headers: &HeaderMap) -> Option<String> {
    let host = header(headers, HOST)?.to_ascii_lowercase();
    Some(format!(
        "https://{}",
        host.strip_suffix(":443").unwrap_or(&host)
    ))
}

/// 取出 `Host` 中的域名，去掉端口和末尾的点；不是合法域名时返回 `None`。
fn bridge_host(headers: &HeaderMap) -> Option<String> {
    let host = header(headers, HOST)?.to_ascii_lowercase();
    let name = host.split_once(':').map_or(&host[..], |(name, _)| name);
    let name = name.strip_suffix('.').unwrap_or(name);
    let valid = name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    valid.then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(name: axum::http::HeaderName, value: &str) -> HeaderMap {
        HeaderMap::from_iter([(name, value.parse().unwrap())])
    }

    #[test]
    fn parses_bridge_host() {
        let host = |value: &str| bridge_host(&headers(HOST, value));
        assert_eq!(
            host("Proxy.Example.com:8443").as_deref(),
            Some("proxy.example.com")
        );
        assert_eq!(host("a.b.").as_deref(), Some("a.b"));
        for bad in [
            "localhost",
            "[::1]:80",
            "a..b",
            "-a.b",
            "a-.b",
            "a_b.c",
            "",
            "a.b..",
        ] {
            assert_eq!(host(bad), None, "{bad}");
        }
        assert_eq!(host(&format!("{}.com", "a".repeat(64))), None);
    }

    #[test]
    fn parses_lane_protocol() {
        let sid = |value: &str| {
            lane_request(&headers(SEC_WEBSOCKET_PROTOCOL, value)).map(|(_, _, sid)| sid)
        };
        assert_eq!(sid("tproxy-lane-v1.token.1"), Some(1));
        assert_eq!(sid(" tproxy-lane-v1.token.16777215 ,"), Some(0xff_ffff));
        for bad in [
            "",
            "tproxy-lane-v1.token",
            "tproxy-lane-v1.token.0",
            "tproxy-lane-v1.token.01",
            "tproxy-lane-v1.token.+1",
            "tproxy-lane-v1.token.16777216",
            "tproxy-lane-v1.token.1.2",
            "tproxy-lane-v2.token.1",
            "tproxy-lane-v1.token.1, other",
        ] {
            assert_eq!(sid(bad), None, "{bad}");
        }
    }
}
