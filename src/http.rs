//! HTTP 路由。不符合要求的请求一律交给伪装站点，与访问不存在的接口没有区别。

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State, WebSocketUpgrade, ws::rejection::WebSocketUpgradeRejection},
    http::{
        HeaderMap, HeaderName, Method, StatusCode,
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
            HOST, ORIGIN, REFERRER_POLICY, SEC_WEBSOCKET_PROTOCOL, X_CONTENT_TYPE_OPTIONS,
        },
    },
    response::{IntoResponse, Response},
    routing::{any, get},
};

use crate::{
    auth::{Auth, TokenKind, now},
    config::Config,
    fallback::Fallback,
    frame::{self, Frame},
    lease::{Leases, Rejection},
    link, page, session,
    upstream::{READ_BUFFER, Upstream},
};

const LINK_PROTOCOL: &str = "events.v1";
const LANE_PROTOCOL: &str = "tproxy-lane-v1";
const OCTET_STREAM: &str = "application/octet-stream";
const BINARY_HEADERS: [(HeaderName, &str); 2] =
    [(CONTENT_TYPE, OCTET_STREAM), (CACHE_CONTROL, "no-store")];
/// 创建 session 时客户端发送的固定握手帧：类型 0x10，长度 1，协议版本 1。
const HELLO: [u8; 9] = [0x10, 0, 0, 0, 0, 0, 0, 1, 1];

struct App {
    key: [u8; 16],
    auth: Arc<Auth>,
    leases: Arc<Leases>,
    upstream: Arc<Upstream>,
    fallback: Fallback,
    api_prefix: String,
}

pub fn router(config: &Config, upstream: Upstream) -> Router {
    let app = App {
        key: config.secret.key,
        auth: Arc::new(Auth::new(config.boot.clone(), &config.secret.bridge_key)),
        leases: Arc::default(),
        upstream: Arc::new(upstream),
        fallback: Fallback::new(config.fallback.clone()),
        api_prefix: config.api_prefix.clone(),
    };
    // 以 `any(fallback)` 打底：axum 默认会在方法不匹配时返回 405，暴露接口的存在。
    let hidden = || any(fallback);
    let prefix = &config.api_prefix;
    let mut router = Router::new()
        .route("/", hidden().get(index))
        .route(
            &format!("{prefix}/bootstrap"),
            hidden().post(bootstrap).delete(delete_session),
        )
        .route(&format!("{prefix}/stream"), hidden().get(open_link));
    if config.legacy_api {
        router = router
            .route(
                "/api/v1/session",
                hidden().post(create_session).delete(delete_session),
            )
            .route("/api/v1/ws", hidden().get(open_lane));
    }
    router.fallback(fallback).with_state(Arc::new(app))
}

/// 健康检查，在单独的端口上提供。
pub fn health_router() -> Router {
    let headers = [(CONTENT_TYPE, "application/json; charset=utf-8")];
    Router::new().route("/health", get((headers, "{\"ok\":true}")))
}

async fn fallback(State(app): State<Arc<App>>, request: Request) -> Response {
    app.fallback.respond(request).await
}

/// 带有效 `bridge` 签名时返回桥接页面。
async fn index(State(app): State<Arc<App>>, request: Request) -> Response {
    let host = bridge_host(request.headers()).filter(|host| {
        request.method() == Method::GET
            && request
                .uri()
                .query()
                .and_then(|query| query.strip_prefix("bridge="))
                .is_some_and(|signature| app.auth.verify_bridge(signature, host))
    });
    let Some(host) = host else {
        // query 也原样转发：无效的 `bridge` 与其他任意参数得到相同的处理。
        return app.fallback.respond(request).await;
    };
    let token = app.auth.issue(TokenKind::Bootstrap, now());
    let page = page::render(&host, &app.api_prefix, &token);
    let headers = [
        (CONTENT_TYPE, "text/html; charset=utf-8"),
        (CONTENT_SECURITY_POLICY, &page.csp),
        (CACHE_CONTROL, "no-store"),
        (REFERRER_POLICY, "no-referrer"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    let permissions = [("permissions-policy", page::PERMISSIONS_POLICY)];
    (headers, permissions, page.body).into_response()
}

/// 桥接页面创建 session：请求正文是 HELLO 和 PAD 帧，响应正文是 WELCOME、TOKEN 和 PAD 帧。
async fn bootstrap(State(app): State<Arc<App>>, request: Request) -> Response {
    const MAX_BODY: usize = HELLO.len() + frame::HEADER_LEN + frame::MAX_PADDING;
    let is_hello = |body: Bytes| {
        body.starts_with(&HELLO)
            && frame::parse(body.slice(HELLO.len()..))
                .is_ok_and(|mut frames| frames.all(|frame| matches!(frame, Ok((_, Frame::Pad)))))
    };
    let token = match issue_session(&app, request, MAX_BODY, is_hello).await {
        Ok(token) => token,
        Err(response) => return response,
    };
    let mut body = frame::encode(frame::WELCOME, 0, &[]);
    frame::append(&mut body, frame::TOKEN, 0, token.as_bytes());
    frame::pad(&mut body);
    (BINARY_HEADERS, body).into_response()
}

/// Worker 版的创建 session 接口，正文没有填充，令牌在响应头中。
async fn create_session(State(app): State<Arc<App>>, request: Request) -> Response {
    let is_hello = |body: Bytes| body[..] == HELLO;
    let token = match issue_session(&app, request, HELLO.len(), is_hello).await {
        Ok(token) => token,
        Err(response) => return response,
    };
    let headers = [
        ("x-session-token", token.as_str()),
        ("x-carrier-mode", "websocket-lanes"),
    ];
    let welcome = frame::encode(frame::WELCOME, 0, &[]);
    (BINARY_HEADERS, headers, welcome).into_response()
}

/// 校验创建 session 的请求并签发令牌；不符合要求时返回伪装站点的响应。
async fn issue_session(
    app: &App,
    request: Request,
    max_body: usize,
    is_hello: impl FnOnce(Bytes) -> bool,
) -> Result<String, Response> {
    let now = now();
    let headers = request.headers();
    let binary = header(headers, CONTENT_TYPE)
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(OCTET_STREAM));
    let authorized = bearer(headers).is_some_and(|value| app.auth.may_create_session(value, now));
    // 先鉴权再读取正文，未授权的请求才能连同正文完整转发。
    if !binary || !authorized {
        return Err(app.fallback.respond(request).await);
    }
    let (mut parts, body) = request.into_parts();
    if !to_bytes(body, max_body).await.is_ok_and(is_hello) {
        parts.headers.remove(CONTENT_LENGTH);
        let request = Request::from_parts(parts, Body::empty());
        return Err(app.fallback.respond(request).await);
    }
    Ok(app.auth.issue(TokenKind::Session, now))
}

async fn delete_session(State(app): State<Arc<App>>, request: Request) -> Response {
    let now = now();
    let session =
        bearer(request.headers()).and_then(|token| app.auth.verify(TokenKind::Session, token, now));
    let Some(session) = session else {
        return app.fallback.respond(request).await;
    };
    app.leases.delete(session, now);
    StatusCode::NO_CONTENT.into_response()
}

/// 桥接页面打开一条多路复用连接。
async fn open_link(
    State(app): State<Arc<App>>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    request: Request,
) -> Response {
    let now = now();
    let session = link_token(request.headers())
        .filter(|_| same_origin(request.headers()))
        .and_then(|token| app.auth.verify(TokenKind::Session, token, now));
    let (Ok(upgrade), Some(session)) = (upgrade, session) else {
        return app.fallback.respond(request).await;
    };
    let guard = match app.leases.open_link(session, now) {
        Ok(guard) => guard,
        Err(rejection) => return rejected(rejection),
    };
    let (key, upstream, auth) = (app.key, app.upstream.clone(), app.auth.clone());
    accept(upgrade, LINK_PROTOCOL)
        .on_upgrade(move |socket| link::run(socket, key, upstream, auth, guard))
}

/// Worker 版的接口，每条 lane 使用一个 WebSocket。
async fn open_lane(
    State(app): State<Arc<App>>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    request: Request,
) -> Response {
    let now = now();
    let lane = lane_request(request.headers())
        .filter(|_| same_origin(request.headers()))
        .and_then(|(protocol, token, sid)| {
            let session = app.auth.verify(TokenKind::Session, token, now)?;
            Some((protocol, session, sid))
        });
    let (Ok(upgrade), Some((protocol, session, sid))) = (upgrade, lane) else {
        return app.fallback.respond(request).await;
    };
    let guard = match app.leases.open_lane(session, sid, now) {
        Ok(guard) => guard,
        Err(rejection) => return rejected(rejection),
    };
    let (key, upstream) = (app.key, app.upstream.clone());
    accept(upgrade, protocol)
        .on_upgrade(move |socket| session::run(socket, sid, key, upstream, guard))
}

fn accept(upgrade: WebSocketUpgrade, protocol: &str) -> WebSocketUpgrade {
    upgrade
        .protocols([protocol.to_owned()])
        .max_message_size(frame::MAX_MESSAGE)
        .max_frame_size(frame::MAX_MESSAGE)
        .read_buffer_size(READ_BUFFER)
}

/// 只有持有效令牌的客户端才会得到这些状态码。
fn rejected(rejection: Rejection) -> Response {
    match rejection {
        Rejection::Full => StatusCode::SERVICE_UNAVAILABLE,
        Rejection::Conflict => StatusCode::CONFLICT,
    }
    .into_response()
}

fn protocol_offers(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .flat_map(|value| value.to_str().unwrap_or_default().split(','))
        .map(str::trim)
        .filter(|offer| !offer.is_empty())
}

/// 浏览器不能给 WebSocket 请求加自定义头，因此令牌作为第二个子协议传递；服务器只选择第一个。
fn link_token(headers: &HeaderMap) -> Option<&str> {
    let mut offers = protocol_offers(headers);
    let (LINK_PROTOCOL, token) = (offers.next()?, offers.next()?) else {
        return None;
    };
    offers.next().is_none().then_some(token)
}

/// 从唯一的子协议 `tproxy-lane-v1.<token>.<sid>` 中取出 lane 参数。
fn lane_request(headers: &HeaderMap) -> Option<(&str, &str, u32)> {
    let mut offers = protocol_offers(headers);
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

fn header(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    headers.get(name)?.to_str().ok()
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    header(headers, AUTHORIZATION)?
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty() && !token.contains(char::is_whitespace))
}

/// 浏览器请求的来源必须是本站；非浏览器客户端没有 Origin 头。
/// TLS 由反向代理终止，因此浏览器看到的来源总是 `https`，并且不带默认端口。
fn same_origin(headers: &HeaderMap) -> bool {
    if !headers.contains_key(ORIGIN) {
        return true;
    }
    let origin = header(headers, ORIGIN).and_then(|origin| origin.strip_prefix("https://"));
    let host = header(headers, HOST).map(|host| host.strip_suffix(":443").unwrap_or(host));
    origin
        .zip(host)
        .is_some_and(|(origin, host)| origin.eq_ignore_ascii_case(host))
}

/// 取出 `Host` 中的域名，去掉端口和末尾的点；不是合法域名时返回 `None`。
fn bridge_host(headers: &HeaderMap) -> Option<String> {
    let host = header(headers, HOST)?;
    let name = host.split_once(':').map_or(host, |(name, _)| name);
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
    valid.then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(name: HeaderName, value: &str) -> HeaderMap {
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
    fn checks_origin() {
        let check = |host: &str, origin: &str| {
            let mut headers = headers(HOST, host);
            headers.insert(ORIGIN, HeaderValue::from_bytes(origin.as_bytes()).unwrap());
            same_origin(&headers)
        };
        assert!(check("a.example", "https://a.example"));
        assert!(check("A.Example:443", "https://a.example"));
        assert!(check("a.example:8443", "https://a.example:8443"));
        for (host, origin) in [
            ("a.example", "http://a.example"),
            ("a.example", "https://b.example"),
            ("a.example", "https://a.example.evil"),
            ("a.example", "https://a.example:8443"),
            ("a.example:8443", "https://a.example"),
            ("a.example", "a.example"),
            ("a.example", "null"),
            ("a.example", "https://é.example"),
            ("a.example", ""),
        ] {
            assert!(!check(host, origin), "{host} {origin}");
        }

        assert!(same_origin(&headers(HOST, "a.example")));
        assert!(!same_origin(&headers(ORIGIN, "https://a.example")));
        assert!(!same_origin(&headers(ORIGIN, "https://")));
    }

    #[test]
    fn parses_link_protocol() {
        let parse = |value: &str| {
            let headers = headers(SEC_WEBSOCKET_PROTOCOL, value);
            link_token(&headers).map(str::to_owned)
        };
        assert_eq!(parse("events.v1, token").as_deref(), Some("token"));
        for bad in ["", "events.v1", "token, events.v1", "events.v1, a, b"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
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
