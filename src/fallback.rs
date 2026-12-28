//! 伪装站点：不属于代理的请求全部原样转发到真实网站，由它决定响应内容。
//!
//! 代理接口鉴权失败时也走这里，因此探测者看到的始终是同一个网站。

use std::time::Duration;

use anyhow::Context;
use axum::{
    body::Body,
    extract::Request,
    http::{
        HeaderMap, HeaderName, StatusCode, Uri, Version,
        header::{
            CONNECTION, CONTENT_TYPE, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER,
            TRANSFER_ENCODING, UPGRADE, X_CONTENT_TYPE_OPTIONS,
        },
        uri::{Authority, Scheme},
    },
    response::{IntoResponse, Response},
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Fallback {
    site: Option<Authority>,
    client: Client<HttpConnector, Body>,
}

impl Fallback {
    /// `site` 是伪装站点的地址；为 `None` 时所有请求都得到同样的 404。
    pub fn new(site: Option<Authority>) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        connector.set_nodelay(true);
        // 站点就在本机，每次新建连接即可，不必处理空闲连接被对方关闭的竞争。
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .http1_preserve_header_case(true)
            .build(connector);
        Self { site, client }
    }

    pub async fn respond(&self, request: Request) -> Response {
        let Some(site) = &self.site else {
            return not_found();
        };
        match self.forward(site, request).await {
            Ok(response) => response,
            Err(error) => {
                // 不记录 URI：其中可能带有 bridge 签名。
                tracing::warn!("伪装站点 {site} 没有响应：{error:#}");
                StatusCode::BAD_GATEWAY.into_response()
            }
        }
    }

    async fn forward(&self, site: &Authority, request: Request) -> anyhow::Result<Response> {
        let (mut parts, body) = request.into_parts();
        let path = parts.uri.path_and_query().context("请求没有路径")?;
        // 保留客户端的 Host 头，站点据此选择虚拟主机和生成链接。
        parts.uri = Uri::builder()
            .scheme(Scheme::HTTP)
            .authority(site.clone())
            .path_and_query(path.clone())
            .build()?;
        parts.version = Version::HTTP_11;
        parts.headers = end_to_end(&parts.headers);
        let request = Request::from_parts(parts, body);

        let mut response = self.client.request(request).await?;
        *response.version_mut() = Version::HTTP_11;
        *response.headers_mut() = end_to_end(response.headers());
        // 转成长度未知的流，否则 axum 会给 HEAD、304 等没有正文的响应补上 Content-Length: 0。
        Ok(response.map(|body| Body::from_stream(Body::new(body).into_data_stream())))
    }
}

/// 没有配置伪装站点时的响应，与 Go 标准库 `http.NotFound` 相同，常见于各种后端服务。
fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        "404 page not found\n",
    )
        .into_response()
}

/// 去掉只对单段连接有效的头。重新收集而不是逐个删除，因为 `HeaderMap::remove` 会打乱顺序。
fn end_to_end(headers: &HeaderMap) -> HeaderMap {
    let listed: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|value| value.to_str().unwrap_or_default().split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    let single_hop = |name: &HeaderName| {
        [
            CONNECTION,
            PROXY_AUTHENTICATE,
            PROXY_AUTHORIZATION,
            TE,
            TRAILER,
            TRANSFER_ENCODING,
            UPGRADE,
        ]
        .contains(name)
            || matches!(name.as_str(), "keep-alive" | "proxy-connection")
            || listed.iter().any(|listed| listed == name.as_str())
    };
    headers
        .iter()
        .filter(|(name, _)| !single_hop(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_order_and_duplicates_of_end_to_end_headers() {
        let headers: HeaderMap = [
            ("connection", "keep-alive, X-Hop"),
            ("server", "nginx"),
            ("keep-alive", "timeout=5"),
            ("set-cookie", "a=1"),
            ("set-cookie", "b=2"),
            ("x-hop", "1"),
            ("transfer-encoding", "chunked"),
            ("etag", "\"1\""),
            ("vary", "accept-encoding"),
        ]
        .map(|(name, value)| (HeaderName::from_static(name), value.parse().unwrap()))
        .into_iter()
        .collect();
        let kept = end_to_end(&headers);
        let kept: Vec<_> = kept
            .iter()
            .map(|(name, value)| (name.as_str(), value.to_str().unwrap()))
            .collect();
        assert_eq!(
            kept,
            [
                ("server", "nginx"),
                ("set-cookie", "a=1"),
                ("set-cookie", "b=2"),
                ("etag", "\"1\""),
                ("vary", "accept-encoding"),
            ]
        );
    }
}
