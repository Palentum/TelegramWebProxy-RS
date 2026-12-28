//! 环境变量配置。

use std::net::SocketAddr;

use anyhow::{Context, bail, ensure};
use axum::http::{Uri, uri::Authority};

const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
const DEFAULT_API_PREFIX: &str = "/events";

/// MTProto 代理密钥。
#[derive(Clone)]
pub struct Secret {
    /// 混淆层使用的 16 字节密钥。
    pub key: [u8; 16],
    /// 计算 bridge 校验值的密钥；`dd` 格式的 secret 会连同前缀字节一起参与计算。
    pub bridge_key: Vec<u8>,
}

impl Secret {
    /// 接受 32 位十六进制，或带 `dd` / `ee` / `ef` 前缀的 34 位十六进制。
    pub fn parse(value: &str) -> anyhow::Result<Self> {
        let text = value.trim().to_ascii_lowercase();
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("SECRET 只能包含十六进制字符");
        }
        let (prefix, body) = match text.len() {
            32 => ("", text.as_str()),
            34 => text.split_at(2),
            _ => bail!("SECRET 应为 32 位十六进制，或带 dd/ee/ef 前缀的 34 位十六进制"),
        };
        if !matches!(prefix, "" | "dd" | "ee" | "ef") {
            bail!("SECRET 的前缀只能是 dd、ee 或 ef");
        }

        let mut key = [0; 16];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&body[i * 2..i * 2 + 2], 16)?;
        }
        let mut bridge_key = Vec::with_capacity(17);
        if prefix == "dd" {
            bridge_key.push(0xdd);
        }
        bridge_key.extend_from_slice(&key);
        Ok(Self { key, bridge_key })
    }
}

#[derive(Clone)]
pub struct Config {
    pub secret: Secret,
    pub boot: String,
    pub listen: SocketAddr,
    /// 伪装站点的地址，不属于代理的请求都转发到这里。
    pub fallback: Option<Authority>,
    /// 健康检查的监听地址。它不在主端口上提供，以免被外网探测到。
    pub health_listen: Option<SocketAddr>,
    /// 桥接页面所用接口的路径前缀，以 `/` 开头，末尾没有 `/`。
    pub api_prefix: String,
    /// 是否同时提供 Worker 版的 `/api/v1/*` 接口。
    pub legacy_api: bool,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let get = |name: &str| {
            lookup(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let address = |name: &str, value: String| {
            value
                .parse::<SocketAddr>()
                .with_context(|| format!("{name} 不是有效的 IP:端口：{value}"))
        };
        let listen = get("LISTEN").unwrap_or_else(|| DEFAULT_LISTEN.to_owned());
        let listen = address("LISTEN", listen)?;
        let fallback = get("FALLBACK_UPSTREAM")
            .map(|value| {
                parse_site(&value).with_context(|| format!("FALLBACK_UPSTREAM 无效：{value}"))
            })
            .transpose()?;
        if fallback
            .as_ref()
            .is_some_and(|site| site.as_str() == listen.to_string())
        {
            bail!("FALLBACK_UPSTREAM 不能指向 LISTEN 自身");
        }
        Ok(Self {
            secret: Secret::parse(&get("SECRET").context("缺少环境变量 SECRET")?)?,
            boot: get("BOOT").context("缺少环境变量 BOOT")?,
            listen,
            fallback,
            health_listen: get("HEALTH_LISTEN")
                .map(|value| address("HEALTH_LISTEN", value))
                .transpose()?,
            api_prefix: get("API_PREFIX")
                .map_or_else(|| Ok(DEFAULT_API_PREFIX.to_owned()), parse_prefix)?,
            legacy_api: match get("LEGACY_API").as_deref() {
                None | Some("0") => false,
                Some("1") => true,
                Some(value) => bail!("LEGACY_API 只能是 0 或 1：{value}"),
            },
        })
    }
}

/// 前缀会原样写进路由和桥接页面的脚本，因此只允许不需要转义的字符。
fn parse_prefix(value: String) -> anyhow::Result<String> {
    let valid = value.strip_prefix('/').is_some_and(|path| {
        path.split('/').all(|segment| {
            segment.starts_with(|c: char| c.is_ascii_alphanumeric())
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
    });
    ensure!(
        valid,
        "API_PREFIX 应形如 /events，只能包含字母、数字和 - _ .：{value}"
    );
    Ok(value)
}

/// 站点收到的是原始路径，因此地址中不能再带路径。
fn parse_site(value: &str) -> anyhow::Result<Authority> {
    let uri: Uri = value.parse()?;
    ensure!(
        uri.scheme_str() == Some("http") && uri.path() == "/" && uri.query().is_none(),
        "格式应为 http://主机:端口"
    );
    uri.into_parts().authority.context("缺少主机")
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "000102030405060708090a0b0c0d0e0f";

    #[test]
    fn secret_formats() {
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        for (text, bridge_len) in [
            (HEX.to_owned(), 16),
            (format!("  DD{}\n", HEX.to_uppercase()), 17),
            (format!("ee{HEX}"), 16),
            (format!("ef{HEX}"), 16),
        ] {
            let secret = Secret::parse(&text).unwrap();
            assert_eq!(secret.key, key);
            assert_eq!(secret.bridge_key.len(), bridge_len);
            assert!(secret.bridge_key.ends_with(&key));
        }
        for bad in [
            "",
            "00",
            &format!("aa{HEX}"),
            &format!("{HEX}00ff"),
            &"g".repeat(32),
        ] {
            assert!(Secret::parse(bad).is_err(), "{bad}");
        }
        assert!(Secret::parse(&"é".repeat(16)).is_err());
    }

    #[test]
    fn required_and_default_values() {
        let load = |vars: &[(&str, &str)]| {
            Config::from_lookup(|name| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.to_string())
            })
        };
        let config = load(&[("SECRET", HEX), ("BOOT", " boot ")]).unwrap();
        assert_eq!(config.boot, "boot");
        assert_eq!(config.listen.to_string(), DEFAULT_LISTEN);
        assert!(config.fallback.is_none() && config.health_listen.is_none());

        assert!(load(&[("SECRET", HEX)]).is_err());
        assert!(load(&[("SECRET", HEX), ("BOOT", "  ")]).is_err());
        assert!(load(&[("BOOT", "boot")]).is_err());
        assert!(load(&[("SECRET", HEX), ("BOOT", "b"), ("LISTEN", "8080")]).is_err());

        let with = |name, value| load(&[("SECRET", HEX), ("BOOT", "b"), (name, value)]);
        let health = with("HEALTH_LISTEN", "127.0.0.1:9").unwrap().health_listen;
        assert_eq!(health, Some("127.0.0.1:9".parse().unwrap()));
        assert!(with("HEALTH_LISTEN", "9").is_err());

        assert_eq!(config.api_prefix, "/events");
        assert!(!config.legacy_api);
        for value in ["/a", "/app/live-sync_1.2"] {
            assert_eq!(with("API_PREFIX", value).unwrap().api_prefix, value);
        }
        for bad in [
            "/", "events", "/a/", "//a", "/a b", "/{a}", "/a\"", "/..", "/a?b",
        ] {
            assert!(with("API_PREFIX", bad).is_err(), "{bad}");
        }
        assert!(with("LEGACY_API", "1").unwrap().legacy_api);
        assert!(!with("LEGACY_API", "0").unwrap().legacy_api);
        assert!(with("LEGACY_API", "yes").is_err());

        for (value, site) in [
            ("http://127.0.0.1:8081", "127.0.0.1:8081"),
            ("http://site:80/", "site:80"),
        ] {
            let config = with("FALLBACK_UPSTREAM", value).unwrap();
            assert_eq!(config.fallback.unwrap().as_str(), site);
        }
        for bad in [
            "127.0.0.1:8081",
            "/var/www",
            "https://example.com",
            "http://127.0.0.1:8081/blog",
            "http://127.0.0.1:8081/?a",
            &format!("http://{DEFAULT_LISTEN}"),
        ] {
            assert!(with("FALLBACK_UPSTREAM", bad).is_err(), "{bad}");
        }
    }
}
