//! 环境变量配置。

use std::net::SocketAddr;

use anyhow::{Context, bail};

const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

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
        let listen = get("LISTEN").unwrap_or_else(|| DEFAULT_LISTEN.to_owned());
        Ok(Self {
            secret: Secret::parse(&get("SECRET").context("缺少环境变量 SECRET")?)?,
            boot: get("BOOT").context("缺少环境变量 BOOT")?,
            listen: listen
                .parse()
                .with_context(|| format!("LISTEN 不是有效的 IP:端口：{listen}"))?,
        })
    }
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

        assert!(load(&[("SECRET", HEX)]).is_err());
        assert!(load(&[("SECRET", HEX), ("BOOT", "  ")]).is_err());
        assert!(load(&[("BOOT", "boot")]).is_err());
        assert!(load(&[("SECRET", HEX), ("BOOT", "b"), ("LISTEN", "8080")]).is_err());
    }
}
