//! 无状态令牌和 bridge 链接校验。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const ID_LEN: usize = 12;
const BODY_LEN: usize = 4 + ID_LEN;
const TOKEN_LEN: usize = 32;
/// bridge 签名（完整的 HMAC-SHA256）编码后的长度。
const SIGNATURE_LEN: usize = 43;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// 嵌入桥接页面，用于换取 session 令牌。
    Bootstrap,
    /// 用于打开 lane 和结束 session。
    Session,
}

impl TokenKind {
    fn lifetime(self) -> Duration {
        match self {
            Self::Bootstrap => Duration::from_secs(2 * 60),
            Self::Session => SESSION_LIFETIME,
        }
    }
}

/// session 令牌的有效期。桥接页面有连接时会不断收到新令牌，见 `link`。
pub(crate) const SESSION_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// 令牌中的随机数。续期得到的令牌与原令牌编号相同，属于同一个 session。
pub type TokenId = [u8; ID_LEN];

/// 通过校验的令牌。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claims {
    pub id: TokenId,
    /// 到期时间（Unix 秒）。
    pub expires: u32,
}

/// 当前 Unix 时间。
pub fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// 令牌格式：4 字节到期时间（秒，大端）+ 12 字节编号 + 16 字节 HMAC，base64url 编码。
pub struct Auth {
    boot: String,
    // 以下是已经输入密钥和固定前缀的 HMAC 状态，每次使用时复制一份。
    bootstrap: HmacSha256,
    session: HmacSha256,
    bridge: HmacSha256,
}

impl Auth {
    pub fn new(boot: String, bridge_key: &[u8]) -> Self {
        Self {
            bootstrap: hmac(boot.as_bytes(), b"bootstrap\n"),
            session: hmac(boot.as_bytes(), b"session\n"),
            bridge: hmac(bridge_key, b"tdesktop-web-proxy-bridge-v1\n"),
            boot,
        }
    }

    pub fn issue(&self, kind: TokenKind, now: Duration) -> String {
        self.sign(kind, crate::random(), now)
    }

    /// 为已有的 session 签发有效期重新计算的令牌。
    pub fn renew(&self, session: TokenId, now: Duration) -> String {
        self.sign(TokenKind::Session, session, now)
    }

    fn sign(&self, kind: TokenKind, id: TokenId, now: Duration) -> String {
        let expires = (now + kind.lifetime()).as_millis().div_ceil(1000) as u32;
        let mut token = [0; TOKEN_LEN];
        token[..4].copy_from_slice(&expires.to_be_bytes());
        token[4..BODY_LEN].copy_from_slice(&id);
        let tag = self.tag(kind, &token[..BODY_LEN]);
        token[BODY_LEN..].copy_from_slice(&tag);
        URL_SAFE_NO_PAD.encode(token)
    }

    pub fn verify(&self, kind: TokenKind, token: &str, now: Duration) -> Option<Claims> {
        let mut raw = [0; TOKEN_LEN];
        // 过长的令牌放不进 `raw`，会返回错误。
        let len = URL_SAFE_NO_PAD.decode_slice(token, &mut raw).ok()?;
        if len != TOKEN_LEN {
            return None;
        }
        let (body, tag) = raw.split_at(BODY_LEN);
        let (expires, id) = body.split_at(4);
        let claims = Claims {
            id: id.try_into().ok()?,
            expires: u32::from_be_bytes(expires.try_into().ok()?),
        };
        let valid: bool = self.tag(kind, body).as_slice().ct_eq(tag).into();
        (valid && u64::from(claims.expires) > now.as_secs()).then_some(claims)
    }

    /// 创建 session 时，既接受页面中的 bootstrap 令牌，也接受 `BOOT` 本身。
    pub fn may_create_session(&self, credential: &str, now: Duration) -> bool {
        let is_boot: bool = credential.as_bytes().ct_eq(self.boot.as_bytes()).into();
        is_boot || self.verify(TokenKind::Bootstrap, credential, now).is_some()
    }

    /// 校验 `/?bridge=…` 链接中与域名绑定的签名。
    pub fn verify_bridge(&self, signature: &str, host: &str) -> bool {
        let mut expected = [0; SIGNATURE_LEN];
        URL_SAFE_NO_PAD
            .encode_slice(finish(&self.bridge, host.as_bytes()), &mut expected)
            .expect("长度固定");
        signature.as_bytes().ct_eq(&expected).into()
    }

    fn tag(&self, kind: TokenKind, body: &[u8]) -> [u8; TOKEN_LEN - BODY_LEN] {
        let mac = match kind {
            TokenKind::Bootstrap => &self.bootstrap,
            TokenKind::Session => &self.session,
        };
        let full = finish(mac, body);
        full[..TOKEN_LEN - BODY_LEN].try_into().expect("长度固定")
    }
}

fn hmac(key: &[u8], prefix: &[u8]) -> HmacSha256 {
    HmacSha256::new_from_slice(key)
        .expect("HMAC 接受任意长度的密钥")
        .chain_update(prefix)
}

/// 在 `mac` 的副本上输入剩余的消息，得到结果。
fn finish(mac: &HmacSha256, message: &[u8]) -> [u8; 32] {
    mac.clone()
        .chain_update(message)
        .finalize()
        .into_bytes()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Duration = Duration::from_millis(1_800_000_000_500);

    fn auth() -> Auth {
        Auth::new("boot-value".into(), &[1; 16])
    }

    #[test]
    fn token_lifecycle() {
        let auth = auth();
        let token = auth.issue(TokenKind::Session, NOW);
        assert_eq!(token.len(), 43);

        let Claims { id, expires } = auth.verify(TokenKind::Session, &token, NOW).unwrap();
        assert_eq!(expires, 1_800_000_301);
        let at = |secs: u32| Duration::from_secs(secs.into());
        assert!(
            auth.verify(TokenKind::Session, &token, at(expires - 1))
                .is_some()
        );
        assert!(
            auth.verify(TokenKind::Session, &token, at(expires))
                .is_none()
        );

        let renewed = auth.renew(id, at(expires - 1));
        let claims = auth.verify(TokenKind::Session, &renewed, at(expires));
        let expires = expires - 1 + 300;
        assert_eq!(claims, Some(Claims { id, expires }));
    }

    /// 期望值由其他 HMAC 实现算出：格式改变会使已签发的令牌和 bridge 链接失效。
    #[test]
    fn known_signatures() {
        let auth = auth();
        let id = std::array::from_fn(|i| i as u8);
        let token = "a0nTLQABAgMEBQYHCAkKC24pV_dzI8inNgZGf1MxSFg";
        assert_eq!(auth.renew(id, NOW), token);

        let signature = "QPtPaeaiWGWr9obBgy0gfS98WlJf6NRTzVg-Qi8D-kQ";
        assert!(auth.verify_bridge(signature, "a.example"));
        assert!(!auth.verify_bridge(signature, "b.example"));
        assert!(!auth.verify_bridge(&signature[..42], "a.example"));
        assert!(!auth.verify_bridge(&format!("{signature}="), "a.example"));
        assert!(!auth.verify_bridge("", "a.example"));
    }

    #[test]
    fn rejects_forged_tokens() {
        let auth = auth();
        let token = auth.issue(TokenKind::Session, NOW);
        assert!(auth.verify(TokenKind::Bootstrap, &token, NOW).is_none());
        let other = Auth::new("other".into(), &[1; 16]);
        assert!(other.verify(TokenKind::Session, &token, NOW).is_none());

        let mut raw = URL_SAFE_NO_PAD.decode(&token).unwrap();
        for i in 0..raw.len() {
            raw[i] ^= 1;
            let forged = URL_SAFE_NO_PAD.encode(&raw);
            assert!(auth.verify(TokenKind::Session, &forged, NOW).is_none());
            raw[i] ^= 1;
        }

        // 43 个字符共 258 位，末尾 2 位多余；非规范编码必须拒绝，否则同一令牌有多种写法。
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let last = alphabet
            .iter()
            .position(|c| *c == token.as_bytes()[42])
            .unwrap();
        let alias = format!("{}{}", &token[..42], alphabet[last + 1] as char);
        for bad in [alias, format!("{token}="), String::new(), "é".repeat(43)] {
            assert!(
                auth.verify(TokenKind::Session, &bad, NOW).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn session_credentials() {
        let auth = auth();
        assert!(auth.may_create_session("boot-value", NOW));
        assert!(auth.may_create_session(&auth.issue(TokenKind::Bootstrap, NOW), NOW));
        assert!(!auth.may_create_session(&auth.issue(TokenKind::Session, NOW), NOW));
        assert!(!auth.may_create_session("boot-valu", NOW));
        assert!(!auth.may_create_session("", NOW));
    }
}
