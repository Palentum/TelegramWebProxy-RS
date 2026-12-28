//! 桥接页面：由客户端嵌入，把 `postMessage` 收到的各个流合并到少量 WebSocket 上，见 `link`。
//!
//! 页面与客户端之间的消息格式由客户端决定，不能改动；页面与服务器之间的 PAD 和 TOKEN 帧、
//! 连接的数量和断线，都不能让客户端看到。
//!
//! 页面内容会发到浏览器，因此其中没有注释。几处不直观的行为：
//!
//! - `take`：各个流轮流发送；只有 OPEN 而没有后续数据的流先不发送，以便与握手数据合并。
//! - `attach`：流优先放到最空闲的连接上；都较忙时才增加连接，并且同一时刻只建立一条。
//! - `watch`：连接太久没有消息就视为中断。`tick` 用来识别页面被挂起的情况：刚恢复时，
//!   积压的消息可能还没有处理，不能立即判断。
//! - `used`：防止旧流迟到的数据进入编号相同的新流，因此只需要记住最近用过的编号。

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::{random, random_in};

const TEMPLATE: &str = include_str!("page.html");
/// 页面填充的最大字节数（编码前）。
const MAX_PADDING: usize = 1536;

pub const PERMISSIONS_POLICY: &str = "accelerometer=(), autoplay=(), camera=(), \
    clipboard-read=(), clipboard-write=(), display-capture=(), encrypted-media=(), fullscreen=(), \
    geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), \
    midi=(), payment=(), picture-in-picture=(), publickey-credentials-create=(), \
    publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), web-share=(), \
    xr-spatial-tracking=()";

pub struct Page {
    pub body: String,
    pub csp: String,
}

/// `host` 和 `api_prefix` 必须已经过校验，`token` 必须是 base64url 文本，三者都不需要转义。
pub fn render(host: &str, api_prefix: &str, token: &str) -> Page {
    let nonce = URL_SAFE_NO_PAD.encode(random::<18>());
    // 页面其余部分长度固定，用一段随机长度的注释改变总长度。
    let padding = URL_SAFE_NO_PAD.encode(random::<MAX_PADDING>());
    let padding = &padding[..random_in(0..=padding.len() as u32) as usize];
    Page {
        body: TEMPLATE
            .replace("__NONCE__", &nonce)
            .replace("__ORIGIN__", &format!("\"https://{host}\""))
            .replace("__API__", &format!("\"{api_prefix}\""))
            .replace("__PADDING__", padding)
            .replace("__BOOTSTRAP__", &format!("\"{token}\"")),
        csp: format!(
            "default-src 'none'; base-uri 'none'; child-src 'none'; \
             connect-src 'self' wss://{host}; font-src 'none'; form-action 'none'; \
             frame-ancestors http://127.0.0.1:*; frame-src 'none'; img-src 'none'; \
             manifest-src 'none'; media-src 'none'; object-src 'none'; \
             script-src 'nonce-{nonce}'; style-src 'none'; worker-src 'none'; \
             sandbox allow-same-origin allow-scripts"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_template() {
        let page = render("a.example", "/sync", "TOKEN");
        let start = "const origin=\"https://a.example\",api=origin+\"/sync\",boot=\"TOKEN\";";
        assert!(page.body.contains(start));
        for name in ["NONCE", "ORIGIN", "API", "BOOTSTRAP", "PADDING"] {
            assert!(!page.body.contains(&format!("__{name}__")), "{name}");
        }
        assert!(page.csp.contains("connect-src 'self' wss://a.example;"));
    }

    #[test]
    fn varies_length() {
        let mut sizes: Vec<_> = (0..20)
            .map(|_| render("a.example", "/sync", "TOKEN").body.len())
            .collect();
        sizes.sort();
        sizes.dedup();
        assert!(sizes.len() > 10, "{sizes:?}");
    }
}
