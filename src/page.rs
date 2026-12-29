//! 桥接页面：由客户端嵌入，把 `postMessage` 收到的各个流合并到少量 WebSocket 上，见 `link`。
//!
//! 页面与客户端之间的消息格式由客户端决定，不能改动；页面与服务器之间的 PAD 和 TOKEN 帧、
//! 连接的数量和断线，都不能让客户端看到。
//!
//! 页面内容会发到浏览器，因此其中没有注释。几处不直观的行为：
//!
//! - `take`：各个流轮流发送；只有 OPEN 而没有后续数据的流先不发送，以便与握手数据合并。
//! - `attach`：流优先放到最空闲的连接上（数量相同时优先已建立的）；现有连接都已有流且未达上限时按需新建连接。
//! - `watch`：连接太久没有消息就视为中断。`tick` 用来识别页面被挂起的情况：刚恢复时，
//!   积压的消息可能还没有处理，不能立即判断。
//! - `state`：重复的 `connected` 不再上报。`connecting` 则每次都上报：在 Android 上，第一次早于
//!   初始化消息，客户端可能会忽略。
//! - `shift`：出队时只移动 `head`，积压较多时才不必每次搬移整个数组。
//! - `used`：防止旧流迟到的数据进入编号相同的新流，因此只需要记住最近用过的编号。

use std::sync::LazyLock;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::{fill_noise, random, random_in};

const TEMPLATE: &str = include_str!("page.html");
/// 模板中被占位符隔开的各段文本。
static PARTS: LazyLock<[&str; 6]> = LazyLock::new(|| {
    let mut rest = TEMPLATE;
    let mut before = |name| {
        let (part, tail) = rest.split_once(name).expect("模板中的占位符按此顺序排列");
        rest = tail;
        part
    };
    [
        before("__NONCE__"),
        before("__HOST__"),
        before("__API__"),
        before("__BOOTSTRAP__"),
        before("__PADDING__"),
        rest,
    ]
});
/// 页面填充的最大字符数。
const MAX_PADDING: usize = 2048;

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
    let padding = random_in(0..=MAX_PADDING as u32) as usize;
    let values = nonce.len() + host.len() + api_prefix.len() + token.len() + padding;
    // 没有减去占位符的长度，因此容量略有富余，写入时不会扩容。
    let mut body = String::with_capacity(TEMPLATE.len() + values);
    let [start, to_host, to_api, to_token, to_padding, end] = *PARTS;
    for text in [
        start, &nonce, to_host, host, to_api, api_prefix, to_token, token, to_padding,
    ] {
        body.push_str(text);
    }
    push_padding(&mut body, padding);
    body.push_str(end);
    Page {
        body,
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

/// 在 `body` 末尾追加 `len` 个随机的 base64url 字符。
fn push_padding(body: &mut String, len: usize) {
    let mut bytes = [0; MAX_PADDING / 4 * 3];
    let bytes = &mut bytes[..(len * 3).div_ceil(4)];
    fill_noise(bytes);
    let end = body.len() + len;
    URL_SAFE_NO_PAD.encode_string(bytes, body);
    // 编码结果可能比 `len` 多一个字符。
    body.truncate(end);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_template() {
        let page = render("a.example", "/sync", "TOKEN");
        let start = "const origin=\"https://a.example\",api=origin+\"/sync\",boot=\"TOKEN\";";
        assert!(page.body.contains(start));
        for name in ["NONCE", "HOST", "API", "BOOTSTRAP", "PADDING"] {
            assert!(!page.body.contains(&format!("__{name}__")), "{name}");
        }
        assert!(page.csp.contains("connect-src 'self' wss://a.example;"));
    }

    #[test]
    fn pads_to_exact_length() {
        for len in (0..=8).chain([MAX_PADDING - 1, MAX_PADDING]) {
            let mut body = "<!--".to_owned();
            push_padding(&mut body, len);
            let padding = body.strip_prefix("<!--").unwrap();
            assert_eq!(padding.len(), len);
            let is_base64 = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
            assert!(padding.bytes().all(is_base64), "{padding}");
        }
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
