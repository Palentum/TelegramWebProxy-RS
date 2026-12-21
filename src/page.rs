//! 桥接页面：由客户端嵌入，把 `postMessage` 收到的帧转成 WebSocket lane。

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

const TEMPLATE: &str = include_str!("page.html");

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

/// `host` 必须是已校验的域名，`token` 必须是 base64url 文本，两者都不需要转义。
pub fn render(host: &str, token: &str) -> Page {
    let nonce = URL_SAFE_NO_PAD.encode(crate::random::<18>());
    Page {
        body: TEMPLATE
            .replace("__NONCE__", &nonce)
            .replace("__ORIGIN__", &format!("\"https://{host}\""))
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
