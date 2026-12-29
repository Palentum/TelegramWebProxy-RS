//! 浏览器页面与服务器之间的帧格式：
//! 1 字节类型 + 3 字节流编号 + 4 字节长度（大端）+ 负载。

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{fill_noise, random_in};

pub const HEADER_LEN: usize = 8;
pub const MAX_PAYLOAD: usize = 1024 * 1024;
pub const MAX_MESSAGE: usize = 2 * 1024 * 1024;
const MAX_FRAMES: usize = 4096;

pub const OPEN: u8 = 1;
pub const DATA: u8 = 2;
pub const CLOSE: u8 = 3;
pub const WINDOW: u8 = 4;
/// 随机填充，只用来改变消息长度，接收方直接丢弃。
pub const PAD: u8 = 5;
/// 服务器下发的 session 令牌。
pub const TOKEN: u8 = 6;
pub const WELCOME: u8 = 17;

/// 短于此长度的消息需要填充；更长的消息本身长度就不固定。
const PAD_BELOW: usize = 1024;
/// 填充内容的最大长度。
pub const MAX_PADDING: usize = 512;

/// 客户端违反帧协议。
#[derive(Debug, PartialEq, Eq)]
pub struct Violation;

/// 客户端可以发送的帧。
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    Open,
    Data(Bytes),
    Close,
    Window(u32),
    Pad,
}

/// 为 `len` 字节的消息分配空间。短消息另外留出填充的空间，使 `pad` 不需要重新分配。
pub fn with_capacity(len: usize) -> BytesMut {
    let padding = if len < PAD_BELOW {
        HEADER_LEN + MAX_PADDING
    } else {
        0
    };
    BytesMut::with_capacity(len + padding)
}

pub fn encode(kind: u8, sid: u32, payload: &[u8]) -> BytesMut {
    let mut out = with_capacity(HEADER_LEN + payload.len());
    append(&mut out, kind, sid, payload);
    out
}

/// 在消息末尾追加一帧；一条消息可以包含多帧。
pub fn append(out: &mut BytesMut, kind: u8, sid: u32, payload: &[u8]) {
    append_with(out, kind, sid, |out| out.put_slice(payload));
}

/// 在消息末尾追加一帧，负载由 `write` 直接写入消息，返回值是负载在消息中的部分。
pub fn append_with(
    out: &mut BytesMut,
    kind: u8,
    sid: u32,
    write: impl FnOnce(&mut BytesMut),
) -> &mut [u8] {
    debug_assert!(sid <= 0xff_ffff);
    out.put_u32(u32::from(kind) << 24 | sid);
    out.put_u32(0);
    let start = out.len();
    write(out);
    let len = out.len() - start;
    debug_assert!(len <= MAX_PAYLOAD);
    out[start - 4..start].copy_from_slice(&(len as u32).to_be_bytes());
    &mut out[start..]
}

/// 在短消息末尾追加长度随机的 PAD 帧，使控制帧和握手消息没有固定长度。
pub fn pad(message: &mut BytesMut) {
    if message.len() >= PAD_BELOW {
        return;
    }
    let size = random_in(0..=MAX_PADDING as u32) as usize;
    let padding = append_with(message, PAD, 0, |out| out.put_bytes(0, size));
    fill_noise(padding);
}

/// 逐帧解析一条消息，得到每一帧的流编号和内容。
pub fn parse(message: Bytes) -> Result<Frames, Violation> {
    if message.is_empty() || message.len() > MAX_MESSAGE {
        return Err(Violation);
    }
    Ok(Frames {
        rest: message,
        count: 0,
    })
}

pub struct Frames {
    rest: Bytes,
    count: usize,
}

impl Frames {
    fn parse_next(&mut self) -> Result<(u32, Frame), Violation> {
        self.count += 1;
        if self.count > MAX_FRAMES || self.rest.len() < HEADER_LEN {
            return Err(Violation);
        }
        let head = self.rest.get_u32();
        let len = self.rest.get_u32() as usize;
        if len > MAX_PAYLOAD || len > self.rest.len() {
            return Err(Violation);
        }
        let mut payload = self.rest.split_to(len);
        let frame = match ((head >> 24) as u8, len) {
            (OPEN, 0) => Frame::Open,
            (DATA, 1..) => Frame::Data(payload),
            (CLOSE, 0) => Frame::Close,
            (WINDOW, 4) => match payload.get_u32() {
                0 => return Err(Violation),
                credit => Frame::Window(credit),
            },
            (PAD, _) => Frame::Pad,
            _ => return Err(Violation),
        };
        Ok((head & 0xff_ffff, frame))
    }
}

impl Iterator for Frames {
    type Item = Result<(u32, Frame), Violation>;

    fn next(&mut self) -> Option<Self::Item> {
        (!self.rest.is_empty()).then(|| self.parse_next())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(bytes: &[u8]) -> Result<Vec<(u32, Frame)>, Violation> {
        parse(Bytes::copy_from_slice(bytes))?.collect()
    }

    #[test]
    fn round_trip() {
        let sid = 0x01_0203;
        let message = [
            encode(OPEN, sid, b""),
            encode(DATA, sid, b"abc"),
            encode(WINDOW, sid, &7u32.to_be_bytes()),
            encode(PAD, 0, b"noise"),
            encode(CLOSE, 9, b""),
        ]
        .concat();
        assert_eq!(message[..8], [1, 1, 2, 3, 0, 0, 0, 0]);
        assert_eq!(
            parse_all(&message).unwrap(),
            [
                (sid, Frame::Open),
                (sid, Frame::Data(Bytes::from_static(b"abc"))),
                (sid, Frame::Window(7)),
                (0, Frame::Pad),
                (9, Frame::Close)
            ]
        );
    }

    #[test]
    fn pads_short_messages() {
        let close = encode(CLOSE, 1, b"");
        let mut sizes: Vec<_> = (0..100)
            .map(|_| {
                let mut padded = close.clone();
                pad(&mut padded);
                let frames = parse_all(&padded).unwrap();
                assert_eq!(frames, [(1, Frame::Close), (0, Frame::Pad)]);
                padded.len()
            })
            .collect();
        sizes.sort();
        sizes.dedup();
        assert!(sizes.len() > 50, "{sizes:?}");
        assert!(sizes[sizes.len() - 1] <= close.len() + HEADER_LEN + MAX_PADDING);

        let long = encode(DATA, 1, &[0; PAD_BELOW]);
        let mut padded = long.clone();
        pad(&mut padded);
        assert_eq!(padded, long);
    }

    #[test]
    fn pads_without_reallocating() {
        for payload in [0, PAD_BELOW - HEADER_LEN - 1, PAD_BELOW] {
            let mut message = encode(DATA, 1, &vec![0; payload]);
            let start = message.as_ptr();
            pad(&mut message);
            assert_eq!(message.as_ptr(), start);
        }
    }

    #[test]
    fn rejects_malformed_messages() {
        let data = encode(DATA, 1, b"abc");
        let bad: [&[u8]; 10] = [
            b"",
            &data[..7],
            &data[..data.len() - 1],
            &encode(DATA, 1, b""),
            &encode(OPEN, 1, b"x"),
            &encode(CLOSE, 1, b"x"),
            &encode(WINDOW, 1, &[0; 4]),
            &encode(WINDOW, 1, &[1; 3]),
            &encode(WELCOME, 1, b""),
            &encode(TOKEN, 0, b"x"),
        ];
        for message in bad {
            assert_eq!(parse_all(message), Err(Violation), "{message:?}");
        }
    }

    #[test]
    fn enforces_limits() {
        assert!(parse_all(&encode(DATA, 1, &vec![0; MAX_PAYLOAD])).is_ok());
        let mut oversized = vec![0; HEADER_LEN + MAX_PAYLOAD + 1];
        oversized[..8].copy_from_slice(&[DATA, 0, 0, 1, 0, 0x10, 0, 1]);
        assert!(parse_all(&oversized).is_err());

        let frame = encode(DATA, 1, b"x");
        assert!(parse_all(&frame.repeat(MAX_FRAMES)).is_ok());
        assert!(parse_all(&frame.repeat(MAX_FRAMES + 1)).is_err());
    }
}
