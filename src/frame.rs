//! 浏览器页面与服务器之间的帧格式：
//! 1 字节类型 + 3 字节流编号 + 4 字节长度（大端）+ 负载。

use bytes::{Buf, BufMut, Bytes, BytesMut};

pub const HEADER_LEN: usize = 8;
pub const MAX_PAYLOAD: usize = 1024 * 1024;
pub const MAX_MESSAGE: usize = 2 * 1024 * 1024;
const MAX_FRAMES: usize = 4096;

pub const OPEN: u8 = 1;
pub const DATA: u8 = 2;
pub const CLOSE: u8 = 3;
pub const WINDOW: u8 = 4;
pub const WELCOME: u8 = 17;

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
}

pub fn encode(kind: u8, sid: u32, payload: &[u8]) -> Bytes {
    debug_assert!(sid <= 0xff_ffff && payload.len() <= MAX_PAYLOAD);
    let mut out = BytesMut::with_capacity(HEADER_LEN + payload.len());
    out.put_u32(u32::from(kind) << 24 | sid);
    out.put_u32(payload.len() as u32);
    out.put_slice(payload);
    out.freeze()
}

/// 逐帧解析一条 WebSocket 消息；所有帧都必须属于 `sid`。
pub fn parse(message: Bytes, sid: u32) -> Result<Frames, Violation> {
    if message.is_empty() || message.len() > MAX_MESSAGE {
        return Err(Violation);
    }
    Ok(Frames {
        rest: message,
        sid,
        count: 0,
    })
}

pub struct Frames {
    rest: Bytes,
    sid: u32,
    count: usize,
}

impl Frames {
    fn parse_next(&mut self) -> Result<Frame, Violation> {
        self.count += 1;
        if self.count > MAX_FRAMES || self.rest.len() < HEADER_LEN {
            return Err(Violation);
        }
        let head = self.rest.get_u32();
        let len = self.rest.get_u32() as usize;
        if head & 0xff_ffff != self.sid || len > MAX_PAYLOAD || len > self.rest.len() {
            return Err(Violation);
        }
        let mut payload = self.rest.split_to(len);
        match ((head >> 24) as u8, len) {
            (OPEN, 0) => Ok(Frame::Open),
            (DATA, 1..) => Ok(Frame::Data(payload)),
            (CLOSE, 0) => Ok(Frame::Close),
            (WINDOW, 4) => match payload.get_u32() {
                0 => Err(Violation),
                credit => Ok(Frame::Window(credit)),
            },
            _ => Err(Violation),
        }
    }
}

impl Iterator for Frames {
    type Item = Result<Frame, Violation>;

    fn next(&mut self) -> Option<Self::Item> {
        (!self.rest.is_empty()).then(|| self.parse_next())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(bytes: &[u8], sid: u32) -> Result<Vec<Frame>, Violation> {
        parse(Bytes::copy_from_slice(bytes), sid)?.collect()
    }

    #[test]
    fn round_trip() {
        let sid = 0x01_0203;
        let message = [
            encode(OPEN, sid, b""),
            encode(DATA, sid, b"abc"),
            encode(WINDOW, sid, &7u32.to_be_bytes()),
            encode(CLOSE, sid, b""),
        ]
        .concat();
        assert_eq!(message[..8], [1, 1, 2, 3, 0, 0, 0, 0]);
        assert_eq!(
            parse_all(&message, sid).unwrap(),
            [
                Frame::Open,
                Frame::Data(Bytes::from_static(b"abc")),
                Frame::Window(7),
                Frame::Close
            ]
        );
    }

    #[test]
    fn rejects_malformed_messages() {
        let data = encode(DATA, 1, b"abc");
        let bad: [&[u8]; 10] = [
            b"",
            &data[..7],
            &data[..data.len() - 1],
            &encode(DATA, 2, b"abc"),
            &encode(DATA, 1, b""),
            &encode(OPEN, 1, b"x"),
            &encode(CLOSE, 1, b"x"),
            &encode(WINDOW, 1, &[0; 4]),
            &encode(WINDOW, 1, &[1; 3]),
            &encode(WELCOME, 1, b""),
        ];
        for message in bad {
            assert_eq!(parse_all(message, 1), Err(Violation), "{message:?}");
        }
    }

    #[test]
    fn enforces_limits() {
        assert!(parse_all(&encode(DATA, 1, &vec![0; MAX_PAYLOAD]), 1).is_ok());
        let mut oversized = vec![0; HEADER_LEN + MAX_PAYLOAD + 1];
        oversized[..8].copy_from_slice(&[DATA, 0, 0, 1, 0, 0x10, 0, 1]);
        assert!(parse_all(&oversized, 1).is_err());

        let frame = encode(DATA, 1, b"x");
        assert!(parse_all(&frame.repeat(MAX_FRAMES), 1).is_ok());
        assert!(parse_all(&frame.repeat(MAX_FRAMES + 1), 1).is_err());
    }
}
