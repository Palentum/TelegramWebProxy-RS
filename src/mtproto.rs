//! MTProto 混淆传输层：64 字节握手头、AES-256-CTR 流加密和传输包切分。

use anyhow::{bail, ensure};
use bytes::BytesMut;
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};

pub const HEADER_LEN: usize = 64;
const MAX_PACKET: usize = 8 * 1024 * 1024;
/// 按包长预留缓冲的上限。包长由客户端声明，不能只凭 4 字节的长度就分配 `MAX_PACKET`；
/// 官方客户端上传文件时每个包约 512 KiB。
const MAX_RESERVE: usize = 1024 * 1024;
const DATA_CENTERS: u16 = 5;

pub type Cipher = ctr::Ctr128BE<aes::Aes256>;
pub type Header = [u8; HEADER_LEN];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Abridged = 0xef,
    Intermediate = 0xee,
    Padded = 0xdd,
}

/// 握手头中声明的传输模式和目标数据中心。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub mode: Mode,
    /// 数据中心编号，1 到 5。
    pub dc: u8,
    pub media: bool,
}

impl Target {
    fn parse(plain: &Header) -> anyhow::Result<Self> {
        let mode = match plain[56..60] {
            [0xef, 0xef, 0xef, 0xef] => Mode::Abridged,
            [0xee, 0xee, 0xee, 0xee] => Mode::Intermediate,
            [0xdd, 0xdd, 0xdd, 0xdd] => Mode::Padded,
            _ => bail!("无法识别传输模式，通常是客户端密钥不匹配"),
        };
        let dc = i16::from_le_bytes([plain[60], plain[61]]);
        ensure!(
            (1..=DATA_CENTERS).contains(&dc.unsigned_abs()),
            "不支持的数据中心 {dc}"
        );
        Ok(Self {
            mode,
            dc: dc.unsigned_abs() as u8,
            media: dc < 0,
        })
    }
}

/// 一条混淆连接的两个方向，以持有者的视角命名。
pub struct Ciphers {
    pub decrypt: Cipher,
    pub encrypt: Cipher,
}

/// 接受对端发来的握手头。
pub fn accept(header: &Header, secret: &[u8]) -> anyhow::Result<(Target, Ciphers)> {
    let mut decrypt = cipher(header, secret, false);
    let mut plain = *header;
    decrypt.apply_keystream(&mut plain);
    let ciphers = Ciphers {
        decrypt,
        encrypt: cipher(header, secret, true),
    };
    Ok((Target::parse(&plain)?, ciphers))
}

/// 生成发往对端的握手头。
pub fn initiate(target: Target, secret: &[u8]) -> (Header, Ciphers) {
    let mut header = loop {
        let candidate: Header = crate::random();
        if !looks_like_other_protocol(&candidate) {
            break candidate;
        }
    };
    header[56..60].fill(target.mode as u8);
    let dc = i16::from(target.dc);
    header[60..62].copy_from_slice(&if target.media { -dc } else { dc }.to_le_bytes());

    let mut encrypt = cipher(&header, secret, false);
    let decrypt = cipher(&header, secret, true);
    // 密钥材料以明文发送，只有末尾 8 字节使用密文。
    let mut encrypted = header;
    encrypt.apply_keystream(&mut encrypted);
    header[56..].copy_from_slice(&encrypted[56..]);
    (header, Ciphers { decrypt, encrypt })
}

/// 随机头不能与未混淆的传输协议或 HTTP 请求混淆。
fn looks_like_other_protocol(header: &Header) -> bool {
    header[0] == 0xef
        || matches!(&header[..4], b"HEAD" | b"POST" | b"GET " | b"OPTI")
        || header[4..8] == [0; 4]
}

fn cipher(header: &Header, secret: &[u8], reverse: bool) -> Cipher {
    let mut material: [u8; 48] = header[8..56].try_into().expect("长度固定");
    if reverse {
        material.reverse();
    }
    let (key, iv) = material.split_at(32);
    if secret.is_empty() {
        Cipher::new_from_slices(key, iv)
    } else {
        let key = Sha256::new()
            .chain_update(key)
            .chain_update(secret)
            .finalize();
        Cipher::new_from_slices(&key, iv)
    }
    .expect("长度固定")
}

/// 把解密后的字节流切分为传输包。上游网关要求每个包单独占一条 WebSocket 消息。
pub struct Packets {
    mode: Mode,
    buffer: BytesMut,
}

impl Packets {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            buffer: BytesMut::new(),
        }
    }

    /// 追加密文并就地解密。
    pub fn push(&mut self, encrypted: &[u8], decrypt: &mut Cipher) {
        let start = self.buffer.len();
        self.buffer.extend_from_slice(encrypted);
        decrypt.apply_keystream(&mut self.buffer[start..]);
    }

    /// 取出下一个完整的包（含长度前缀）；数据不足时返回 `None`。
    pub fn next_packet(&mut self) -> anyhow::Result<Option<BytesMut>> {
        let (header, payload) = match (self.mode, &self.buffer[..]) {
            (Mode::Abridged, [first, rest @ ..]) => match (first & 0x7f, rest) {
                (0x7f, [a, b, c, ..]) => (4, u32::from_le_bytes([*a, *b, *c, 0]) as usize * 4),
                (0x7f, _) => return Ok(None),
                (words, _) => (1, usize::from(words) * 4),
            },
            (Mode::Intermediate | Mode::Padded, [a, b, c, d, ..]) => {
                // 最高位是 quick ack 标志，不属于长度。
                (
                    4,
                    (u32::from_le_bytes([*a, *b, *c, *d]) & 0x7fff_ffff) as usize,
                )
            }
            _ => return Ok(None),
        };
        ensure!(
            (1..=MAX_PACKET).contains(&payload),
            "传输包长度无效：{payload}"
        );
        let total = header + payload;
        if self.buffer.len() < total {
            // 一次分配到位，避免收齐之前反复扩容和拷贝。
            let missing = total.min(MAX_RESERVE).saturating_sub(self.buffer.len());
            self.buffer.reserve(missing);
            return Ok(None);
        }
        Ok(Some(self.buffer.split_to(total)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 16] = [7; 16];

    fn target(mode: Mode, dc: u8, media: bool) -> Target {
        Target { mode, dc, media }
    }

    #[test]
    fn handshake_round_trip() {
        for secret in [&SECRET[..], &[]] {
            for mode in [Mode::Abridged, Mode::Intermediate, Mode::Padded] {
                for (dc, media) in [(1, false), (5, true)] {
                    let sent = target(mode, dc, media);
                    let (header, mut a) = initiate(sent, secret);
                    let (received, mut b) = accept(&header, secret).unwrap();
                    assert_eq!(received, sent);

                    let mut data = *b"some payload longer than a block";
                    a.encrypt.apply_keystream(&mut data);
                    b.decrypt.apply_keystream(&mut data);
                    assert_eq!(&data, b"some payload longer than a block");
                    b.encrypt.apply_keystream(&mut data);
                    a.decrypt.apply_keystream(&mut data);
                    assert_eq!(&data, b"some payload longer than a block");
                }
            }
        }
    }

    #[test]
    fn rejects_wrong_secret_and_unknown_dc() {
        let (header, _) = initiate(target(Mode::Padded, 2, false), &SECRET);
        assert!(accept(&header, &[8; 16]).is_err());
        for dc in [0, 6] {
            let (header, _) = initiate(target(Mode::Padded, dc, false), &SECRET);
            assert!(accept(&header, &SECRET).is_err());
        }
    }

    /// 以 `chunk` 字节为单位喂入密文，收集切出的包。
    fn split(mode: Mode, stream: &[u8], chunk: usize) -> anyhow::Result<Vec<Vec<u8>>> {
        let (header, mut client) = initiate(target(mode, 1, false), &SECRET);
        let (_, mut server) = accept(&header, &SECRET)?;
        let mut encrypted = stream.to_vec();
        client.encrypt.apply_keystream(&mut encrypted);

        let mut packets = Packets::new(mode);
        let mut out = Vec::new();
        for part in encrypted.chunks(chunk) {
            packets.push(part, &mut server.decrypt);
            while let Some(packet) = packets.next_packet()? {
                out.push(packet.to_vec());
            }
        }
        Ok(out)
    }

    #[test]
    fn splits_packets_across_chunks() {
        let short = [&[0x82][..], &[1; 8]].concat();
        let long = [&[0x7f, 0x80, 0, 0][..], &[2; 512]].concat();
        let abridged = [short.clone(), long.clone(), short.clone()];
        let sized = |len: u32| [&len.to_le_bytes()[..], &vec![3; (len & 0xffff) as usize]].concat();
        let intermediate = [sized(4), sized(1001), sized(0x8000_0000 | 40)];

        for chunk in [1, 3, 64, 4096] {
            assert_eq!(
                split(Mode::Abridged, &abridged.concat(), chunk).unwrap(),
                abridged
            );
            for mode in [Mode::Intermediate, Mode::Padded] {
                assert_eq!(
                    split(mode, &intermediate.concat(), chunk).unwrap(),
                    intermediate
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_lengths() {
        assert!(split(Mode::Abridged, &[0], 1).is_err());
        assert!(split(Mode::Abridged, &[0x7f, 0xff, 0xff, 0xff], 4).is_err());
        assert!(split(Mode::Intermediate, &[0; 4], 4).is_err());
        assert!(split(Mode::Padded, &(MAX_PACKET as u32 + 1).to_le_bytes(), 4).is_err());
        assert!(
            split(Mode::Padded, &(MAX_PACKET as u32).to_le_bytes(), 4)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn reserves_space_for_announced_packet() {
        let capacity = |len: usize| {
            let mut packets = Packets::new(Mode::Padded);
            packets
                .buffer
                .extend_from_slice(&(len as u32).to_le_bytes());
            assert!(packets.next_packet().unwrap().is_none());
            packets.buffer.capacity()
        };
        assert!((500_004..MAX_RESERVE).contains(&capacity(500_000)));
        // 声明的长度再大，也只预留到上限。
        assert!((MAX_RESERVE..2 * MAX_RESERVE).contains(&capacity(MAX_PACKET)));
    }
}
