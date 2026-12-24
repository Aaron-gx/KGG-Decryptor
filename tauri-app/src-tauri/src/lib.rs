use serde::Serialize;
use aes::Aes128;
use cbc::Decryptor as CbcDec;
use cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use md5::{Md5, Digest};
use rusqlite::Connection;
use base64::Engine;
use std::cell::OnceCell;
use std::collections::HashMap;
use notify::{Watcher, RecursiveMode, Event, EventKind};
use flate2::read::ZlibDecoder;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tauri::Emitter;

mod formats;
mod transcode;

const PAGE_SIZE: usize = 0x400;
const SQLITE_HEADER: &[u8] = b"SQLite format 3\x00";
const TEA_DELTA: u32 = 0x9E3779B9;
const KGM_MAGIC: [u8; 16] = [
    0x7C, 0xD5, 0x32, 0xEB, 0x86, 0x02, 0x7F, 0x4B,
    0xA8, 0xAF, 0xA6, 0x8E, 0x0F, 0xFF, 0x99, 0x14,
];
const DEFAULT_MASTER_KEY: [u8; 24] = [
    0x1D, 0x61, 0x31, 0x45, 0xB2, 0x47, 0xBF, 0x7F,
    0x3D, 0x18, 0x96, 0x72, 0x14, 0x4F, 0xE4, 0xBF,
    0x00, 0x00, 0x00, 0x00, 0x73, 0x41, 0x6C, 0x54,
];

type Aes128CbcDec = CbcDec<Aes128>;

fn u32(v: u64) -> u32 { (v & 0xFFFFFFFF) as u32 }

fn aes_cbc_decrypt(data: &[u8], key: &[u8], iv: &[u8]) -> Vec<u8> {
    let cipher = Aes128CbcDec::new(key.into(), iv.into());
    let mut buf = data.to_vec();
    let len = cipher.decrypt_padded_mut::<NoPadding>(&mut buf).unwrap_or(&[]).len();
    buf.truncate(len.max(data.len()));
    buf
}

fn md5(data: &[u8]) -> [u8; 16] { Md5::digest(data).into() }

fn derive_iv_seed(seed: u32) -> u32 {
    let left = u32(seed as u64 * 0x9EF4);
    let right = u32((seed / 0xCE26) as u64 * 0x7FFFFF07);
    let value = left.wrapping_sub(right);
    if value & 0x80000000 == 0 { value } else { u32(value as u64 + 0x7FFFFF07) }
}

fn derive_page_iv(page: u32) -> [u8; 16] {
    let mut iv_buf = [0u8; 16];
    let mut p = page + 1;
    for i in (0..16).step_by(4) {
        p = derive_iv_seed(p);
        iv_buf[i..i+4].copy_from_slice(&p.to_le_bytes());
    }
    md5(&iv_buf)
}

fn derive_page_key(page: u32) -> [u8; 16] {
    let mut mk = DEFAULT_MASTER_KEY.to_vec();
    mk[0x10..0x14].copy_from_slice(&page.to_le_bytes());
    md5(&mk)
}

fn decrypt_database(data: &[u8]) -> Vec<u8> {
    if data.starts_with(SQLITE_HEADER) { return data.to_vec(); }
    if data.len() < PAGE_SIZE || data.len() % PAGE_SIZE != 0 { return data.to_vec(); }
    let n_pages = data.len() / PAGE_SIZE;
    let mut buf = data.to_vec();
    decrypt_page1(&mut buf);
    for pg in 2..=n_pages as u32 {
        let off = ((pg - 1) as usize) * PAGE_SIZE;
        let key = derive_page_key(pg);
        let iv = derive_page_iv(pg);
        let chunk: &mut [u8] = &mut buf[off..off + PAGE_SIZE];
        let dec = aes_cbc_decrypt(chunk, &key, &iv);
        chunk.copy_from_slice(&dec);
    }
    buf
}

fn decrypt_page1(buf: &mut [u8]) {
    if buf.len() < PAGE_SIZE { return; }
    let o10 = u32::from_le_bytes(buf[0x10..0x14].try_into().unwrap());
    let o14 = u32::from_le_bytes(buf[0x14..0x18].try_into().unwrap());
    let v6 = (((o10 & 0xFF) << 8) | ((o10 & 0xFF00) << 16)) & 0xFFFFFFFF;
    let check1 = o14 == 0x20204000;
    let check2 = (v6.wrapping_sub(0x200)) <= 0xFE00;
    let check3 = (v6.wrapping_sub(1) & v6) == 0;
    if !(check1 && check2 && check3) { return; }
    let tmp = buf[0x08..0x10].to_vec();
    buf[0x10..0x18].copy_from_slice(&tmp);
    let key = derive_page_key(1);
    let iv = derive_page_iv(1);
    let dec = aes_cbc_decrypt(&buf[0x10..PAGE_SIZE], &key, &iv);
    buf[0x10..PAGE_SIZE].copy_from_slice(&dec);
    buf[..16].copy_from_slice(SQLITE_HEADER);
}

fn tea_decrypt_block(block: &[u8], key: &[u8]) -> [u8; 8] {
    let mut v0 = u32::from_be_bytes(block[0..4].try_into().unwrap());
    let mut v1 = u32::from_be_bytes(block[4..8].try_into().unwrap());
    let k: [u32; 4] = [
        u32::from_be_bytes(key[0..4].try_into().unwrap()),
        u32::from_be_bytes(key[4..8].try_into().unwrap()),
        u32::from_be_bytes(key[8..12].try_into().unwrap()),
        u32::from_be_bytes(key[12..16].try_into().unwrap()),
    ];
    let mut s = TEA_DELTA.wrapping_mul(16);
    for _ in 0..16 {
        let t = (v0 << 4).wrapping_add(k[2]) ^ v0.wrapping_add(s) ^ (v0 >> 5).wrapping_add(k[3]);
        v1 = v1.wrapping_sub(t);
        let t = (v1 << 4).wrapping_add(k[0]) ^ v1.wrapping_add(s) ^ (v1 >> 5).wrapping_add(k[1]);
        v0 = v0.wrapping_sub(t);
        s = s.wrapping_sub(TEA_DELTA);
    }
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&v0.to_be_bytes());
    out[4..8].copy_from_slice(&v1.to_be_bytes());
    out
}

fn decrypt_tencent_tea(input: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    const SALT_LEN: usize = 2;
    const ZERO_LEN: usize = 7;
    if input.len() % 8 != 0 || input.len() < 16 { return Err("invalid TEA input".into()); }
    let mut dest = tea_decrypt_block(&input[..8], key).to_vec();
    let pad_len = (dest[0] & 0x7) as usize;
    let out_len = input.len().checked_sub(1 + pad_len + SALT_LEN + ZERO_LEN)
        .ok_or("invalid TEA padding")?;
    let mut out = vec![0u8; out_len];
    let mut iv_prev = vec![0u8; 8];
    let mut iv_cur = input[..8].to_vec();
    let mut in_pos = 8usize;
    let mut dest_idx = 1 + pad_len;
    let crypt_block = |dest: &mut Vec<u8>, iv_prev: &mut Vec<u8>, iv_cur: &mut Vec<u8>,
                           in_pos: &mut usize, dest_idx: &mut usize| {
        std::mem::swap(iv_prev, iv_cur);
        *iv_cur = input[*in_pos..*in_pos + 8].to_vec();
        for i in 0..8 { dest[i] ^= iv_cur[i]; }
        *dest = tea_decrypt_block(dest, key).to_vec();
        *in_pos += 8;
        *dest_idx = 0;
    };
    let mut i = 1usize;
    while i <= SALT_LEN {
        if dest_idx < 8 { dest_idx += 1; i += 1; }
        else { crypt_block(&mut dest, &mut iv_prev, &mut iv_cur, &mut in_pos, &mut dest_idx); }
    }
    let mut out_pos = 0usize;
    while out_pos < out_len {
        if dest_idx < 8 {
            out[out_pos] = dest[dest_idx] ^ iv_prev[dest_idx];
            dest_idx += 1; out_pos += 1;
        } else { crypt_block(&mut dest, &mut iv_prev, &mut iv_cur, &mut in_pos, &mut dest_idx); }
    }
    Ok(out)
}

fn simple_make_key(salt: u8, length: usize) -> Vec<u8> {
    (0..length).map(|i| {
        let tmp = ((salt as f64) + (i as f64) * 0.1).tan().abs() * 100.0;
        tmp as u8
    }).collect()
}

fn derive_key_v1(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() < 16 { return Err("key too short".into()); }
    let sk = simple_make_key(106, 8);
    let mut tea_key = vec![0u8; 16];
    for i in 0..8 {
        tea_key[i * 2] = sk[i];
        tea_key[i * 2 + 1] = raw[i];
    }
    let decrypted = decrypt_tencent_tea(&raw[8..], &tea_key)?;
    let mut result = raw[..8].to_vec();
    result.extend(decrypted);
    Ok(result)
}

fn derive_key_v2(raw: &[u8]) -> Result<Vec<u8>, String> {
    let k1: [u8; 16] = [0x33,0x38,0x36,0x5A,0x4A,0x59,0x21,0x40,0x23,0x2A,0x24,0x25,0x5E,0x26,0x29,0x28];
    let k2: [u8; 16] = [0x2A,0x2A,0x23,0x21,0x28,0x23,0x24,0x25,0x26,0x5E,0x61,0x31,0x63,0x5A,0x2C,0x54];
    let buf = decrypt_tencent_tea(raw, &k1)?;
    let buf = decrypt_tencent_tea(&buf, &k2)?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(&buf)
        .map_err(|e| format!("base64 error: {}", e))?;
    Ok(decoded)
}

fn derive_key(ekey: &str) -> Result<Vec<u8>, String> {
    let raw = base64::engine::general_purpose::STANDARD.decode(ekey)
        .map_err(|e| format!("base64 error: {}", e))?;
    let v2_prefix = b"QQMusic EncV2,Key:";
    let raw = if raw.starts_with(v2_prefix) {
        derive_key_v2(&raw[v2_prefix.len()..])?
    } else { raw };
    derive_key_v1(&raw)
}

struct MapCipher { key: Vec<u8>, size: usize }
impl MapCipher {
    fn new(key: Vec<u8>) -> Self { let size = key.len(); Self { key, size } }
    fn mask(&self, offset: usize) -> u8 {
        let offset = if offset > 0x7FFF { offset % 0x7FFF } else { offset };
        let idx = (offset * offset + 71214) % self.size;
        let v = self.key[idx];
        let r = ((idx as u8 & 0x7) + 4) % 8;
        ((v << r) | (v >> r)) & 0xFF
    }
    fn decrypt(&self, buf: &mut [u8], offset: usize) {
        for i in 0..buf.len() { buf[i] ^= self.mask(offset + i); }
    }
}

struct Rc4Cipher { key: Vec<u8>, n: usize, box_state: Vec<u8>, hash: u32 }
impl Rc4Cipher {
    const SEG: usize = 5120;
    const FIRST: usize = 128;
    fn new(key: Vec<u8>) -> Self {
        let n = key.len();
        let mut bx: Vec<u8> = (0..n).map(|i| (i & 0xFF) as u8).collect();
        let mut j = 0usize;
        for i in 0..n { j = (j + bx[i] as usize + key[i % n] as usize) % n; bx.swap(i, j); }
        let mut c = Self { key, n, box_state: bx, hash: 1 };
        c.compute_hash_base();
        c
    }
    fn compute_hash_base(&mut self) {
        self.hash = 1;
        for i in 0..self.n {
            let v = self.key[i] as u32;
            if v == 0 { continue; }
            let next = self.hash.wrapping_mul(v);
            if next == 0 || next <= self.hash { break; }
            self.hash = next;
        }
    }
    fn seg_skip(&self, id: usize) -> usize {
        let seed = self.key[id % self.n] as usize;
        let denom = (id + 1) * seed;
        if denom == 0 { return 0; }
        let val = (self.hash as f64) / (denom as f64) * 100.0;
        if val.is_nan() || val.is_infinite() { return 0; }
        (val as usize) % self.n
    }
    fn decrypt(&self, buf: &mut [u8], offset: usize) {
        let mut off = offset; let mut processed = 0usize; let mut to_go = buf.len();
        if off < Self::FIRST { let sz = to_go.min(Self::FIRST - off); self.enc_first(&mut buf[processed..processed + sz], off); off += sz; to_go -= sz; processed += sz; }
        if to_go > 0 && off % Self::SEG != 0 { let sz = to_go.min(Self::SEG - off % Self::SEG); self.enc_seg(&mut buf[processed..processed + sz], off); off += sz; to_go -= sz; processed += sz; }
        while to_go > Self::SEG { self.enc_seg(&mut buf[processed..processed + Self::SEG], off); off += Self::SEG; to_go -= Self::SEG; processed += Self::SEG; }
        if to_go > 0 { self.enc_seg(&mut buf[processed..], off); }
    }
    fn enc_first(&self, buf: &mut [u8], offset: usize) { for i in 0..buf.len() { buf[i] ^= self.key[self.seg_skip(offset + i)]; } }
    fn enc_seg(&self, buf: &mut [u8], offset: usize) {
        let mut bx = self.box_state.clone(); let mut j = 0usize; let mut k = 0usize;
        let skip = (offset % Self::SEG) + self.seg_skip(offset / Self::SEG);
        for i in -(skip as isize)..(buf.len() as isize) {
            j = (j + 1) % self.n; k = (bx[j] as usize + k) % self.n; bx.swap(j, k);
            if i >= 0 { buf[i as usize] ^= bx[(bx[j] as usize + bx[k] as usize) % self.n]; }
        }
    }
}

struct StaticCipher;
impl StaticCipher {
    fn decrypt(&self, buf: &mut [u8], offset: usize) {
        const BOX: [u8; 256] = [
            0x77,0x48,0x32,0x73,0xDE,0xF2,0xC0,0xC8,0x95,0xEC,0x30,0xB2,0x51,0xC3,0xE1,0xA0,
            0x9E,0xE6,0x9D,0xCF,0xFA,0x7F,0x14,0xD1,0xCE,0xB8,0xDC,0xC3,0x4A,0x67,0x93,0xD6,
            0x28,0xC2,0x91,0x70,0xCA,0x8D,0xA2,0xA4,0xF0,0x08,0x61,0x90,0x7E,0x6F,0xA2,0xE0,
            0xEB,0xAE,0x3E,0xB6,0x67,0xC7,0x92,0xF4,0x91,0xB5,0xF6,0x6C,0x5E,0x84,0x40,0xF7,
            0xF3,0x1B,0x02,0x7F,0xD5,0xAB,0x41,0x89,0x28,0xF4,0x25,0xCC,0x52,0x11,0xAD,0x43,
            0x68,0xA6,0x41,0x8B,0x84,0xB5,0xFF,0x2C,0x92,0x4A,0x26,0xD8,0x47,0x6A,0x7C,0x95,
            0x61,0xCC,0xE6,0xCB,0xBB,0x3F,0x47,0x58,0x89,0x75,0xC3,0x75,0xA1,0xD9,0xAF,0xCC,
            0x08,0x73,0x17,0xDC,0xAA,0x9A,0xA2,0x16,0x41,0xD8,0xA2,0x06,0xC6,0x8B,0xFC,0x66,
            0x34,0x9F,0xCF,0x18,0x23,0xA0,0x0A,0x74,0xE7,0x2B,0x27,0x70,0x92,0xE9,0xAF,0x37,
            0xE6,0x8C,0xA7,0xBC,0x62,0x65,0x9C,0xC2,0x08,0xC9,0x88,0xB3,0xF3,0x43,0xAC,0x74,
            0x2C,0x0F,0xD4,0xAF,0xA1,0xC3,0x01,0x64,0x95,0x4E,0x48,0x9F,0xF4,0x35,0x78,0x95,
            0x7A,0x39,0xD6,0x6A,0xA0,0x6D,0x40,0xE8,0x4F,0xA8,0xEF,0x11,0x1D,0xF3,0x1B,0x3F,
            0x3F,0x07,0xDD,0x6F,0x5B,0x19,0x30,0x19,0xFB,0xEF,0x0E,0x37,0xF0,0x0E,0xCD,0x16,
            0x49,0xFE,0x53,0x47,0x13,0x1A,0xBD,0xA4,0xF1,0x40,0x19,0x60,0x0E,0xED,0x68,0x09,
            0x06,0x5F,0x4D,0xCF,0x3D,0x1A,0xFE,0x20,0x77,0xE4,0xD9,0xDA,0xF9,0xA4,0x2B,0x76,
            0x1C,0x71,0xDB,0x00,0xBC,0xFD,0x0C,0x6C,0xA5,0x47,0xF7,0xF6,0x00,0x79,0x4A,0x11,
        ];
        for (i, byte) in buf.iter_mut().enumerate() {
            let at = offset + i;
            let period = if at > 0x7fff { at % 0x7fff } else { at };
            *byte ^= BOX[(period * period + 27) & 0xff];
        }
    }
}

enum QmcCipher { Map(MapCipher), Rc4(Rc4Cipher), Static(StaticCipher) }
impl QmcCipher {
    fn new(key: Vec<u8>) -> Option<Self> {
        if key.len() > 300 { Some(Self::Rc4(Rc4Cipher::new(key))) }
        else if !key.is_empty() { Some(Self::Map(MapCipher::new(key))) }
        else { None }
    }
    fn decrypt(&self, buf: &mut [u8], offset: usize) {
        match self { Self::Map(m) => m.decrypt(buf, offset), Self::Rc4(r) => r.decrypt(buf, offset), Self::Static(s) => s.decrypt(buf, offset) }
    }
    fn static_cipher() -> Self { Self::Static(StaticCipher) }
}

struct KggHeader { audio_offset: usize, audio_hash: String }
fn parse_kgg_header(data: &[u8]) -> Result<KggHeader, String> {
    if data.len() < 0x4C || data[..16] != KGM_MAGIC { return Err("invalid KGG file".into()); }
    let audio_offset = u32::from_le_bytes(data[0x10..0x14].try_into().unwrap()) as usize;
    let crypto_ver = u32::from_le_bytes(data[0x14..0x18].try_into().unwrap());
    if crypto_ver != 5 { return Err(format!("unsupported crypto version {}", crypto_ver)); }
    let pos = 0x3C + 8;
    let hash_len = u32::from_le_bytes(data[pos..pos+4].try_into().unwrap()) as usize;
    let audio_hash = String::from_utf8_lossy(&data[pos+4..pos+4+hash_len]).to_string();
    Ok(KggHeader { audio_offset, audio_hash })
}

fn sniff_ext(data: &[u8]) -> &'static str {
    if data.starts_with(b"ID3") { "mp3" }
    else if data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0 { "mp3" }
    else if data.starts_with(b"fLaC") { "flac" }
    else if data.starts_with(b"OggS") { "ogg" }
    else if data.starts_with(b"RIFF") && data.len() >= 12 && &data[8..12] == b"WAVE" { "wav" }
    else if data.starts_with(b"ADIF") || data.starts_with(&[0xff, 0xf1]) || data.starts_with(&[0xff, 0xf9]) { "aac" }
    else if data.len() >= 8 && &data[4..8] == b"ftyp" { "m4a" }
    else if data.starts_with(&[0x30, 0x26, 0xB2, 0x75]) { "wma" }
    else if data.starts_with(b"FRM8") { "dff" }
    else { "bin" }
}

/// 手机客户端会给文件追加音频后缀（如 "xxx.kgg.flac"），
/// 这里剥掉这层外壳并返回真正的容器扩展名（小写）。
/// 单文件解密、批量解密、目录监控都走这一个函数，避免三处判断不一致。
pub(crate) fn container_ext(filename: &str) -> String {
    const AUDIO_SUFFIXES: [&str; 7] = ["mp3", "flac", "ogg", "m4a", "aac", "wav", "dff"];
    let mut name = filename;
    if let Some((stem, outer)) = name.rsplit_once('.') {
        if AUDIO_SUFFIXES.contains(&outer.to_ascii_lowercase().as_str()) {
            name = stem;
        }
    }
    name.rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

/// 去掉真实容器扩展名后的文件名，用作解密输出名。
/// "song.kgg.flac" -> "song"，避免输出成 "song.kgg.mp3"。
/// 只有剥掉外壳后确实得到受支持的容器扩展名才剥离，普通文件名原样返回。
pub(crate) fn container_stem(filename: &str) -> String {
    const AUDIO_SUFFIXES: [&str; 7] = ["mp3", "flac", "ogg", "m4a", "aac", "wav", "dff"];
    if let Some((stem, outer)) = filename.rsplit_once('.') {
        if AUDIO_SUFFIXES.contains(&outer.to_ascii_lowercase().as_str()) {
            if let Some((inner_stem, inner_ext)) = stem.rsplit_once('.') {
                if is_supported_audio_ext(inner_ext) {
                    return inner_stem.to_string();
                }
            }
            return filename.to_string();
        }
    }
    match filename.rsplit_once('.') {
        Some((stem, ext)) if is_supported_audio_ext(ext) => stem.to_string(),
        _ => filename.to_string(),
    }
}

fn is_supported_audio_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
            "kgg" | "kgm" | "kgma" | "vpr" | "kge" | "ncm" | "kwm"
            | "mflac" | "mflac0" | "mflac1" | "mgg" | "mgg0" | "mgg1" | "mggl"
            | "qmc0" | "qmc2" | "qmc3" | "qmc4" | "qmc6" | "qmc8"
            | "qmcflac" | "qmcogg" | "tkm"
    )
}

/// 按完整文件名判断是否受支持，兼容双扩展名与 .kge。
fn is_supported_audio_file(name: &str) -> bool {
    is_supported_audio_ext(&container_ext(name))
}

fn is_supported_watch_file(name: &str) -> bool {
    is_supported_audio_file(name) || container_ext(name) == "krc"
}

fn decrypt_watch_file(data: &[u8], path: &str) -> Result<(Vec<u8>, String), String> {
    if container_ext(path) == "krc" {
        return Ok((decrypt_krc_bytes(data)?.into_bytes(), "lrc".into()));
    }
    formats::decrypt_file(data, path)
}

fn extract_ekey_map(db_bytes: &[u8]) -> Result<HashMap<String, String>, String> {
    let tmp = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
    std::fs::write(tmp.path(), db_bytes).map_err(|e| e.to_string())?;
    let conn = Connection::open(tmp.path()).map_err(|e| e.to_string())?;
    let mut result = HashMap::new();
    let mut stmt = conn.prepare("SELECT EncryptionKeyId, EncryptionKey FROM ShareFileItems WHERE EncryptionKey IS NOT NULL AND EncryptionKey != ''").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(|e| e.to_string())?;
    for row in rows { if let Ok((k, v)) = row { if !v.is_empty() { result.insert(k, v); } } }
    Ok(result)
}

fn query_song_list(db_bytes: &[u8]) -> Result<Vec<SongInfo>, String> {
    let tmp = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
    std::fs::write(tmp.path(), db_bytes).map_err(|e| e.to_string())?;
    let conn = Connection::open(tmp.path()).map_err(|e| e.to_string())?;
    let mut stmt = conn.prepare("SELECT FileName, FileNamePure, SongName, Artist, Album, BitRate, Duration, FileSize, Quality, EncryptionKeyId FROM ShareFileItems WHERE EncryptionKey IS NOT NULL AND EncryptionKey != '' ORDER BY id").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |row| {
        let fn_name: String = row.get::<_, Option<String>>(0)?.unwrap_or_default();
        let fn_pure: String = row.get::<_, Option<String>>(1)?.unwrap_or_default();
        let song: String = row.get::<_, Option<String>>(2)?.unwrap_or_default();
        let artist: String = row.get::<_, Option<String>>(3)?.unwrap_or_default();
        let album: String = row.get::<_, Option<String>>(4)?.unwrap_or_default();
        let bitrate: i64 = row.get::<_, Option<i64>>(5)?.unwrap_or(0);
        let duration: i64 = row.get::<_, Option<i64>>(6)?.unwrap_or(0);
        let fsize: i64 = row.get::<_, Option<i64>>(7)?.unwrap_or(0);
        let quality: String = row.get::<_, Option<String>>(8)?.unwrap_or_default();
        let ek_id: String = row.get::<_, Option<String>>(9)?.unwrap_or_default();
        let display = if !song.is_empty() { song.clone() } else if !fn_pure.is_empty() { fn_pure.clone() } else { fn_name.clone() };
        Ok(SongInfo { filename: fn_pure, display_name: display, song_name: song, artist, album, bitrate, duration_ms: duration, file_size: fsize, quality, audio_hash: ek_id })
    }).map_err(|e| e.to_string())?;
    let mut songs = Vec::new();
    for row in rows { if let Ok(s) = row { songs.push(s); } }
    Ok(songs)
}

fn find_db_path() -> Option<std::path::PathBuf> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let mut candidates = vec![
        cwd.clone(),
        cwd.join("tools"),
        cwd.join(".."),
        cwd.join("../.."),
    ];
    for var in ["APPDATA", "LOCALAPPDATA"] {
        if let Ok(base) = std::env::var(var) {
            candidates.push(std::path::Path::new(&base).join("KuGou8"));
            candidates.push(std::path::Path::new(&base).join("KuGou"));
        }
    }
    for dir in &candidates {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().map_or(false, |e| e.eq_ignore_ascii_case("db"))
                    && path.file_name().map_or(false, |n| n.to_string_lossy().eq_ignore_ascii_case("KGMusicV3.db"))
                { return Some(path); }
            }
        }
    }
    None
}

// ---- Monitor ----
struct MonitorState { watcher: Option<notify::RecommendedWatcher> }

#[derive(Serialize, Clone)]
struct MonitorEvent { event_type: String, filename: String, message: String }

fn wait_for_stable(path: &Path) -> bool {
    let mut last_size = 0u64; let mut stable = 0;
    for _ in 0..60 {
        match std::fs::metadata(path) {
            Ok(m) => { let sz = m.len(); if sz == last_size && sz > 0 { stable += 1; if stable >= 4 { return true; } } else { stable = 0; } last_size = sz; }
            Err(_) => return false,
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    false
}

fn decrypt_kgg_bytes(file_data: &[u8], keys: &AudioKeyCache) -> Result<(Vec<u8>, String), String> {
    let header = parse_kgg_header(file_data)?;
    // 优先读桌面端 KGMusicV3.db；找不到/没有 hash 时回退到安卓酷狗概念版的 MMKV 密钥库
    let ekey = keys.lookup_ekey(&header.audio_hash)?;
    let raw_key = derive_key(ekey)?;
    let cipher = QmcCipher::new(raw_key).ok_or("cipher creation failed")?;
    let mut audio = file_data[header.audio_offset..].to_vec();
    cipher.decrypt(&mut audio, 0);
    let fmt = sniff_ext(&audio).to_string();
    if fmt == "bin" { return Err("unrecognized audio format".into()); }
    Ok((audio, fmt))
}

/// 解析酷狗概念版安卓端的 MMKV 密钥文件 `mggkey_multi_process`。
/// 内容为 mggHash(EncryptionKeyId) -> ekey(EncryptionKey) 的键值对。
/// MMKV 存储格式：每项为 [32位hex hash][varint 长度][varint 字符串长度][字符串]。
fn parse_mmkv_ekey_map(data: &[u8]) -> HashMap<String, String> {
    fn read_varint(d: &[u8], at: usize) -> Option<(u64, usize)> {
        let mut val: u64 = 0; let mut shift = 0; let mut i = at;
        loop {
            let b = *d.get(i)?;
            val |= ((b & 0x7f) as u64) << shift;
            i += 1;
            if b & 0x80 == 0 { break; }
            shift += 7;
            if shift > 63 { return None; }
        }
        Some((val, i))
    }
    let mut map = HashMap::new();
    let mut i = 0usize;
    while i + 32 <= data.len() {
        let chunk = &data[i..i + 32];
        if chunk.iter().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(h) = std::str::from_utf8(chunk) {
                let h = h.to_ascii_lowercase();
                // 跳过第一个 varint（整项长度），再读第二个 varint 作为字符串长度
                if let Some((_, p)) = read_varint(data, i + 32) {
                    if let Some((len, p2)) = read_varint(data, p) {
                        let len = len as usize;
                        if p2 + len <= data.len() {
                            let s = &data[p2..p2 + len];
                            if s.iter().all(|b| b.is_ascii() || *b == 0) {
                                let val = String::from_utf8_lossy(s).trim_end_matches('\0').to_string();
                                if !val.is_empty() && val.len() > 16 {
                                    map.insert(h.clone(), val);
                                    i = p2 + len;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    map
}

/// 在 exe 同目录 / tools / 上一级 / APPDATA 下查找安卓密钥库或桌面密钥库。
fn find_keyfile(name: &str) -> Option<PathBuf> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut candidates = vec![
        cwd.clone(),
        cwd.join("tools"),
        cwd.join(".."),
        cwd.join("../.."),
    ];
    for var in ["APPDATA", "LOCALAPPDATA"] {
        if let Ok(base) = std::env::var(var) {
            candidates.push(PathBuf::from(&base).join("KuGou8"));
            candidates.push(PathBuf::from(&base).join("KuGou"));
        }
    }
    for dir in &candidates {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.file_name().map_or(false, |n| n.to_string_lossy() == name) {
                    return Some(path);
                }
            }
        }
    }
    None
}

type KeyMap = HashMap<String, String>;
type KeyLoad = Result<Option<KeyMap>, String>;

// Cache each source only for the lifetime of one operation.
#[derive(Default)]
struct AudioKeyCache {
    desktop: OnceCell<KeyLoad>,
    mmkv: OnceCell<KeyLoad>,
}

fn cached_keys(
    cache: &OnceCell<KeyLoad>,
    load: impl FnOnce() -> KeyLoad,
) -> Result<Option<&KeyMap>, String> {
    cache.get_or_init(load).as_ref().map(Option::as_ref).map_err(Clone::clone)
}

impl AudioKeyCache {
    fn desktop_keys(&self) -> Result<Option<&KeyMap>, String> {
        cached_keys(&self.desktop, || {
            let Some(path) = find_db_path() else { return Ok(None) };
            let raw = std::fs::read(path).map_err(|e| format!("读取 KGMusicV3.db 失败: {e}"))?;
            extract_ekey_map(&decrypt_database(&raw)).map(Some)
        })
    }

    fn lookup_ekey(&self, audio_hash: &str) -> Result<&str, String> {
        if let Some(key) = self.desktop_keys()?.and_then(|map| map.get(audio_hash)) {
            return Ok(key);
        }
        let mmkv = cached_keys(&self.mmkv, || {
            let Some(path) = find_keyfile("mggkey_multi_process") else { return Ok(None) };
            let raw = std::fs::read(path).map_err(|e| format!("读取 mggkey_multi_process 失败: {e}"))?;
            Ok(Some(parse_mmkv_ekey_map(&raw)))
        })?;
        if let Some(key) = mmkv.and_then(|map| map.get(audio_hash)) {
            return Ok(key);
        }
        Err(format!("ekey not found for hash {audio_hash}（未找到 KGMusicV3.db 或 mggkey_multi_process）"))
    }
}

fn find_kugou_download_dir() -> Option<String> {
    let candidates = ["D:\\KuGou\\KugouMusic", "D:\\KuGou", "D:\\Music\\KuGou", "C:\\KuGou\\KugouMusic"];
    for c in &candidates { if Path::new(c).exists() { return Some(c.to_string()); } }
    let home = std::env::var("USERPROFILE").ok()?;
    let music = Path::new(&home).join("Music").join("KuGou");
    if music.exists() { return Some(music.to_string_lossy().into()); }
    None
}


// ---- KRC lyrics decryption ----
const KRC_MAGIC: &[u8] = b"krc1";
const KRC_XOR_KEY: [u8; 16] = [
    0x40, 0x47, 0x61, 0x77, 0x5E, 0x32, 0x74, 0x47,
    0x51, 0x36, 0x31, 0x2D, 0xCE, 0xD2, 0x6E, 0x69,
];

fn decrypt_krc_bytes(data: &[u8]) -> Result<String, String> {
    if data.len() < 4 || &data[..4] != KRC_MAGIC {
        return Err("not a KRC file".into());
    }
    let encrypted = &data[4..];
    let mut decrypted = Vec::with_capacity(encrypted.len());
    for (i, &b) in encrypted.iter().enumerate() {
        decrypted.push(b ^ KRC_XOR_KEY[i % 16]);
    }
    let mut decoder = ZlibDecoder::new(&decrypted[..]);
    let mut output = String::new();
    decoder.read_to_string(&mut output).map_err(|e| format!("decompress error: {}", e))?;
    Ok(krc_to_lrc(&output))
}

/// 将 KRC 内部格式转为标准 LRC。
/// 剥掉逐字时间标签、把 [毫秒,持续] 转成 [分:秒.厘秒]、
/// 过滤非标准元数据、去 BOM。
fn krc_to_lrc(krc: &str) -> String {
    let krc = krc.strip_prefix('\u{feff}').unwrap_or(krc);
    let allowed_meta = ["[ti:", "[ar:", "[al:", "[by:", "[offset:"];
    let mut out = String::with_capacity(krc.len());
    for line in krc.lines() {
        if line.is_empty() { continue; }
        // 歌词行：[起始毫秒,持续毫秒]<逐字标签...>文本<逐字标签...>文本...
        if line.starts_with('[') && line[1..].chars().next().map_or(false, |c| c.is_ascii_digit()) {
            // 检查 [数字,数字] 格式
            if let Some(close) = line.find(']') {
                let tag = &line[1..close];
                let rest = &line[close + 1..];
                if let Some(comma) = tag.find(',') {
                    if let Ok(start_ms) = tag[..comma].parse::<u64>() {
                        let mm = start_ms / 60000;
                        let ss = (start_ms % 60000) as f64 / 1000.0;
                        // 剥掉逐字时间标签 <数字,数字,数字>
                        let text = strip_word_tags(rest);
                        out.push_str(&format!("[{:02}:{:05.2}]{}\n", mm, ss, text));
                        continue;
                    }
                }
                // 元数据标签如 [ar:xxx] —— 只保留标准项
                if allowed_meta.iter().any(|m| line.starts_with(m)) {
                    out.push_str(line);
                    out.push('\n');
                }
                // 非标准标签（id、hash、sign、qq、total、language、manualoffset）直接丢弃
            }
        } else if line.starts_with('[') {
            // 元数据标签
            if allowed_meta.iter().any(|m| line.starts_with(m)) {
                out.push_str(line);
                out.push('\n');
            }
        } else if !line.is_empty() {
            // 不带标签的纯文本 —— 原样保留
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// 去掉 <数字,数字,数字> 逐字时间标签，只保留文本。
fn strip_word_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '<' {
            // 跳到匹配的 > 为止
            for c2 in chars.by_ref() {
                if c2 == '>' { break; }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn find_kugou_lyrics_dir() -> Option<String> {
    let candidates = [
        "D:\\KuGou\\Lyric", "D:\\KuGou\\Lyrics",
        "C:\\KuGou\\Lyric", "C:\\KuGou\\Lyrics",
    ];
    for c in &candidates {
        if Path::new(c).exists() { return Some(c.to_string()); }
    }
    let home = std::env::var("USERPROFILE").ok()?;
    for name in &["Lyric", "Lyrics"] {
        let p = Path::new(&home).join("Music").join(name);
        if p.exists() { return Some(p.to_string_lossy().into()); }
    }
    None
}

// ---- Tauri types ----
#[derive(Serialize)]
struct SongInfo { filename: String, display_name: String, song_name: String, artist: String, album: String, bitrate: i64, duration_ms: i64, file_size: i64, quality: String, audio_hash: String }

#[derive(Serialize)]
struct DecryptResultData { audio: Vec<u8>, format: String, title: String }

#[derive(Serialize)]
struct SongListResult { success: bool, total: usize, songs: Vec<SongInfo>, error: Option<String> }

#[derive(Serialize, Clone)]
struct BatchItem { filename: String, success: bool, format: String, error: Option<String> }

#[derive(Serialize)]
struct BatchResult { total: usize, succeeded: usize, failed: usize, items: Vec<BatchItem> }

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchProgress {
    job_id: String,
    total: usize,
    processed: usize,
    succeeded: usize,
    failed: usize,
    current_file: String,
}

// ---- Commands ----
#[tauri::command]
fn decrypt_kgg(file_data: Vec<u8>, filename: String) -> Result<DecryptResultData, String> {
    let (audio, fmt) = formats::decrypt_file(&file_data, &filename)?;
    let title = std::path::Path::new(&filename).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or(filename);
    Ok(DecryptResultData { audio, format: fmt, title })
}

/// 扩展界面使用的统一解码入口。
/// 旧的 `decrypt_kgg` 命令保留为兼容旧前端的别名。
#[tauri::command]
fn decrypt_file(file_data: Vec<u8>, filename: String, format: Option<String>) -> Result<DecryptResultData, String> {
    let target = transcode::OutputFormat::parse(format.as_deref().unwrap_or(""));
    let (audio, fmt) = formats::decrypt_file(&file_data, &filename)?;
    let (audio, fmt) = apply_output_format(audio, fmt, target)?;
    let title = std::path::Path::new(&filename)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or(filename);
    Ok(DecryptResultData { audio, format: fmt, title })
}

/// 按用户选择的目标格式处理解密后的音频。
/// `Original` 原样返回；`Mp3` 解码后重新编码为 MP3。
fn apply_output_format(audio: Vec<u8>, fmt: String, target: transcode::OutputFormat) -> Result<(Vec<u8>, String), String> {
    match target {
        transcode::OutputFormat::Original => Ok((audio, fmt)),
        transcode::OutputFormat::Mp3 => {
            // 本来就是 MP3 就不重复编码，避免二次有损压缩。
            if fmt.eq_ignore_ascii_case("mp3") {
                return Ok((audio, fmt));
            }
            let mp3 = transcode::transcode_to_mp3(&audio)?;
            Ok((mp3, "mp3".to_string()))
        }
    }
}

#[tauri::command]
fn get_songs() -> SongListResult {
    match find_db_path() {
        Some(path) => match std::fs::read(&path) {
            Ok(raw) => { let plain = decrypt_database(&raw); match query_song_list(&plain) { Ok(songs) => SongListResult { success: true, total: songs.len(), songs, error: None }, Err(e) => SongListResult { success: false, total: 0, songs: vec![], error: Some(e) } } }
            Err(e) => SongListResult { success: false, total: 0, songs: vec![], error: Some(e.to_string()) }
        },
        None => SongListResult { success: false, total: 0, songs: vec![], error: Some("Database not found".into()) }
    }
}

#[tauri::command]
fn start_monitor(watch_dir: String, output_dir: String, format: Option<String>, state: tauri::State<'_, std::sync::Mutex<MonitorState>>, app: tauri::AppHandle) -> Result<String, String> {
    let target_format = transcode::OutputFormat::parse(format.as_deref().unwrap_or(""));
    std::fs::create_dir_all(&output_dir).map_err(|e| format!("创建输出目录失败: {e}"))?;
    { let mut s = state.lock().unwrap(); s.watcher = None; }
    let out_dir = output_dir.clone();
    let app_h = app.clone();
    let mut watcher = notify::recommended_watcher(move |res: Result<Event, _>| {
        if let Ok(event) = res {
            if !matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) { return; }
            for p in &event.paths {
                if p.file_name().is_some_and(|n| is_supported_watch_file(&n.to_string_lossy())) {
                    let fp = p.clone(); let od = out_dir.clone(); let ah = app_h.clone();
                    let fname = fp.file_name().map(|s| container_stem(&s.to_string_lossy())).unwrap_or_default();
                    let _ = ah.emit("monitor-event", MonitorEvent { event_type: "detect".into(), filename: fname.clone(), message: "detected".into() });
                    std::thread::spawn(move || {
                        if !wait_for_stable(&fp) { let _ = ah.emit("monitor-event", MonitorEvent { event_type: "error".into(), filename: fname, message: "timeout".into() }); return; }
                        match std::fs::read(&fp) {
                            Ok(data) => match decrypt_watch_file(&data, &fp.to_string_lossy()) {
                                Ok((audio, fmt)) => {
                                    // 监控线程固定使用启动时的转码设置。
                                    let converted = apply_output_format(audio, fmt, target_format);
                                    match converted {
                                        Ok((audio, fmt)) => {
                                            let stem = fp.file_name().map(|s| container_stem(&s.to_string_lossy())).unwrap_or_else(|| "output".into());
                                            let out_path = Path::new(&od).join(stem + "." + &fmt);
                                            match std::fs::write(&out_path, &audio) {
                                                Ok(_) => { let _ = ah.emit("monitor-event", MonitorEvent { event_type: "success".into(), filename: fname, message: format!(".{}", fmt) }); }
                                                Err(e) => { let _ = ah.emit("monitor-event", MonitorEvent { event_type: "error".into(), filename: fname, message: format!("save: {}", e) }); }
                                            }
                                        }
                                        Err(e) => { let _ = ah.emit("monitor-event", MonitorEvent { event_type: "error".into(), filename: fname, message: e }); }
                                    }
                                }
                                Err(e) => { let _ = ah.emit("monitor-event", MonitorEvent { event_type: "error".into(), filename: fname, message: e }); }
                            },
                            Err(e) => { let _ = ah.emit("monitor-event", MonitorEvent { event_type: "error".into(), filename: fname, message: format!("read: {}", e) }); }
                        }
                    });
                }
            }
        }
    }).map_err(|e| e.to_string())?;
    watcher.watch(Path::new(&watch_dir), RecursiveMode::NonRecursive).map_err(|e| e.to_string())?;
    { let mut s = state.lock().unwrap(); s.watcher = Some(watcher); }
    Ok("ok".into())
}

#[tauri::command]
fn stop_monitor(state: tauri::State<'_, std::sync::Mutex<MonitorState>>) -> Result<String, String> {
    let mut s = state.lock().unwrap(); s.watcher = None; Ok("ok".into())
}

#[tauri::command]
async fn batch_decrypt(
    input_dir: String,
    output_dir: String,
    job_id: String,
    format: Option<String>,
    app: tauri::AppHandle,
) -> Result<BatchResult, String> {
    let target = transcode::OutputFormat::parse(format.as_deref().unwrap_or(""));
    tauri::async_runtime::spawn_blocking(move || {
        run_audio_batch(
            Path::new(&input_dir), Path::new(&output_dir), job_id, target,
            |event| { let _ = app.emit("batch-progress", event); },
            |event| { let _ = app.emit("monitor-event", event); },
        )
    })
    .await
    .map_err(|e| format!("后台批量任务异常结束: {e}"))?
}

fn run_audio_batch(
    input_dir: &Path,
    output_dir: &Path,
    job_id: String,
    target_format: transcode::OutputFormat,
    mut on_progress: impl FnMut(BatchProgress),
    mut on_activity: impl FnMut(MonitorEvent),
) -> Result<BatchResult, String> {
    if output_dir.as_os_str().is_empty() {
        return Err("请选择单独的输出目录".into());
    }
    let entries = std::fs::read_dir(input_dir).map_err(|e| format!("读取输入目录失败: {e}"))?;
    std::fs::create_dir_all(output_dir).map_err(|e| format!("创建输出目录失败: {e}"))?;
    let canonical_input = input_dir.canonicalize().map_err(|e| format!("解析输入目录失败: {e}"))?;
    let canonical_output = output_dir.canonicalize().map_err(|e| format!("解析输出目录失败: {e}"))?;
    if canonical_input == canonical_output {
        return Err("输出目录不能和输入目录相同".into());
    }
    let mut supported_files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取目录项失败: {e}"))?;
        let path = entry.path();
        if path.file_name().is_some_and(|n| is_supported_audio_file(&n.to_string_lossy()))
            && entry.file_type().map_err(|e| format!("读取文件类型失败: {e}"))?.is_file()
        {
            supported_files.push(path);
        }
    }
    supported_files.sort();
    let total = supported_files.len();
    let mut progress = BatchProgress {
        job_id, total, processed: 0, succeeded: 0, failed: 0, current_file: String::new(),
    };
    let mut items = Vec::with_capacity(total);
    let keys = AudioKeyCache::default();
    on_progress(progress.clone());

    for path in supported_files {
        // 用 container_stem 而不是 file_stem：".kgg.flac" 若用 file_stem 会得到 "song.kgg"，
        // 输出就成了 "song.kgg.mp3"。
        let filename = path
            .file_name()
            .map(|s| container_stem(&s.to_string_lossy()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "output".to_string());
        on_activity(MonitorEvent {
            event_type: "detect".into(), filename: filename.clone(), message: "batch".into(),
        });
        let result = (|| {
            let data = std::fs::read(&path).map_err(|e| format!("read: {e}"))?;
            let (audio, format) = formats::decrypt_file_with_keys(&data, &path.to_string_lossy(), &keys)?;
            let (audio, format) = apply_output_format(audio, format, target_format)?;
            let saved_name = write_unique_audio(&canonical_output, &filename, &format, &audio)
                .map_err(|e| format!("save: {e}"))?;
            Ok::<_, String>((format, saved_name))
        })();
        let (event_type, message, item) = match result {
            Ok((format, saved_name)) => {
                progress.succeeded += 1;
                ("success", saved_name, BatchItem { filename: filename.clone(), success: true, format, error: None })
            }
            Err(error) => {
                progress.failed += 1;
                ("error", error.clone(), BatchItem {
                    filename: filename.clone(), success: false, format: String::new(), error: Some(error),
                })
            }
        };
        items.push(item);
        on_activity(MonitorEvent { event_type: event_type.into(), filename: filename.clone(), message });
        progress.processed += 1;
        progress.current_file = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or(filename);
        on_progress(progress.clone());
    }
    Ok(BatchResult { total, succeeded: progress.succeeded, failed: progress.failed, items })
}

fn write_unique_audio(output_dir: &Path, stem: &str, format: &str, audio: &[u8]) -> io::Result<String> {
    let mut staged = tempfile::NamedTempFile::new_in(output_dir)?;
    staged.write_all(audio)?;
    for suffix in 1u64.. {
        let name = if suffix == 1 {
            format!("{stem}.{format}")
        } else {
            format!("{stem} ({suffix}).{format}")
        };
        match staged.persist_noclobber(output_dir.join(&name)) {
            Ok(_) => return Ok(name),
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => staged = err.file,
            Err(err) => return Err(err.error),
        }
    }
    unreachable!()
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn key_source_is_loaded_once_per_cache() {
        let reads = Cell::new(0);
        let cache = OnceCell::new();
        for key in ["first", "second", "missing"] {
            let map = cached_keys(&cache, || {
                reads.set(reads.get() + 1);
                Ok(Some(HashMap::from([
                    ("first".into(), "fixture-a".into()),
                    ("second".into(), "fixture-b".into()),
                ])))
            })
            .unwrap()
            .unwrap();
            assert_eq!(map.contains_key(key), key != "missing");
        }
        assert_eq!(reads.get(), 1);
    }

    #[test]
    fn unique_audio_preserves_existing_files_and_uses_next_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("track.ogg");
        std::fs::write(&existing, b"original").unwrap();

        let first = write_unique_audio(dir.path(), "track", "ogg", b"one").unwrap();
        let second = write_unique_audio(dir.path(), "track", "ogg", b"two").unwrap();
        assert_eq!(first, "track (2).ogg");
        assert_eq!(second, "track (3).ogg");
        assert_eq!(std::fs::read(existing).unwrap(), b"original");
        assert_eq!(std::fs::read(dir.path().join(first)).unwrap(), b"one");
        assert_eq!(std::fs::read(dir.path().join(second)).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn batch_reports_progress_for_success_and_failure_without_overwriting() {
        let input = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        let source = input.path().join("a.qmc0");
        let mut encrypted = b"OggS synthetic batch fixture".to_vec();
        QmcCipher::static_cipher().decrypt(&mut encrypted, 0);
        std::fs::write(&source, &encrypted).unwrap();
        std::fs::write(input.path().join("b.qmc0"), b"x").unwrap();
        std::fs::write(input.path().join("ignored.txt"), b"note").unwrap();
        let existing = output.path().join("a.ogg");
        std::fs::write(&existing, b"existing").unwrap();

        let mut events = Vec::new();
        let result = run_audio_batch(
            input.path(), output.path(), "fixture".into(), transcode::OutputFormat::Original,
            |event| events.push(event), |_| {},
        )
        .unwrap();
        assert_eq!((result.total, result.succeeded, result.failed), (2, 1, 1));
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.job_id == "fixture" && e.total == 2));
        assert_eq!((events[0].processed, events[0].current_file.as_str()), (0, ""));
        assert_eq!((events[1].processed, events[1].succeeded), (1, 1));
        assert_eq!((events[2].processed, events[2].failed), (2, 1));
        assert_eq!(events[2].current_file, "b.qmc0");
        assert_eq!(std::fs::read(existing).unwrap(), b"existing");
        assert_eq!(std::fs::read(output.path().join("a (2).ogg")).unwrap(), b"OggS synthetic batch fixture");
        assert_eq!(std::fs::read(source).unwrap(), encrypted);
    }

    #[test]
    fn batch_refuses_the_same_directory_through_an_alias() {
        let dir = tempfile::tempdir().unwrap();
        let result = run_audio_batch(
            dir.path(), &dir.path().join("."), "fixture".into(), transcode::OutputFormat::Original,
            |_| {}, |_| {},
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[tauri::command]
fn get_kugou_dir() -> Option<String> { find_kugou_download_dir() }

#[tauri::command]
fn get_kugou_lyrics_dir() -> Option<String> { find_kugou_lyrics_dir() }

#[tauri::command]
fn decrypt_krc(file_data: Vec<u8>) -> Result<String, String> {
    decrypt_krc_bytes(&file_data)
}

#[tauri::command]
fn batch_decrypt_lyrics(input_dir: String, output_dir: String, app: tauri::AppHandle) -> Result<BatchResult, String> {
    std::fs::create_dir_all(&output_dir).map_err(|e| format!("创建输出目录失败: {e}"))?;
    let mut items = Vec::new();
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let entries = std::fs::read_dir(&input_dir).map_err(|e| e.to_string())?;
    let mut krc_files: Vec<_> = entries.flatten()
        .filter(|e| e.path().extension().map_or(false, |ext| ext == "krc"))
        .collect();
    krc_files.sort_by_key(|e| e.path());
    let total = krc_files.len();
    for entry in krc_files {
        let path = entry.path();
        let fname = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let _ = app.emit("monitor-event", MonitorEvent {
            event_type: "detect".into(), filename: fname.clone(), message: "lyrics".into()
        });
        match std::fs::read(&path) {
            Ok(data) => match decrypt_krc_bytes(&data) {
                Ok(lrc_text) => {
                    let out_path = Path::new(&output_dir).join(format!("{}.lrc", fname));
                    match std::fs::write(&out_path, lrc_text.as_bytes()) {
                        Ok(_) => {
                            succeeded += 1;
                            let _ = app.emit("monitor-event", MonitorEvent {
                                event_type: "success".into(), filename: fname.clone(), message: ".lrc".into()
                            });
                            items.push(BatchItem { filename: fname, success: true, format: "lrc".into(), error: None });
                        }
                        Err(e) => {
                            failed += 1;
                            let msg = format!("save: {}", e);
                            let _ = app.emit("monitor-event", MonitorEvent {
                                event_type: "error".into(), filename: fname.clone(), message: msg.clone()
                            });
                            items.push(BatchItem { filename: fname, success: false, format: String::new(), error: Some(msg) });
                        }
                    }
                }
                Err(e) => {
                    failed += 1;
                    let _ = app.emit("monitor-event", MonitorEvent {
                        event_type: "error".into(), filename: fname.clone(), message: e.clone()
                    });
                    items.push(BatchItem { filename: fname, success: false, format: String::new(), error: Some(e) });
                }
            },
            Err(e) => {
                failed += 1;
                let msg = format!("read: {}", e);
                let _ = app.emit("monitor-event", MonitorEvent {
                    event_type: "error".into(), filename: fname.clone(), message: msg.clone()
                });
                items.push(BatchItem { filename: fname, success: false, format: String::new(), error: Some(msg) });
            }
        }
    }
    Ok(BatchResult { total, succeeded, failed, items })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init()).plugin(tauri_plugin_dialog::init())
        .manage(std::sync::Mutex::new(MonitorState { watcher: None }))
        .invoke_handler(tauri::generate_handler![decrypt_kgg, decrypt_file, get_songs, start_monitor, stop_monitor, get_kugou_dir, batch_decrypt, get_kugou_lyrics_dir, decrypt_krc, batch_decrypt_lyrics])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 { b |= 0x80; }
            out.push(b);
            if v == 0 { break; }
        }
    }

    fn build_mmkv(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&[0x10, 0x20, 0x30, 0x40]); // header junk
        for (h, val) in entries {
            d.extend_from_slice(h.as_bytes()); // 32-byte hash
            let vb = val.as_bytes();
            // 内层 varint 是字符串长度，外层 varint = 内层 varint 占的字节数 + 字符串长度
            let mut inner = Vec::new();
            write_varint(&mut inner, vb.len() as u64);
            let outer_len = inner.len() + vb.len();
            write_varint(&mut d, outer_len as u64);
            d.extend_from_slice(&inner);
            d.extend_from_slice(vb);
        }
        d
    }

    #[test]
    fn mmkv_parse_extracts_hash_ekey_map() {
        let data = build_mmkv(&[
            ("a0ecaf4a296ba889e48f3ffb01d70a8d", "YWJjZGVmZ2hpamtsbW5vcA=="),
            ("11111111111111111111111111111111", "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo="),
        ]);
        let map = parse_mmkv_ekey_map(&data);
        assert_eq!(map.get("a0ecaf4a296ba889e48f3ffb01d70a8d"), Some(&"YWJjZGVmZ2hpamtsbW5vcA==".to_string()));
        assert_eq!(map.get("11111111111111111111111111111111"), Some(&"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=".to_string()));
    }

    #[test]
    fn container_ext_strips_android_audio_suffix() {
        assert_eq!(container_ext("song.kgg.flac"), "kgg");
        assert_eq!(container_ext("song.kge.mp3"), "kge");
        assert_eq!(container_ext("song.kgg"), "kgg");
        assert_eq!(container_ext("song.KGE"), "kge");
        assert_eq!(container_ext("noext"), "");
    }

    #[test]
    fn container_stem_drops_audio_suffix_and_container_ext() {
        assert_eq!(container_stem("song.kgg.flac"), "song");
        assert_eq!(container_stem("song.kgg"), "song");
        // 普通音频文件名不应被误伤
        assert_eq!(container_stem("track.mp3"), "track.mp3");
    }

    #[test]
    fn batch_and_monitor_accept_kge_and_double_extension() {
        // 这是本次修复的核心：批量/监控以前只看末尾扩展名，会静默跳过这些文件。
        assert!(is_supported_audio_file("song.kge"));
        assert!(is_supported_audio_file("song.kgg.flac"));
        assert!(is_supported_audio_file("song.KGE.mp3"));
        assert!(is_supported_audio_file("song.ncm"));
        assert!(is_supported_watch_file("lyric.krc"));
        assert!(is_supported_watch_file("song.kgg.flac"));
        assert!(!is_supported_audio_file("readme.txt"));
        assert!(!is_supported_audio_file("song.mp3"));
    }
}
