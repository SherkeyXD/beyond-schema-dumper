use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct StringTable {
    map: BTreeMap<i32, String>,
}

impl StringTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, id: i32, value: impl Into<String>) {
        self.map.insert(id, value.into());
    }

    pub fn get(&self, id: i32) -> Option<&str> {
        self.map.get(&id).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// JSON object `{ "66099": "sm2l1m3_q#2", ... }`.
    pub fn load_json_map(&mut self, path: &Path) -> Result<usize> {
        let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let value: Value =
            serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        let obj = value
            .as_object()
            .context("string map must be a JSON object of id → string")?;
        let mut n = 0;
        for (k, v) in obj {
            let id: i32 = k
                .parse()
                .with_context(|| format!("string map key {k} is not an int32"))?;
            let s = v
                .as_str()
                .with_context(|| format!("string map value for {k} is not a string"))?;
            self.insert(id, s);
            n += 1;
        }
        Ok(n)
    }

    /// Load every `StringPoolN.byte` in `dir`.
    pub fn load_pool_dir(&mut self, dir: &Path) -> Result<usize> {
        let mut blocks: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for ent in fs::read_dir(dir).with_context(|| format!("read dir {}", dir.display()))? {
            let ent = ent?;
            let name = ent.file_name();
            let name = name.to_string_lossy();
            let Some(rest) = name.strip_prefix("StringPool") else {
                continue;
            };
            let Some(num) = rest.strip_suffix(".byte") else {
                continue;
            };
            if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let index: usize = num
                .parse()
                .with_context(|| format!("pool index in {name}"))?;
            let bytes = fs::read(ent.path())?;
            let strings =
                parse_uspc(&bytes).with_context(|| format!("parse {}", ent.path().display()))?;
            blocks.insert(index, strings);
        }
        if blocks.is_empty() {
            bail!("no StringPoolN.byte files in {}", dir.display());
        }
        let Some(block0) = blocks.get(&0) else {
            bail!("StringPool0.byte is required to compute the global id stride");
        };
        let stride = block0.len();
        if stride == 0 {
            bail!("StringPool0.byte has no strings");
        }
        let mut n = 0;
        for (block, strings) in &blocks {
            for (local, s) in strings.iter().enumerate() {
                let id = (*block * stride + local) as i32;
                self.insert(id, s.clone());
                n += 1;
            }
        }
        Ok(n)
    }
}

pub fn parse_uspc(mut data: &[u8]) -> Result<Vec<String>> {
    if data.len() >= 8 && &data[..4] != b"USPC" && &data[4..8] == b"USPC" {
        data = &data[4..];
    }
    if data.len() < 24 || &data[..4] != b"USPC" {
        bail!("missing USPC magic");
    }
    let version = i32::from_le_bytes(data[4..8].try_into().unwrap());
    let flags = i32::from_le_bytes(data[8..12].try_into().unwrap());
    let count = i32::from_le_bytes(data[12..16].try_into().unwrap());
    let raw_len = i32::from_le_bytes(data[16..20].try_into().unwrap());
    let stored = i32::from_le_bytes(data[20..24].try_into().unwrap());
    if version != 1 {
        bail!("unsupported USPC version {version}");
    }
    if count < 0 || raw_len < 0 || stored < 0 {
        bail!("negative USPC header field");
    }
    let stored = stored as usize;
    let raw_len = raw_len as usize;
    if data.len() < 24 + stored {
        bail!("USPC payload truncated");
    }
    let payload = &data[24..24 + stored];
    let raw = if flags & 1 != 0 {
        lz4_block_decode(payload, raw_len)?
    } else {
        if payload.len() < raw_len {
            bail!("USPC raw payload shorter than rawLength");
        }
        payload[..raw_len].to_vec()
    };
    parse_uncompressed(&raw, count as usize)
}

fn parse_uncompressed(raw: &[u8], count: usize) -> Result<Vec<String>> {
    if raw.len() < 4 {
        bail!("USPC uncompressed payload truncated");
    }
    let inner = i32::from_le_bytes(raw[0..4].try_into().unwrap());
    if inner != count as i32 {
        bail!("USPC count mismatch header={count} payload={inner}");
    }
    let base = 4 + 4 * count;
    if raw.len() < base {
        bail!("USPC offset table truncated");
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let rel = i32::from_le_bytes(raw[4 + 4 * i..8 + 4 * i].try_into().unwrap());
        if rel < 0 {
            bail!("negative string offset");
        }
        let at = base + rel as usize;
        if at + 4 > raw.len() {
            bail!("string record {i} out of range");
        }
        let len = i32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        if len < 0 {
            bail!("negative string length");
        }
        let len = len as usize;
        let start = at + 4;
        let end = start + len;
        if end > raw.len() {
            bail!("string {i} bytes out of range");
        }
        let s = std::str::from_utf8(&raw[start..end])
            .with_context(|| format!("string {i} is not utf-8"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Standard LZ4 block (not a frame). Matches Beyond `UniqueStringPool.Lz4Codec`.
pub fn lz4_block_decode(src: &[u8], dst_size: usize) -> Result<Vec<u8>> {
    lz4_flex::block::decompress(src, dst_size)
        .map_err(|e| anyhow::anyhow!("LZ4 block decompress failed: {e}"))
}
