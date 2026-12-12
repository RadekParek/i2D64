/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
//! Property list values: XML and binary (`bplist00`) parsing, and XML
//! writing.
//!
//! `Info.plist` files in .app bundles are usually binary; user
//! defaults and `NSPropertyListSerialization` round-trips use the XML
//! form. Dict order is preserved (plists are ordered in practice when
//! apps write them, and preservation makes tests deterministic).

use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Dict(Vec<(String, Value)>),
    Array(Vec<Value>),
    String(String),
    Integer(i64),
    Real(f64),
    Bool(bool),
    Data(Vec<u8>),
    /// ISO-8601 date string as stored in the plist.
    Date(String),
}

impl Value {
    pub fn as_dict(&self) -> Option<&Vec<(String, Value)>> {
        match self {
            Value::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Dict(d) => d.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Integer(i) => Some(*i),
            Value::Real(r) => Some(*r as i64),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Real(r) => Some(*r),
            Value::Integer(i) => Some(*i as f64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Value::Data(d) => Some(d),
            _ => None,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Dict(_) => "dict",
            Value::Array(_) => "array",
            Value::String(_) => "string",
            Value::Integer(_) => "integer",
            Value::Real(_) => "real",
            Value::Bool(_) => "bool",
            Value::Data(_) => "data",
            Value::Date(_) => "date",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlistError {
    Empty,
    /// XML parse failure with a human-readable message.
    Xml(String),
    /// Binary plist failure.
    Binary(String),
    BadBase64,
}

impl fmt::Display for PlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlistError::Empty => write!(f, "empty plist"),
            PlistError::Xml(m) => write!(f, "XML plist error: {m}"),
            PlistError::Binary(m) => write!(f, "binary plist error: {m}"),
            PlistError::BadBase64 => write!(f, "bad base64 in plist data"),
        }
    }
}

impl std::error::Error for PlistError {}

/// Parse a plist from bytes, detecting binary vs XML by content.
pub fn parse(data: &[u8]) -> Result<Value, PlistError> {
    if data.is_empty() {
        return Err(PlistError::Empty);
    }
    if data.starts_with(b"bplist00") {
        parse_binary(data)
    } else {
        parse_xml(data)
    }
}

// ---- base64 -----------------------------------------------------------------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(text: &str) -> Result<Vec<u8>, PlistError> {
    let mut table = [255u8; 256];
    for (i, &c) in B64_ALPHABET.iter().enumerate() {
        table[c as usize] = i as u8;
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i < bytes.len() {
        let chunk = &bytes[i..(i + 4).min(bytes.len())];
        if chunk.len() < 2 {
            return Err(PlistError::BadBase64);
        }
        let v0 = table[chunk[0] as usize];
        let v1 = table[chunk[1] as usize];
        if v0 == 255 || v1 == 255 {
            return Err(PlistError::BadBase64);
        }
        out.push((v0 << 2) | (v1 >> 4));
        if chunk.len() > 2 && chunk[2] != b'=' {
            let v2 = table[chunk[2] as usize];
            if v2 == 255 {
                return Err(PlistError::BadBase64);
            }
            out.push(((v1 & 0xf) << 4) | (v2 >> 2));
            if chunk.len() > 3 && chunk[3] != b'=' {
                let v3 = table[chunk[3] as usize];
                if v3 == 255 {
                    return Err(PlistError::BadBase64);
                }
                out.push(((v2 & 3) << 6) | v3);
            }
        }
        i += 4;
    }
    Ok(out)
}

// ---- XML parsing --------------------------------------------------------------

struct XmlParser<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> XmlParser<'a> {
    fn err(&self, msg: &str) -> PlistError {
        PlistError::Xml(format!("{msg} at offset {}", self.pos))
    }

    fn skip_ws(&mut self) {
        while self.pos < self.text.len() && self.text.as_bytes()[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        self.text[self.pos..].starts_with(s)
    }

    /// Read a tag starting at `<`. Returns (name, is_close, is_self_closing).
    fn read_tag(&mut self) -> Result<(String, bool, bool), PlistError> {
        self.skip_ws();
        if self.peek() != Some(b'<') {
            return Err(self.err("expected '<'"));
        }
        self.pos += 1;
        // Comments, DOCTYPE, processing instructions: skip them.
        if self.starts_with("!--") {
            match self.text[self.pos..].find("-->") {
                Some(end) => {
                    self.pos += end + 3;
                    self.skip_ws();
                    return self.read_tag();
                }
                None => return Err(self.err("unterminated comment")),
            }
        }
        if self.starts_with("!DOCTYPE") || self.starts_with("?") {
            match self.text[self.pos..].find('>') {
                Some(end) => {
                    self.pos += end + 1;
                    self.skip_ws();
                    return self.read_tag();
                }
                None => return Err(self.err("unterminated declaration")),
            }
        }
        let mut is_close = false;
        if self.peek() == Some(b'/') {
            is_close = true;
            self.pos += 1;
        }
        let start = self.pos;
        while self.pos < self.text.len() {
            let b = self.text.as_bytes()[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let name = self.text[start..self.pos].to_string();
        // Skip attributes up to '>' or '/>'.
        let mut self_closing = false;
        loop {
            match self.peek() {
                None => return Err(self.err("unterminated tag")),
                Some(b'>') => {
                    self.pos += 1;
                    break;
                }
                Some(b'/') => {
                    if self.text[self.pos..].starts_with("/>") {
                        self.pos += 2;
                        self_closing = true;
                        break;
                    }
                    self.pos += 1;
                }
                Some(_) => {
                    self.pos += 1;
                }
            }
        }
        Ok((name, is_close, self_closing))
    }

    /// Read text content up to the next '<', decoding entities.
    fn read_text(&mut self) -> Result<String, PlistError> {
        let start = self.pos;
        while self.pos < self.text.len() && self.text.as_bytes()[self.pos] != b'<' {
            self.pos += 1;
        }
        decode_entities(&self.text[start..self.pos]).ok_or_else(|| self.err("bad XML entity"))
    }

    fn expect_close(&mut self, expected: &str) -> Result<(), PlistError> {
        self.skip_ws();
        let (name, is_close, _) = self.read_tag()?;
        if !is_close || name != expected {
            return Err(self.err(&format!("expected </{expected}>, found <{name}>")));
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<Value, PlistError> {
        self.skip_ws();
        let (name, is_close, self_closing) = self.read_tag()?;
        if is_close {
            return Err(self.err("unexpected closing tag"));
        }
        match name.as_str() {
            "dict" => {
                if self_closing {
                    return Ok(Value::Dict(vec![]));
                }
                let mut entries = Vec::new();
                loop {
                    self.skip_ws();
                    if self.starts_with("</") {
                        self.expect_close("dict")?;
                        break;
                    }
                    let (kname, kclose, kself) = self.read_tag()?;
                    if kclose || kname != "key" {
                        return Err(self.err("expected <key> in <dict>"));
                    }
                    let key = if kself {
                        String::new()
                    } else {
                        let text = self.read_text()?;
                        self.expect_close("key")?;
                        text
                    };
                    let value = self.parse_value()?;
                    entries.push((key, value));
                }
                Ok(Value::Dict(entries))
            }
            "array" => {
                if self_closing {
                    return Ok(Value::Array(vec![]));
                }
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    if self.starts_with("</") {
                        self.expect_close("array")?;
                        break;
                    }
                    items.push(self.parse_value()?);
                }
                Ok(Value::Array(items))
            }
            "string" => {
                if self_closing {
                    Ok(Value::String(String::new()))
                } else {
                    let text = self.read_text()?;
                    self.expect_close("string")?;
                    Ok(Value::String(text))
                }
            }
            "integer" => {
                let text = if self_closing {
                    String::new()
                } else {
                    let t = self.read_text()?;
                    self.expect_close("integer")?;
                    t
                };
                let t = text.trim();
                let parsed = t
                    .parse::<i64>()
                    .or_else(|_| t.parse::<u64>().map(|u| u as i64))
                    .or_else(|_| {
                        t.strip_prefix("0x")
                            .or_else(|| t.strip_prefix("0X"))
                            .ok_or(())
                            .and_then(|h| {
                                u64::from_str_radix(h, 16).map(|u| u as i64).map_err(|_| ())
                            })
                    });
                parsed
                    .map(Value::Integer)
                    .map_err(|_| self.err("bad integer"))
            }
            "real" => {
                let text = if self_closing {
                    String::new()
                } else {
                    let t = self.read_text()?;
                    self.expect_close("real")?;
                    t
                };
                match text.trim() {
                    "nan" | "+nan" | "-nan" => Ok(Value::Real(f64::NAN)),
                    "inf" | "+infinity" | "infinity" => Ok(Value::Real(f64::INFINITY)),
                    "-infinity" => Ok(Value::Real(f64::NEG_INFINITY)),
                    t => t
                        .parse::<f64>()
                        .map(Value::Real)
                        .map_err(|_| self.err("bad real")),
                }
            }
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            "data" => {
                let text = if self_closing {
                    String::new()
                } else {
                    let t = self.read_text()?;
                    self.expect_close("data")?;
                    t
                };
                base64_decode(&text).map(Value::Data)
            }
            "date" => {
                let text = if self_closing {
                    String::new()
                } else {
                    let t = self.read_text()?;
                    self.expect_close("date")?;
                    t
                };
                Ok(Value::Date(text.trim().to_string()))
            }
            other => Err(self.err(&format!("unknown plist tag <{other}>"))),
        }
    }
}

fn decode_entities(text: &str) -> Option<String> {
    if !text.contains('&') {
        return Some(text.to_string());
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' {
            out.push(c);
            continue;
        }
        let mut entity = String::new();
        let mut terminated = false;
        for c2 in chars.by_ref() {
            if c2 == ';' {
                terminated = true;
                break;
            }
            entity.push(c2);
            if entity.len() > 10 {
                return None;
            }
        }
        if !terminated {
            return None;
        }
        match entity.as_str() {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16).ok()?
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok()?
                } else {
                    return None;
                };
                out.push(char::from_u32(code)?);
            }
        }
    }
    Some(out)
}

pub fn parse_xml(data: &[u8]) -> Result<Value, PlistError> {
    let text = std::str::from_utf8(data)
        .map_err(|_| PlistError::Xml("plist is not valid UTF-8".to_string()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut parser = XmlParser { text, pos: 0 };
    parser.skip_ws();
    if parser.pos >= text.len() {
        return Err(PlistError::Empty);
    }
    let (name, close, _) = parser.read_tag()?;
    if close || name != "plist" {
        return Err(parser.err("expected <plist>"));
    }
    parser.parse_value()
}

// ---- binary parsing -----------------------------------------------------------

struct BinaryParser<'a> {
    data: &'a [u8],
    ref_size: usize,
    num_objects: usize,
    offsets: Vec<usize>,
}

impl<'a> BinaryParser<'a> {
    fn err(&self, msg: &str) -> PlistError {
        PlistError::Binary(msg.to_string())
    }

    fn object_offset(&self, index: usize) -> Result<usize, PlistError> {
        self.offsets
            .get(index)
            .copied()
            .ok_or_else(|| self.err("object index out of range"))
    }

    fn read_ref(&self, at: usize) -> Result<usize, PlistError> {
        let bytes = self
            .data
            .get(at..at + self.ref_size)
            .ok_or_else(|| self.err("ref out of range"))?;
        let mut value: usize = 0;
        for &b in bytes {
            value = (value << 8) | b as usize;
        }
        Ok(value)
    }

    /// Read the length encoded in the low nibble; if 0xF, the real
    /// length is in the following integer object.
    fn read_length(&self, marker: u8, mut pos: usize) -> Result<(usize, usize), PlistError> {
        let low = (marker & 0x0f) as usize;
        if low != 0x0f {
            return Ok((low, pos));
        }
        let int_marker = *self
            .data
            .get(pos)
            .ok_or_else(|| self.err("length truncated"))?;
        if int_marker & 0xf0 != 0x10 {
            return Err(self.err("bad length marker"));
        }
        let len_bytes = 1usize << (int_marker & 0x0f);
        pos += 1;
        let bytes = self
            .data
            .get(pos..pos + len_bytes)
            .ok_or_else(|| self.err("length truncated"))?;
        let mut value: usize = 0;
        for &b in bytes {
            value = (value << 8) | b as usize;
        }
        Ok((value, pos + len_bytes))
    }

    fn parse_object(&self, index: usize, depth: usize) -> Result<Value, PlistError> {
        if depth > 512 {
            return Err(self.err("plist nesting too deep"));
        }
        let off = self.object_offset(index)?;
        let marker = *self
            .data
            .get(off)
            .ok_or_else(|| self.err("object truncated"))?;
        let kind = marker >> 4;
        let mut pos = off + 1;
        match kind {
            0x0 => match marker & 0x0f {
                0x0 => Ok(Value::String(String::new())), // null -> empty string (never in practice)
                0x8 => Ok(Value::Bool(false)),
                0x9 => Ok(Value::Bool(true)),
                _ => Err(self.err("bad simple object")),
            },
            0x1 => {
                let nbytes = 1usize << (marker & 0x0f);
                let bytes = self
                    .data
                    .get(pos..pos + nbytes)
                    .ok_or_else(|| self.err("int truncated"))?;
                let mut value: i64 = 0;
                for &b in bytes {
                    value = value.wrapping_shl(8) | (b as i64);
                }
                // Sign-extend for 1/2/4-byte ints.
                let bits = (nbytes * 8) as u32;
                if bits < 64 {
                    value = (value << (64 - bits)) >> (64 - bits);
                }
                Ok(Value::Integer(value))
            }
            0x2 => {
                let nbytes = 1usize << (marker & 0x0f);
                let bytes = self
                    .data
                    .get(pos..pos + nbytes)
                    .ok_or_else(|| self.err("real truncated"))?;
                if nbytes == 4 {
                    let bits = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    Ok(Value::Real(f32::from_bits(bits) as f64))
                } else if nbytes == 8 {
                    let bits = u64::from_be_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                        bytes[7],
                    ]);
                    Ok(Value::Real(f64::from_bits(bits)))
                } else {
                    Err(self.err("bad real size"))
                }
            }
            0x3 => {
                // Date: 8-byte float seconds since 2001-01-01.
                let bytes = self
                    .data
                    .get(pos..pos + 8)
                    .ok_or_else(|| self.err("date truncated"))?;
                let bits = u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                let secs = f64::from_bits(bits);
                Ok(Value::Date(format_iso8601(secs)))
            }
            0x4 => {
                let (len, start) = self.read_length(marker, pos)?;
                let bytes = self
                    .data
                    .get(start..start + len)
                    .ok_or_else(|| self.err("data truncated"))?;
                Ok(Value::Data(bytes.to_vec()))
            }
            0x5 => {
                let (len, start) = self.read_length(marker, pos)?;
                let bytes = self
                    .data
                    .get(start..start + len)
                    .ok_or_else(|| self.err("string truncated"))?;
                Ok(Value::String(String::from_utf8_lossy(bytes).to_string()))
            }
            0x6 => {
                let (len, start) = self.read_length(marker, pos)?;
                let mut units = Vec::with_capacity(len);
                for i in 0..len {
                    let at = start + i * 2;
                    let pair = self
                        .data
                        .get(at..at + 2)
                        .ok_or_else(|| self.err("utf16 string truncated"))?;
                    units.push(u16::from_be_bytes([pair[0], pair[1]]));
                }
                Ok(Value::String(String::from_utf16_lossy(&units).to_string()))
            }
            0x8 => {
                let nbytes = ((marker & 0x0f) as usize) + 1;
                let bytes = self
                    .data
                    .get(pos..pos + nbytes)
                    .ok_or_else(|| self.err("uid truncated"))?;
                let mut value: i64 = 0;
                for &b in bytes {
                    value = value.wrapping_shl(8) | (b as i64);
                }
                Ok(Value::Integer(value))
            }
            0xA | 0xC => {
                let (len, start) = self.read_length(marker, pos)?;
                let mut items = Vec::with_capacity(len);
                for i in 0..len {
                    let r = self.read_ref(start + i * self.ref_size)?;
                    items.push(self.parse_object(r, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            0xD => {
                let (len, start) = self.read_length(marker, pos)?;
                let keys_start = start;
                let vals_start = start + len * self.ref_size;
                let mut entries = Vec::with_capacity(len);
                for i in 0..len {
                    let kref = self.read_ref(keys_start + i * self.ref_size)?;
                    let vref = self.read_ref(vals_start + i * self.ref_size)?;
                    let key_value = self.parse_object(kref, depth + 1)?;
                    let key = key_value.as_str().unwrap_or("").to_string();
                    let value = self.parse_object(vref, depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Dict(entries))
            }
            other => Err(self.err(&format!("unknown binary plist object type {other:#x}"))),
        }
    }
}

/// Format seconds-since-2001 as an ISO-8601 UTC timestamp.
fn format_iso8601(secs_since_2001: f64) -> String {
    // Civil date conversion (Howard Hinnant's algorithm), unix epoch
    // = 2001-01-01 + 978307200 seconds.
    let unix = secs_since_2001 + 978_307_200.0;
    let days = (unix.div_euclid(86_400.0)) as i64;
    let secs_of_day = unix.rem_euclid(86_400.0) as i64;
    let (hour, min, sec) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub fn parse_binary(data: &[u8]) -> Result<Value, PlistError> {
    if data.len() < 8 + 32 || !data.starts_with(b"bplist00") {
        return Err(PlistError::Binary("not a binary plist".to_string()));
    }
    let trailer = &data[data.len() - 32..];
    let offset_size = trailer[6] as usize;
    let ref_size = trailer[7] as usize;
    let read_u64 = |at: usize| -> u64 {
        let mut v = 0u64;
        for &b in &trailer[at..at + 8] {
            v = (v << 8) | b as u64;
        }
        v
    };
    let num_objects = read_u64(8) as usize;
    let top_object = read_u64(16) as usize;
    let offset_table_start = read_u64(24) as usize;
    if offset_size == 0 || offset_size > 8 || ref_size == 0 || ref_size > 8 {
        return Err(PlistError::Binary("bad trailer sizes".to_string()));
    }
    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let at = offset_table_start + i * offset_size;
        let bytes = data
            .get(at..at + offset_size)
            .ok_or_else(|| PlistError::Binary("offset table truncated".to_string()))?;
        let mut v = 0usize;
        for &b in bytes {
            v = (v << 8) | b as usize;
        }
        offsets.push(v);
    }
    let parser = BinaryParser {
        data,
        ref_size,
        num_objects,
        offsets,
    };
    parser.parse_object(top_object, 0)
}

// ---- XML writing ---------------------------------------------------------------

fn escape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn write_value(value: &Value, out: &mut String, indent: usize) {
    let pad = "\t".repeat(indent);
    match value {
        Value::Dict(entries) => {
            if entries.is_empty() {
                out.push_str(&format!("{pad}<dict/>\n"));
                return;
            }
            out.push_str(&format!("{pad}<dict>\n"));
            for (key, val) in entries {
                out.push_str(&format!("{pad}\t<key>{}</key>\n", escape_xml(key)));
                write_value(val, out, indent + 1);
            }
            out.push_str(&format!("{pad}</dict>\n"));
        }
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str(&format!("{pad}<array/>\n"));
                return;
            }
            out.push_str(&format!("{pad}<array>\n"));
            for item in items {
                write_value(item, out, indent + 1);
            }
            out.push_str(&format!("{pad}</array>\n"));
        }
        Value::String(s) => {
            out.push_str(&format!("{pad}<string>{}</string>\n", escape_xml(s)));
        }
        Value::Integer(i) => {
            out.push_str(&format!("{pad}<integer>{i}</integer>\n"));
        }
        Value::Real(r) => {
            let text = if r.is_nan() {
                "nan".to_string()
            } else if r.is_infinite() {
                if *r > 0.0 {
                    "inf".to_string()
                } else {
                    "-inf".to_string()
                }
            } else {
                format!("{r}")
            };
            out.push_str(&format!("{pad}<real>{text}</real>\n"));
        }
        Value::Bool(true) => out.push_str(&format!("{pad}<true/>\n")),
        Value::Bool(false) => out.push_str(&format!("{pad}<false/>\n")),
        Value::Data(bytes) => {
            let encoded = base64_encode(bytes);
            out.push_str(&format!("{pad}<data>\n"));
            let mut i = 0;
            while i < encoded.len() {
                let end = (i + 68).min(encoded.len());
                out.push_str(&format!("{pad}\t{}\n", &encoded[i..end]));
                i = end;
            }
            out.push_str(&format!("{pad}</data>\n"));
        }
        Value::Date(s) => {
            out.push_str(&format!("{pad}<date>{}</date>\n", escape_xml(s)));
        }
    }
}

/// Serialize a plist value as XML (the format `NSUserDefaults` and
/// `NSPropertyListSerialization` write).
pub fn to_xml(value: &Value) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    out.push_str("<plist version=\"1.0\">\n");
    write_value(value, &mut out, 0);
    out.push_str("</plist>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("../tests/fixtures/bplist.rs");

    #[test]
    fn parses_binary_plist() {
        let value = parse(BPLIST_FIXTURE).unwrap();
        assert_eq!(
            value.get("CFBundleName").and_then(|v| v.as_str()),
            Some("TestApp")
        );
        assert_eq!(
            value.get("CFBundleIdentifier").and_then(|v| v.as_str()),
            Some("com.example.test")
        );
        assert_eq!(value.get("Count").and_then(|v| v.as_i64()), Some(42));
        assert_eq!(value.get("Flag").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(value.get("Ratio").and_then(|v| v.as_f64()), Some(1.5));
        let items = value.get("Items").and_then(|v| v.as_array()).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[1].as_str(), Some("b"));
    }

    #[test]
    fn parses_xml_plist() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Name</key>
	<string>A &amp; B</string>
	<key>Num</key>
	<integer>-7</integer>
	<key>Real</key>
	<real>2.5</real>
	<key>On</key>
	<true/>
	<key>List</key>
	<array>
		<string>x</string>
		<integer>3</integer>
	</array>
	<key>Blob</key>
	<data>aGVsbG8=</data>
</dict>
</plist>
"#;
        let value = parse(xml).unwrap();
        assert_eq!(value.get("Name").and_then(|v| v.as_str()), Some("A & B"));
        assert_eq!(value.get("Num").and_then(|v| v.as_i64()), Some(-7));
        assert_eq!(value.get("Real").and_then(|v| v.as_f64()), Some(2.5));
        assert_eq!(value.get("On").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            value.get("Blob").and_then(|v| v.as_data()),
            Some(b"hello".as_slice())
        );
    }

    #[test]
    fn xml_round_trip() {
        let original = Value::Dict(vec![
            ("a".to_string(), Value::String("x<y>&\"'".to_string())),
            (
                "b".to_string(),
                Value::Array(vec![Value::Integer(1), Value::Bool(false)]),
            ),
            ("c".to_string(), Value::Data(vec![0, 1, 2, 250])),
            ("d".to_string(), Value::Real(-0.25)),
        ]);
        let xml = to_xml(&original);
        let parsed = parse(xml.as_bytes()).unwrap();
        assert_eq!(parsed, original);
    }

    #[test]
    fn base64_round_trip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", &[0u8, 255, 128][..]] {
            let encoded = base64_encode(data);
            assert_eq!(base64_decode(&encoded).unwrap(), data);
        }
        assert!(base64_decode("!!!not base64!!!").is_err());
    }

    #[test]
    fn garbage_is_error_not_panic() {
        assert!(parse(b"").is_err());
        assert!(parse(b"<plist><dict>").is_err());
        assert!(parse(b"bplist00garbagegarbagegarbage!!").is_err());
    }
}
