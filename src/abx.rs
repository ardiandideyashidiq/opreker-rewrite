//! Pure-Rust Android Binary XML v0 (`ABX\0`) decoder and encoder.
//!
//! Reference design: `pngouin/android-abx` (MIT) and AOSP
//! `frameworks/base/core/java/com/android/modules/utils/BinaryXmlPullParser.java`.
//!
//! Supports round-trip conversion of Android 12–15 system XML files such as
//! `/data/system/job/jobs_1000.xml`, `packages.xml`, and `overlays.xml`.

use crate::{Error, Result};

/// Magic prefix of Android Binary XML files.
pub const ABX_MAGIC: &[u8; 4] = b"ABX\0";

// Token constants (lower 4 bits of token byte).
const START_DOCUMENT: u8 = 0;
const END_DOCUMENT: u8 = 1;
const START_TAG: u8 = 2;
const END_TAG: u8 = 3;
const TEXT: u8 = 4;
const CDSECT: u8 = 5;
const ENTITY_REF: u8 = 6;
const IGNORABLE_WHITESPACE: u8 = 7;
const PROCESSING_INSTRUCTION: u8 = 8;
const COMMENT: u8 = 9;
const DOCDECL: u8 = 10;
const ATTRIBUTE: u8 = 15;

// Type constants (upper 4 bits of token byte).
const TYPE_NULL: u8 = 1 << 4;
const TYPE_STRING: u8 = 2 << 4;
const TYPE_STRING_INTERNED: u8 = 3 << 4;
const TYPE_BYTES_HEX: u8 = 4 << 4;
const TYPE_BYTES_BASE64: u8 = 5 << 4;
const TYPE_INT: u8 = 6 << 4;
const TYPE_INT_HEX: u8 = 7 << 4;
const TYPE_LONG: u8 = 8 << 4;
const TYPE_LONG_HEX: u8 = 9 << 4;
const TYPE_FLOAT: u8 = 10 << 4;
const TYPE_DOUBLE: u8 = 11 << 4;
const TYPE_BOOLEAN_TRUE: u8 = 12 << 4;
const TYPE_BOOLEAN_FALSE: u8 = 13 << 4;

/// Returns `true` if `data` starts with the `ABX\0` magic header.
pub fn is_abx(data: &[u8]) -> bool {
    data.starts_with(ABX_MAGIC)
}

/// Decode Android Binary XML (`ABX\0`) bytes into human-readable UTF-8 XML.
pub fn abx_to_xml(data: &[u8]) -> Result<String> {
    if !is_abx(data) {
        return Err(Error::InvalidFormat("missing ABX\\0 magic header".into()));
    }
    let mut r = Reader {
        data,
        pos: 4,
        interned: Vec::new(),
    };
    let mut out = String::from("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n");
    let mut tag_open = false;
    let mut depth = 0usize;
    let mut had_child = false;

    while r.pos < data.len() {
        let tok_byte = r.read_u8()?;
        let tok = tok_byte & 0x0F;
        let ty = tok_byte & 0xF0;

        match tok {
            START_DOCUMENT => {}
            END_DOCUMENT => {
                if tag_open {
                    out.push_str(" />\n");
                }
                break;
            }
            START_TAG => {
                if tag_open {
                    out.push_str(">\n");
                }
                let name = r.read_interned_string()?;
                for _ in 0..depth {
                    out.push_str("  ");
                }
                out.push('<');
                out.push_str(&name);
                tag_open = true;
                had_child = false;
                depth += 1;
            }
            ATTRIBUTE => {
                if !tag_open {
                    return Err(Error::InvalidFormat("ABX attribute outside START_TAG".into()));
                }
                let name = r.read_interned_string()?;
                let val = r.read_typed_value(ty)?;
                out.push(' ');
                out.push_str(&name);
                out.push_str("=\"");
                escape_xml_attr(&val, &mut out);
                out.push('"');
            }
            END_TAG => {
                let name = r.read_interned_string()?;
                depth = depth.saturating_sub(1);
                if tag_open {
                    out.push_str(" />\n");
                    tag_open = false;
                } else {
                    if had_child {
                        for _ in 0..depth {
                            out.push_str("  ");
                        }
                    }
                    out.push_str("</");
                    out.push_str(&name);
                    out.push_str(">\n");
                }
                had_child = true;
            }
            TEXT => {
                if tag_open {
                    out.push('>');
                    tag_open = false;
                }
                let s = r.read_utf()?;
                escape_xml_text(&s, &mut out);
                had_child = false;
            }
            IGNORABLE_WHITESPACE => {
                let _ = r.read_utf()?;
            }
            CDSECT => {
                if tag_open {
                    out.push('>');
                    tag_open = false;
                }
                let s = r.read_utf()?;
                out.push_str("<![CDATA[");
                out.push_str(&s);
                out.push_str("]]>");
            }
            COMMENT => {
                if tag_open {
                    out.push_str(">\n");
                    tag_open = false;
                }
                let s = r.read_utf()?;
                out.push_str("<!--");
                out.push_str(&s);
                out.push_str("-->\n");
            }
            ENTITY_REF => {
                if tag_open {
                    out.push('>');
                    tag_open = false;
                }
                let s = r.read_utf()?;
                out.push('&');
                out.push_str(&s);
                out.push(';');
            }
            PROCESSING_INSTRUCTION => {
                if tag_open {
                    out.push_str(">\n");
                    tag_open = false;
                }
                let s = r.read_utf()?;
                out.push_str("<?");
                out.push_str(&s);
                out.push_str("?>\n");
            }
            DOCDECL => {
                let s = r.read_utf()?;
                out.push_str("<!DOCTYPE ");
                out.push_str(&s);
                out.push_str(">\n");
            }
            other => {
                return Err(Error::InvalidFormat(format!("unknown ABX token {other}")));
            }
        }
    }

    Ok(out)
}

/// Encode UTF-8 XML into Android Binary XML v0 (`ABX\0`) bytes.
///
/// Writes attributes as `TYPE_STRING` (always valid for AOSP `TypedXmlPullParser`,
/// which parses numeric/boolean getters from strings or typed tokens transparently).
pub fn xml_to_abx(xml: &str) -> Result<Vec<u8>> {
    let mut w = Writer {
        buf: Vec::with_capacity(xml.len().max(64)),
        interned: std::collections::HashMap::new(),
        interned_list: Vec::new(),
    };
    w.buf.extend_from_slice(ABX_MAGIC);
    w.buf.push(START_DOCUMENT | TYPE_NULL);

    let bytes = xml.as_bytes();
    let mut i = 0usize;
    let mut tag_stack: Vec<String> = Vec::new();

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if bytes[i..].starts_with(b"<?") {
                if let Some(end) = find_bytes(&bytes[i + 2..], b"?>") {
                    i += 2 + end + 2;
                    continue;
                }
                return Err(Error::InvalidFormat("unterminated XML processing instruction".into()));
            }
            if bytes[i..].starts_with(b"<!--") {
                if let Some(end) = find_bytes(&bytes[i + 4..], b"-->") {
                    let text = std::str::from_utf8(&bytes[i + 4..i + 4 + end])
                        .map_err(|e| Error::InvalidFormat(format!("invalid UTF-8 comment: {e}")))?;
                    w.buf.push(COMMENT | TYPE_STRING);
                    w.write_utf(text)?;
                    i += 4 + end + 3;
                    continue;
                }
                return Err(Error::InvalidFormat("unterminated XML comment".into()));
            }
            if bytes[i..].starts_with(b"<![CDATA[") {
                if let Some(end) = find_bytes(&bytes[i + 9..], b"]]>") {
                    let text = std::str::from_utf8(&bytes[i + 9..i + 9 + end])
                        .map_err(|e| Error::InvalidFormat(format!("invalid UTF-8 CDATA: {e}")))?;
                    w.buf.push(CDSECT | TYPE_STRING);
                    w.write_utf(text)?;
                    i += 9 + end + 3;
                    continue;
                }
                return Err(Error::InvalidFormat("unterminated CDATA".into()));
            }
            if bytes[i..].starts_with(b"</") {
                let end = find_bytes(&bytes[i + 2..], b">")
                    .ok_or_else(|| Error::InvalidFormat("unterminated closing tag".into()))?;
                let name = std::str::from_utf8(&bytes[i + 2..i + 2 + end])
                    .map_err(|e| Error::InvalidFormat(format!("invalid UTF-8 tag: {e}")))?
                    .trim();
                w.buf.push(END_TAG | TYPE_STRING_INTERNED);
                w.write_interned_string(name)?;
                tag_stack.pop();
                i += 2 + end + 1;
                continue;
            }
            // Start tag
            i += 1;
            let name_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/' {
                i += 1;
            }
            let name = std::str::from_utf8(&bytes[name_start..i])
                .map_err(|e| Error::InvalidFormat(format!("invalid UTF-8 tag: {e}")))?;
            if name.is_empty() {
                return Err(Error::InvalidFormat("empty XML tag name".into()));
            }
            w.buf.push(START_TAG | TYPE_STRING_INTERNED);
            w.write_interned_string(name)?;

            loop {
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(Error::InvalidFormat("unexpected EOF inside XML tag".into()));
                }
                if bytes[i] == b'>' {
                    i += 1;
                    tag_stack.push(name.to_string());
                    break;
                }
                if bytes[i..].starts_with(b"/>") {
                    i += 2;
                    w.buf.push(END_TAG | TYPE_STRING_INTERNED);
                    w.write_interned_string(name)?;
                    break;
                }
                let attr_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
                    i += 1;
                }
                let attr_name = std::str::from_utf8(&bytes[attr_start..i])
                    .map_err(|e| Error::InvalidFormat(format!("invalid UTF-8 attr name: {e}")))?;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() || bytes[i] != b'=' {
                    return Err(Error::InvalidFormat(format!("expected '=' after attribute '{attr_name}'")));
                }
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
                    return Err(Error::InvalidFormat(format!("expected quote for attribute '{attr_name}'")));
                }
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(Error::InvalidFormat(format!(
                        "unterminated attribute value for '{attr_name}'"
                    )));
                }
                let raw_val = std::str::from_utf8(&bytes[val_start..i])
                    .map_err(|e| Error::InvalidFormat(format!("invalid UTF-8 attr value: {e}")))?;
                i += 1; // closing quote
                let val = unescape_xml(raw_val);
                w.buf.push(ATTRIBUTE | TYPE_STRING);
                w.write_interned_string(attr_name)?;
                w.write_utf(&val)?;
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            let raw = std::str::from_utf8(&bytes[start..i])
                .map_err(|e| Error::InvalidFormat(format!("invalid UTF-8 text: {e}")))?;
            if !raw.trim().is_empty() {
                let text = unescape_xml(raw);
                w.buf.push(TEXT | TYPE_STRING);
                w.write_utf(&text)?;
            }
        }
    }

    w.buf.push(END_DOCUMENT | TYPE_NULL);
    Ok(w.buf)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    interned: Vec<String>,
}

impl Reader<'_> {
    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| Error::InvalidFormat("unexpected EOF in ABX".into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_be(&mut self) -> Result<u16> {
        let s = self
            .data
            .get(self.pos..self.pos + 2)
            .ok_or_else(|| Error::InvalidFormat("unexpected EOF reading u16".into()))?;
        self.pos += 2;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_i32_be(&mut self) -> Result<i32> {
        let s = self
            .data
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| Error::InvalidFormat("unexpected EOF reading i32".into()))?;
        self.pos += 4;
        Ok(i32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i64_be(&mut self) -> Result<i64> {
        let s = self
            .data
            .get(self.pos..self.pos + 8)
            .ok_or_else(|| Error::InvalidFormat("unexpected EOF reading i64".into()))?;
        self.pos += 8;
        Ok(i64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_bytes(&mut self, n: usize) -> Result<&[u8]> {
        let s = self
            .data
            .get(self.pos..self.pos + n)
            .ok_or_else(|| Error::InvalidFormat("unexpected EOF reading bytes".into()))?;
        self.pos += n;
        Ok(s)
    }

    fn read_utf(&mut self) -> Result<String> {
        let len = self.read_u16_be()? as usize;
        let bytes = self.read_bytes(len)?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    fn read_interned_string(&mut self) -> Result<String> {
        let idx = self.read_u16_be()?;
        if idx == 0xFFFF {
            let s = self.read_utf()?;
            self.interned.push(s.clone());
            Ok(s)
        } else {
            self.interned
                .get(usize::from(idx))
                .cloned()
                .ok_or_else(|| Error::InvalidFormat(format!("bad ABX interned index {idx}")))
        }
    }

    fn read_typed_value(&mut self, ty: u8) -> Result<String> {
        match ty {
            TYPE_NULL => Ok(String::new()),
            TYPE_STRING => self.read_utf(),
            TYPE_STRING_INTERNED => self.read_interned_string(),
            TYPE_BYTES_HEX => {
                let len = self.read_u16_be()? as usize;
                let bytes = self.read_bytes(len)?;
                Ok(bytes_to_hex(bytes))
            }
            TYPE_BYTES_BASE64 => {
                let len = self.read_u16_be()? as usize;
                let bytes = self.read_bytes(len)?;
                Ok(base64_encode(bytes))
            }
            TYPE_INT => Ok(self.read_i32_be()?.to_string()),
            TYPE_INT_HEX => Ok(format!("{:x}", self.read_i32_be()? as u32)),
            TYPE_LONG => Ok(self.read_i64_be()?.to_string()),
            TYPE_LONG_HEX => Ok(format!("{:x}", self.read_i64_be()? as u64)),
            TYPE_FLOAT => Ok(f32::from_bits(self.read_i32_be()? as u32).to_string()),
            TYPE_DOUBLE => Ok(f64::from_bits(self.read_i64_be()? as u64).to_string()),
            TYPE_BOOLEAN_TRUE => Ok("true".into()),
            TYPE_BOOLEAN_FALSE => Ok("false".into()),
            other => Err(Error::InvalidFormat(format!("unknown ABX value type {other:#x}"))),
        }
    }
}

struct Writer {
    buf: Vec<u8>,
    interned: std::collections::HashMap<String, u16>,
    interned_list: Vec<String>,
}

impl Writer {
    fn write_utf(&mut self, s: &str) -> Result<()> {
        let len = u16::try_from(s.len())
            .map_err(|_| Error::InvalidFormat("ABX string exceeds 65535 bytes".into()))?;
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(s.as_bytes());
        Ok(())
    }

    fn write_interned_string(&mut self, s: &str) -> Result<()> {
        if let Some(&idx) = self.interned.get(s) {
            self.buf.extend_from_slice(&idx.to_be_bytes());
        } else if self.interned_list.len() < 0xFFFF {
            let idx = self.interned_list.len() as u16;
            self.interned.insert(s.to_string(), idx);
            self.interned_list.push(s.to_string());
            self.buf.extend_from_slice(&0xFFFFu16.to_be_bytes());
            self.write_utf(s)?;
        } else {
            self.buf.extend_from_slice(&0xFFFFu16.to_be_bytes());
            self.write_utf(s)?;
        }
        Ok(())
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn escape_xml_attr(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

fn escape_xml_text(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
}

fn unescape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        if let Some(tail) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&lt;") {
            out.push('<');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&gt;") {
            out.push('>');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&apos;") {
            out.push('\'');
            rest = tail;
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(T[(b0 >> 2) as usize] as char);
        out.push(T[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(T[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abx_round_trip_simple_doc() {
        let xml = r#"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<job-info>
  <job jobid="123" package="com.example" />
</job-info>"#;
        let encoded = xml_to_abx(xml).unwrap();
        assert!(is_abx(&encoded));
        let decoded = abx_to_xml(&encoded).unwrap();
        assert!(decoded.contains("jobid=\"123\""));
        assert!(decoded.contains("package=\"com.example\""));
        assert!(decoded.contains("</job-info>"));
    }

    #[test]
    fn unescape_xml_single_pass() {
        assert_eq!(unescape_xml("&amp;lt;"), "&lt;");
        assert_eq!(unescape_xml("&lt;a attr=&quot;x&apos;&gt;"), "<a attr=\"x'>");
    }

    #[test]
    fn xml_to_abx_rejects_unterminated_attr() {
        let err = xml_to_abx("<root a=\"unterminated").unwrap_err();
        assert!(err.to_string().contains("unterminated"));
    }
}
