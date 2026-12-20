use crate::{DecodeError, HEADER_LEN, Header};
use std::{error::Error, fmt};

/// Failure to encode or decode a complete PostgreSQL message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    /// The input ends before the declared frame boundary.
    Incomplete,
    /// The frame or a field has a length outside its allowed range.
    InvalidLength,
    /// The frame exceeds the configured size cap.
    TooLarge,
    /// Bytes follow the expected frame or message body.
    TrailingBytes,
    /// The frame tag is unsupported in this direction or authentication phase.
    UnexpectedTag(u8),
    /// The startup protocol version or request code is unsupported.
    UnsupportedStartupCode(u32),
    /// An authentication request code is unsupported.
    UnsupportedAuthentication(u32),
    /// A field, count, or discriminant is invalid.
    InvalidField,
    /// A string is not valid UTF-8.
    InvalidUtf8,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("incomplete frame"),
            Self::InvalidLength => f.write_str("invalid length"),
            Self::TooLarge => f.write_str("frame exceeds size limit"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes"),
            Self::UnexpectedTag(tag) => write!(f, "unexpected message tag 0x{tag:02x}"),
            Self::UnsupportedStartupCode(code) => write!(f, "unsupported startup code {code}"),
            Self::UnsupportedAuthentication(code) => {
                write!(f, "unsupported authentication code {code}")
            }
            Self::InvalidField => f.write_str("invalid message field"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in protocol string"),
        }
    }
}
impl Error for WireError {}

impl From<DecodeError> for WireError {
    fn from(value: DecodeError) -> Self {
        match value {
            DecodeError::Incomplete => Self::Incomplete,
            DecodeError::InvalidLength => Self::InvalidLength,
            DecodeError::TooLarge => Self::TooLarge,
        }
    }
}

/// Format of a PostgreSQL parameter or result column.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FormatCode {
    /// Text representation.
    Text,
    /// Type-specific binary representation.
    Binary,
}

impl FormatCode {
    pub(crate) fn decode(code: u16) -> Result<Self, WireError> {
        match code {
            0 => Ok(Self::Text),
            1 => Ok(Self::Binary),
            _ => Err(WireError::InvalidField),
        }
    }
    pub(crate) const fn code(self) -> u16 {
        match self {
            Self::Text => 0,
            Self::Binary => 1,
        }
    }
}

pub(crate) fn tagged(bytes: &[u8], limit: u32) -> Result<(u8, Reader<'_>), WireError> {
    let header = Header::decode(bytes, limit)?;
    let body = &bytes[HEADER_LEN..];
    exact_len(body.len(), header.body_len() as usize)?;
    Ok((header.tag(), Reader(body)))
}

pub(crate) fn exact_len(actual: usize, expected: usize) -> Result<(), WireError> {
    use std::cmp::Ordering::*;
    match actual.cmp(&expected) {
        Less => Err(WireError::Incomplete),
        Equal => Ok(()),
        Greater => Err(WireError::TrailingBytes),
    }
}

/// Locate the first NUL byte in `bytes` using 8-byte SWAR scanning.
#[inline]
pub(crate) fn find_nul(bytes: &[u8]) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let (chunks, tail) = bytes.as_chunks::<8>();
    for (i, chunk) in chunks.iter().enumerate() {
        let word = u64::from_le_bytes(*chunk);
        let mask = word.wrapping_sub(LO) & !word & HI;
        if mask != 0 {
            return Some(i * 8 + (mask.trailing_zeros() as usize >> 3));
        }
    }
    let base = chunks.len() * 8;
    for (j, &b) in tail.iter().enumerate() {
        if b == 0 {
            return Some(base + j);
        }
    }
    None
}

// Once the outer frame is complete, missing body fields are malformed, not retryable.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    #[inline]
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let (value, rest) = self.0.split_first_chunk().ok_or(WireError::InvalidField)?;
        self.0 = rest;
        Ok(*value)
    }
    #[inline]
    pub(crate) fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.array::<1>()?[0])
    }
    #[inline]
    pub(crate) fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    #[inline]
    pub(crate) fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    #[inline]
    pub(crate) fn i32(&mut self) -> Result<i32, WireError> {
        Ok(i32::from_be_bytes(self.array()?))
    }

    #[inline]
    pub(crate) fn string(&mut self) -> Result<&'a str, WireError> {
        std::str::from_utf8(self.cstring()?).map_err(|_| WireError::InvalidUtf8)
    }
    #[inline]
    pub(crate) fn cstring(&mut self) -> Result<&'a [u8], WireError> {
        let end = find_nul(self.0).ok_or(WireError::InvalidField)?;
        let (value, rest) = self.0.split_at(end);
        self.0 = &rest[1..];
        Ok(value)
    }
    #[inline]
    pub(crate) fn blob(&mut self) -> Result<Option<Vec<u8>>, WireError> {
        Ok(self.value()?.map(<[u8]>::to_vec))
    }
    #[inline]
    pub(crate) fn value(&mut self) -> Result<Option<&'a [u8]>, WireError> {
        let n = self.i32()?;
        if n == -1 {
            return Ok(None);
        }
        let n = usize::try_from(n).map_err(|_| WireError::InvalidLength)?;
        let (bytes, rest) = self.0.split_at_checked(n).ok_or(WireError::InvalidLength)?;
        self.0 = rest;
        Ok(Some(bytes))
    }
    pub(crate) fn value_spans(
        &mut self,
        frame_len: usize,
        out: &mut Vec<Option<(usize, usize)>>,
    ) -> Result<(), WireError> {
        out.clear();
        let count = self.count(4)?;
        out.reserve(count);
        for _ in 0..count {
            out.push(self.value()?.map(|value| {
                let end = frame_len - self.0.len();
                (end - value.len(), end)
            }));
        }
        Ok(())
    }
    fn count(&mut self, min_width: usize) -> Result<usize, WireError> {
        let count = usize::from(self.u16()?);
        if count > self.0.len() / min_width {
            return Err(WireError::InvalidLength);
        }
        Ok(count)
    }
    pub(crate) fn list<T>(
        &mut self,
        min_width: usize,
        mut read: impl FnMut(&mut Self) -> Result<T, WireError>,
    ) -> Result<Vec<T>, WireError> {
        let count = self.count(min_width)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(read(self)?);
        }
        Ok(out)
    }
    pub(crate) fn words<const N: usize>(&mut self) -> Result<&'a [[u8; N]], WireError> {
        let count = usize::from(self.u16()?);
        let (chunk, rest) = self
            .0
            .split_at_checked(count * N)
            .ok_or(WireError::InvalidLength)?;
        self.0 = rest;
        Ok(chunk.as_chunks::<N>().0)
    }
    pub(crate) fn format_list(&mut self) -> Result<Vec<FormatCode>, WireError> {
        let mut out = Vec::new();
        self.format_list_into(&mut out)?;
        Ok(out)
    }
    pub(crate) fn format_list_into(&mut self, out: &mut Vec<FormatCode>) -> Result<(), WireError> {
        out.clear();
        let pairs = self.words::<2>()?;
        out.reserve(pairs.len());
        for pair in pairs {
            out.push(FormatCode::decode(u16::from_be_bytes(*pair))?);
        }
        Ok(())
    }
    pub(crate) fn u32_list(&mut self) -> Result<Vec<u32>, WireError> {
        Ok(self
            .words()?
            .iter()
            .copied()
            .map(u32::from_be_bytes)
            .collect())
    }
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
    pub(crate) fn end(&self) -> Result<(), WireError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

#[inline]
pub(crate) fn append_cstring(
    bytes: &mut Vec<u8>,
    tag: u8,
    limit: u32,
    text: &str,
) -> Result<(), WireError> {
    let mut len = FrameLen::new(limit)?;
    len.string(text)?;
    len.header(bytes, tag);
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(0);
    Ok(())
}

#[inline]
pub(crate) fn append_raw(
    bytes: &mut Vec<u8>,
    tag: u8,
    limit: u32,
    data: &[u8],
) -> Result<(), WireError> {
    let mut len = FrameLen::new(limit)?;
    len.add(data.len())?;
    len.header(bytes, tag);
    bytes.extend_from_slice(data);
    Ok(())
}

/// Validate fast-path fields in wire order before reserving or writing a frame.
pub(crate) struct FrameLen {
    len: usize,
    limit: u32,
}
impl FrameLen {
    pub(crate) fn new(limit: u32) -> Result<Self, WireError> {
        if limit < 4 {
            return Err(WireError::TooLarge);
        }
        Ok(Self {
            len: 4,
            limit: limit.min(i32::MAX as u32),
        })
    }
    pub(crate) fn add(&mut self, n: usize) -> Result<(), WireError> {
        self.len = self.len.saturating_add(n);
        if self.len > self.limit as usize {
            return Err(WireError::TooLarge);
        }
        Ok(())
    }
    pub(crate) fn string(&mut self, text: &str) -> Result<(), WireError> {
        if find_nul(text.as_bytes()).is_some() {
            return Err(WireError::InvalidField);
        }
        self.add(text.len() + 1)
    }
    pub(crate) fn list(&mut self, count: usize, width: usize) -> Result<u16, WireError> {
        let count = u16::try_from(count).map_err(|_| WireError::InvalidLength)?;
        self.add(2 + usize::from(count) * width)?;
        Ok(count)
    }
    pub(crate) fn values(&mut self, values: &[Option<impl AsRef<[u8]>>]) -> Result<u16, WireError> {
        let count = self.list(values.len(), 0)?;
        for value in values {
            let len = value.as_ref().map_or(0, |v| v.as_ref().len());
            i32::try_from(len).map_err(|_| WireError::InvalidLength)?;
            self.add(4 + len)?;
        }
        Ok(count)
    }
    /// The length includes itself, but not the tag.
    pub(crate) fn header(self, bytes: &mut Vec<u8>, tag: u8) {
        bytes.reserve(1 + self.len);
        let [a, b, c, d] = (self.len as u32).to_be_bytes();
        bytes.extend_from_slice(&[tag, a, b, c, d]);
    }
}

pub(crate) fn append_oids(bytes: &mut Vec<u8>, count: u16, oids: &[u32]) {
    bytes.extend_from_slice(&count.to_be_bytes());
    for oid in oids {
        bytes.extend_from_slice(&oid.to_be_bytes());
    }
}

pub(crate) fn append_values(bytes: &mut Vec<u8>, count: u16, values: &[Option<impl AsRef<[u8]>>]) {
    bytes.extend_from_slice(&count.to_be_bytes());
    for value in values {
        match value {
            None => bytes.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(item) => {
                let col = item.as_ref();
                bytes.extend_from_slice(&(col.len() as i32).to_be_bytes());
                bytes.extend_from_slice(col);
            }
        }
    }
}

pub(crate) struct Writer<'a> {
    bytes: &'a mut Vec<u8>,
    start: usize,
    length_offset: usize,
    cap: usize,
    complete: bool,
}
impl<'a> Writer<'a> {
    pub(crate) fn new(
        bytes: &'a mut Vec<u8>,
        tag: Option<u8>,
        limit: u32,
    ) -> Result<Self, WireError> {
        if limit < 4 {
            return Err(WireError::TooLarge);
        }
        let start = bytes.len();
        let length_offset = match tag {
            Some(tag) => {
                bytes.extend_from_slice(&[tag, 0, 0, 0, 0]);
                start + 1
            }
            None => {
                bytes.extend_from_slice(&[0; 4]);
                start
            }
        };
        let cap = limit.min(i32::MAX as u32) as usize + usize::from(tag.is_some());
        Ok(Self {
            bytes,
            start,
            length_offset,
            cap,
            complete: false,
        })
    }
    #[inline]
    pub(crate) fn put(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        if bytes.len() > self.cap - (self.bytes.len() - self.start) {
            return Err(WireError::TooLarge);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    #[inline]
    pub(crate) fn u8(&mut self, n: u8) -> Result<(), WireError> {
        self.put(&[n])
    }
    #[inline]
    pub(crate) fn u16(&mut self, n: u16) -> Result<(), WireError> {
        self.put(&n.to_be_bytes())
    }
    #[inline]
    pub(crate) fn u32(&mut self, n: u32) -> Result<(), WireError> {
        self.put(&n.to_be_bytes())
    }
    #[inline]
    pub(crate) fn i32(&mut self, n: i32) -> Result<(), WireError> {
        self.put(&n.to_be_bytes())
    }
    #[inline]
    pub(crate) fn string(&mut self, text: &str) -> Result<(), WireError> {
        self.cstring(text.as_bytes())
    }
    #[inline]
    pub(crate) fn cstring(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        if find_nul(bytes).is_some() {
            return Err(WireError::InvalidField);
        }
        let need = bytes.len().checked_add(1).ok_or(WireError::TooLarge)?;
        if need > self.cap - (self.bytes.len() - self.start) {
            return Err(WireError::TooLarge);
        }
        self.bytes.reserve(need);
        self.bytes.extend_from_slice(bytes);
        self.bytes.push(0);
        Ok(())
    }
    pub(crate) fn blob(&mut self, value: Option<&[u8]>) -> Result<(), WireError> {
        match value {
            None => self.i32(-1),
            Some(bytes) => {
                self.i32(i32::try_from(bytes.len()).map_err(|_| WireError::InvalidLength)?)?;
                self.put(bytes)
            }
        }
    }
    pub(crate) fn list<T>(
        &mut self,
        values: &[T],
        mut write: impl FnMut(&mut Self, &T) -> Result<(), WireError>,
    ) -> Result<(), WireError> {
        self.u16(u16::try_from(values.len()).map_err(|_| WireError::InvalidLength)?)?;
        for item in values {
            write(self, item)?;
        }
        Ok(())
    }
    pub(crate) fn finish(mut self) {
        let offset = self.length_offset;
        let len = (self.bytes.len() - offset) as u32;
        self.bytes[offset..offset + 4].copy_from_slice(&len.to_be_bytes());
        self.complete = true;
    }
}
impl Drop for Writer<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.bytes.truncate(self.start);
        }
    }
}

pub(crate) fn validate_mechanism(s: &str) -> Result<(), WireError> {
    // RFC 4422 §3.1.
    if (1..=20).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        Ok(())
    } else {
        Err(WireError::InvalidField)
    }
}
pub(crate) fn write_format(w: &mut Writer, code: &FormatCode) -> Result<(), WireError> {
    w.u16(code.code())
}

#[cfg(test)]
mod swar_tests {
    use super::find_nul;

    #[test]
    fn swar_find_nul_matches_linear_scan_across_all_lengths_and_byte_patterns() {
        let patterns: [u8; 6] = [0x01, 0x7f, 0x80, 0x81, 0xfe, 0xff];
        for len in 0..=35 {
            for &fill in &patterns {
                let mut buf = vec![fill; len];
                assert_eq!(find_nul(&buf), None, "len={len} fill={fill:#x}");
                for pos in 0..len {
                    buf[pos] = 0;
                    assert_eq!(
                        find_nul(&buf),
                        Some(pos),
                        "len={len} pos={pos} fill={fill:#x}"
                    );
                    // Also verify earliest NUL wins when a second NUL follows.
                    if pos + 1 < len {
                        buf[pos + 1] = 0;
                        assert_eq!(find_nul(&buf), Some(pos));
                        buf[pos + 1] = fill;
                    }
                    buf[pos] = fill;
                }
            }
        }
    }
}
