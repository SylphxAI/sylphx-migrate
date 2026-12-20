use super::{MAX_SCRAM_MESSAGE_LEN, ScramError};

pub(super) const PLUS_HEADER: &str = "p=tls-server-end-point,,";

pub(super) fn message(bytes: &[u8]) -> Result<&str, ScramError> {
    if bytes.len() > MAX_SCRAM_MESSAGE_LEN || bytes.contains(&0) {
        return Err(ScramError::InvalidMessage);
    }
    std::str::from_utf8(bytes).map_err(|_| ScramError::InvalidMessage)
}

pub(super) fn nonce(s: &str) -> Result<&str, ScramError> {
    if !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b',') {
        Ok(s)
    } else {
        Err(ScramError::InvalidMessage)
    }
}

pub(super) fn saslname(s: &str) -> Result<(), ScramError> {
    // PostgreSQL permits an empty username here and uses the startup identity.
    let mut chunks = s.split('=');
    if chunks.next().is_some_and(|s| s.contains([',', '\0']))
        || chunks.any(|s| !(s.starts_with("2C") || s.starts_with("3D")) || s.contains([',', '\0']))
    {
        return Err(ScramError::InvalidMessage);
    }
    Ok(())
}

pub(super) struct Attributes<'a> {
    parts: std::str::Split<'a, char>,
    seen: u64,
}

impl<'a> Attributes<'a> {
    pub(super) fn new(s: &'a str) -> Self {
        Self {
            parts: s.split(','),
            seen: 0,
        }
    }

    fn next(&mut self) -> Result<Option<(u8, &'a str)>, ScramError> {
        let Some(part) = self.parts.next() else {
            return Ok(None);
        };
        let &[key, b'=', ..] = part.as_bytes() else {
            return Err(ScramError::InvalidMessage);
        };
        let bit = match key {
            b'a'..=b'z' => key - b'a',
            b'A'..=b'Z' => key - b'A' + 26,
            _ => return Err(ScramError::InvalidMessage),
        };
        if self.seen & (1 << bit) != 0 || key == b'm' {
            return Err(ScramError::InvalidMessage);
        }
        self.seen |= 1 << bit;
        Ok(Some((key, &part[2..])))
    }

    pub(super) fn expect(&mut self, expected: u8) -> Result<&'a str, ScramError> {
        match self.next()? {
            Some((key, value)) if key == expected => Ok(value),
            _ => Err(ScramError::InvalidMessage),
        }
    }

    pub(super) fn extensions(mut self, reserved: &[u8]) -> Result<(), ScramError> {
        while let Some((key, value)) = self.next()? {
            if reserved.contains(&key) || value.is_empty() {
                return Err(ScramError::InvalidMessage);
            }
        }
        Ok(())
    }
}
