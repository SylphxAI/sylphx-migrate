use super::*;

pub(super) enum Evidence<'a> {
    Atlas(AtlasRevisionInfo<'a>),
    Sqlx(String),
}

impl Source {
    pub(super) fn origin(self) -> HistoryOrigin {
        match self {
            Self::Atlas => HistoryOrigin::AtlasTakeover,
            Self::Sqlx => HistoryOrigin::SqlxTakeover,
        }
    }

    pub(super) fn invalid(self, version: Option<NonZeroU64>, reason: &'static str) -> Error {
        Error::InvalidLegacyHistory {
            origin: self.origin(),
            version,
            reason,
        }
    }

    pub(super) fn decode(
        self,
        row: &Row,
        has_executed_at: bool,
        has_error_stmt: bool,
        versions: VersionMode,
    ) -> Result<(NonZeroU64, Evidence<'_>), Error> {
        let version = row
            .first()
            .and_then(Option::as_deref)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|prefix| versions.parse(prefix))
            .ok_or_else(|| self.invalid(None, "invalid legacy migration version"))?;
        let invalid = |reason| self.invalid(Some(version), reason);
        let evidence = match (self, row.as_slice()) {
            (
                Self::Atlas,
                [
                    _,
                    hash,
                    Some(applied),
                    Some(total),
                    Some(kind),
                    error,
                    rest @ ..,
                ],
            ) if rest.len() == usize::from(has_executed_at) + usize::from(has_error_stmt) => {
                if is_non_blank(error.as_deref())
                    || (has_error_stmt
                        && is_non_blank(rest[usize::from(has_executed_at)].as_deref()))
                    || !matches!((decimal(applied), decimal(total)), (Some(a), Some(t)) if a == t)
                {
                    return Err(invalid("Atlas revision is incomplete or failed"));
                }
                let executed_at_us = has_executed_at
                    .then(|| {
                        rest[0]
                            .as_deref()
                            .and_then(|raw| std::str::from_utf8(raw).ok()?.parse().ok())
                            .ok_or_else(|| invalid("invalid legacy revision fields"))
                    })
                    .transpose()?;
                let (digest, is_baseline) = if kind == b"1"
                    && applied == b"0"
                    && total == b"0"
                    && !is_non_blank(hash.as_deref())
                {
                    ("", true)
                } else {
                    if kind != b"2" {
                        return Err(invalid("Atlas revision is not a normal execution"));
                    }
                    let hash = hash
                        .as_deref()
                        .and_then(|bytes| std::str::from_utf8(bytes).ok())
                        .filter(|h| !h.trim().is_empty())
                        .ok_or_else(|| invalid("invalid Atlas hash"))?;
                    (hash, false)
                };
                Evidence::Atlas(AtlasRevisionInfo {
                    version,
                    digest,
                    is_baseline,
                    executed_at_us,
                })
            }
            (Self::Sqlx, [_, Some(checksum), Some(success)]) => {
                if success != b"t" {
                    return Err(invalid("SQLx revision did not succeed"));
                }
                let hex = checksum.strip_prefix(b"\\x").unwrap_or(checksum);
                if hex.len() != 96 || !hex.iter().all(u8::is_ascii_hexdigit) {
                    return Err(invalid("invalid SQLx SHA-384 checksum"));
                }
                Evidence::Sqlx(
                    hex.iter()
                        .map(|b| char::from(b.to_ascii_lowercase()))
                        .collect(),
                )
            }
            _ => return Err(invalid("invalid legacy revision fields")),
        };
        Ok((version, evidence))
    }
}
