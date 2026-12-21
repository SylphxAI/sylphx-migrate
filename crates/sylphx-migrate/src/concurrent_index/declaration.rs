use super::*;

impl ConcurrentIndexDeclaration {
    pub(crate) fn parse_leading(
        sql: &str,
        version: NonZeroU64,
    ) -> Result<Option<Self>, PlanningError> {
        const MARKER: &str = "migration:concurrent-index-v1";
        let refuse = || PlanningError::SafetyGate {
            version,
            rule: CONCURRENT_DECL_RULE,
        };
        if !sql.contains(MARKER) {
            return Ok(None);
        }
        let tokens = tokenize(sql).map_err(|_| refuse())?;
        let prefix_end = tokens
            .iter()
            .find(|t| !matches!(t.kind, TokenKind::Eof))
            .map_or(sql.len(), |t| t.span.start);
        if sql[prefix_end..].contains(MARKER) {
            return Err(refuse());
        }
        let prefix = &sql[..prefix_end];
        if prefix.contains("/*") {
            return Err(refuse());
        }
        let mut parsed: Option<Self> = None;
        for line in prefix.split(['\r', '\n']) {
            let trimmed = line.trim_ascii_start();
            if trimmed.is_empty() {
                continue;
            }
            let Some(comment) = trimmed.strip_prefix("--") else {
                return Err(refuse());
            };
            let comment = comment.trim_ascii_start();
            if let Some(rest) = comment.strip_prefix("atlas:txmode") {
                if !rest.starts_with(char::is_whitespace) || rest.trim_ascii() != "none" {
                    return Err(refuse());
                }
                continue;
            }
            if let Some(rest) = comment.strip_prefix(MARKER) {
                if parsed.is_some() {
                    return Err(refuse());
                }
                let json = rest.strip_prefix(' ').ok_or_else(refuse)?.trim_ascii();
                parsed = Some(parse_declaration_json(json).ok_or_else(refuse)?);
            }
        }
        Ok(Some(parsed.ok_or_else(refuse)?))
    }
}

fn valid_decl_identifier(value: &str) -> bool {
    identifier(value) && !value.starts_with("pg_") && value != "information_schema"
}

fn parse_declaration_json(input: &str) -> Option<ConcurrentIndexDeclaration> {
    // Serde also accepts positional arrays for structs. The marker requires an
    // object, decoded directly into the struct so duplicate keys are rejected.
    if !input.starts_with('{') {
        return None;
    }
    let decl: ConcurrentIndexDeclaration = serde_json::from_str(input).ok()?;
    if !valid_decl_identifier(&decl.schema)
        || !identifier(&decl.table)
        || !identifier(&decl.index)
        || decl.columns.is_empty()
        || !decl.columns.iter().all(|c| identifier(c))
        || decl.where_null.as_ref().is_some_and(|c| !identifier(c))
        || decl.lock_timeout_ms == 0
        || decl.lock_timeout_ms > MAX_QUALIFIED_LOCK_TIMEOUT_MS
        || decl.statement_timeout_ms <= decl.lock_timeout_ms
        || decl.statement_timeout_ms > MAX_QUALIFIED_STATEMENT_TIMEOUT_MS
    {
        return None;
    }
    Some(decl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declaration_requires_a_strict_json_object() {
        let parse = |json: &str| {
            ConcurrentIndexDeclaration::parse_leading(
                &format!(
                    "-- migration:concurrent-index-v1 {json}\nCREATE INDEX CONCURRENTLY i ON t (c);"
                ),
                NonZeroU64::MIN,
            )
        };
        let valid = r#"{"schema":"public","table":"t","index":"i","columns":["c"],"where_null":null,"lock_timeout_ms":1,"statement_timeout_ms":2}"#;
        assert!(matches!(parse(valid), Ok(Some(_))));
        assert!(parse(r#"["public","t","i",["c"],null,1,2]"#).is_err());
        assert!(parse(&valid.replace("where_null", "unknown")).is_err());
        assert!(parse(&valid.replace("null,", r#"null,"where_null":"c","#)).is_err());
    }
}
