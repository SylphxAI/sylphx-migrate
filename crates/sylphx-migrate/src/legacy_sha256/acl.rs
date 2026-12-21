use super::*;

#[derive(Clone, Copy)]
pub(super) enum TableAcl {
    Source(u32),
    Evidence,
}

pub(super) fn verify_acl(conn: &mut Connection<'_>, table: TableAcl) -> Result<(), Error> {
    let (oid, reason) = match table {
        TableAcl::Source(oid) => (
            oid.to_string(),
            "legacy table has unsafe visibility (PUBLIC privileges)",
        ),
        TableAcl::Evidence => (
            format!("'{EVIDENCE}'::pg_catalog.regclass"),
            "cannot make takeover evidence private and read-only",
        ),
    };
    let flavor = conn.detect_flavor(InTransaction)?;
    let check = match (flavor, table) {
        (EngineFlavor::StockPostgres, TableAcl::Source(_)) => {
            "NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(c.relacl) AS a WHERE a.grantee = 0) \
             AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS att CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) AS a \
                             WHERE att.attrelid = c.oid AND NOT att.attisdropped AND a.grantee = 0)"
        }
        (EngineFlavor::StockPostgres, TableAcl::Evidence) => {
            "NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(c.relacl) AS a WHERE a.privilege_type <> 'SELECT' OR a.grantee = 0)"
        }
        (EngineFlavor::NativeDatad, _) => {
            let columns = match table {
                TableAcl::Source(_) => {
                    " AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')"
                }
                TableAcl::Evidence => "",
            };
            &format!(
                "NOT pg_catalog.has_table_privilege('public', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'){columns}, c.relacl::text"
            )
        }
    };
    let acl = conn.query(
        &format!("SELECT {check} FROM pg_catalog.pg_class AS c WHERE c.oid = {oid}"),
        InTransaction,
    )?;
    let valid = match flavor {
        EngineFlavor::StockPostgres => scalar(&acl.rows) == Some(b"t"),
        EngineFlavor::NativeDatad => matches!(acl.rows.as_slice(), [row]
            if acl.tag == "SELECT 1" && matches!(row.as_slice(), [Some(flag), raw]
                if flag == b"t" && table.accepts(raw.as_deref()))),
    };
    if !valid {
        return Err(invalid(None, reason));
    }
    Ok(())
}

impl TableAcl {
    fn accepts(self, raw: Option<&[u8]>) -> bool {
        let Some(raw) = raw else {
            return matches!(self, Self::Source(_));
        };
        let Ok(text) = std::str::from_utf8(raw) else {
            return false;
        };
        let Some(inner) = text
            .trim()
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
        else {
            return false;
        };
        if inner.is_empty() {
            return matches!(self, Self::Source(_));
        }

        // Unescape one array element at a time; role names can themselves be quoted.
        let mut item = String::new();
        let mut quoted = false;
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' if quoted => match chars.next() {
                    Some(escaped) => item.push(escaped),
                    None => return false,
                },
                '"' => quoted = !quoted,
                ',' if !quoted => {
                    if !self.accepts_item(&item) {
                        return false;
                    }
                    item.clear();
                }
                _ => item.push(ch),
            }
        }
        !quoted && self.accepts_item(&item)
    }

    fn accepts_item(self, item: &str) -> bool {
        let mut quoted = false;
        let mut chars = item.char_indices();
        let mut start = None;
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' if quoted => {
                    chars.next();
                }
                '"' => quoted = !quoted,
                '=' if !quoted && start.is_none() => {
                    // An empty grantee denotes PUBLIC.
                    if idx == 0 {
                        return false;
                    }
                    start = Some(idx + 1);
                }
                '/' if !quoted && let Some(start) = start => {
                    return matches!(self, Self::Source(_))
                        || (idx > start
                            && item[start..idx].bytes().all(|b| matches!(b, b'r' | b'*')));
                }
                _ => {}
            }
        }
        false
    }
}
