//! SELECT locking clauses and shared lock strengths.

use crate::{
    ast_query::Lock,
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn lock_strength(&mut self) -> Result<&'static str> {
        Ok(if self.kw(K::Update) {
            "UPDATE"
        } else if self.kw(K::Share) {
            "SHARE"
        } else if self.kw(K::No) {
            self.need(K::Key)?;
            self.need(K::Update)?;
            "NO KEY UPDATE"
        } else {
            self.need(K::Key)?;
            self.need(K::Share)?;
            "KEY SHARE"
        })
    }

    pub(super) fn locking_clause(&mut self, locks: &mut Vec<Lock>) -> Result<bool> {
        if !self.kw(K::For) {
            return Ok(false);
        }
        if self.kw(K::Read) {
            // PostgreSQL accepts FOR READ ONLY as a standalone no-op.
            self.need(K::Only)?;
        } else {
            locks.push(self.lock()?);
            while self.kw(K::For) {
                locks.push(self.lock()?);
            }
        }
        Ok(true)
    }

    fn lock(&mut self) -> Result<Lock> {
        let strength = self.lock_strength()?;
        let mut tables = vec![];
        let mut table_positions = vec![];
        if self.kw(K::Of) {
            loop {
                table_positions.push(Some(self.position()));
                tables.push(self.name()?);
                if !self.eat(&T::Comma) {
                    break;
                }
            }
        }
        let wait = if self.kw(K::Nowait) {
            Some("NOWAIT")
        } else if self.kw(K::Skip) {
            self.need(K::Locked)?;
            Some("SKIP LOCKED")
        } else {
            None
        };
        Ok(Lock {
            strength,
            tables,
            table_positions,
            wait,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{Statement, deparse, parse_sql};

    #[test]
    fn lock_targets_retain_character_positions_and_quoted_names() {
        let sql = r#"SELECT 'λ' FROM jobs FOR NO KEY UPDATE OF jobs, "二" NOWAIT"#;
        let statements = parse_sql(sql).unwrap();
        let Statement::Query(query) = &statements[0] else {
            panic!("expected query");
        };
        let [lock] = &query.locks[..] else {
            panic!("expected one lock");
        };
        assert_eq!(lock.strength, "NO KEY UPDATE");
        assert_eq!(lock.wait, Some("NOWAIT"));
        assert_eq!(lock.tables, [["jobs"], ["二"]]);
        for (i, target) in ["jobs", "\"二\""].iter().enumerate() {
            let start = sql.rfind(target).unwrap();
            assert_eq!(
                lock.table_positions[i].unwrap().get() as usize,
                sql[..start].chars().count() + 1
            );
        }
        assert!(deparse(&statements[0]).ends_with(r#" FOR NO KEY UPDATE OF "jobs", "二" NOWAIT"#));
    }
}
