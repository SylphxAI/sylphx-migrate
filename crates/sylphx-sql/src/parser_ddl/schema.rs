use super::*;

impl Parser<'_> {
    pub(super) fn create_schema(&mut self) -> Result<Ddl> {
        let if_not_exists = self.if_absent()?;
        let name = if self.is_kw(K::Authorization) {
            None
        } else {
            Some(self.ident()?)
        };
        let owner = if self.kw(K::Authorization) {
            if self.is_word("public") {
                return Err(self.expected("authorization role"));
            }
            Some(self.principal()?)
        } else {
            None
        };
        let mut elements = Vec::new();
        while !matches!(self.peek(), T::Semi | T::Eof) {
            if if_not_exists && matches!(self.peek(), T::Keyword(K::Create | K::Grant)) {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    "CREATE SCHEMA IF NOT EXISTS cannot include schema elements",
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(self.position()),
                    ..Default::default()
                }));
            }
            self.schema_element_target = None;
            let ddl = if self.kw(K::Grant) {
                self.grant(false)?
            } else {
                self.need(K::Create)?;
                // Admit only the non-recursive CREATE SCHEMA element grammar.
                let mut next = 0;
                if matches!(
                    self.peek(),
                    T::Keyword(K::Temp | K::Temporary | K::Unlogged)
                ) {
                    next = 1;
                }
                let admitted =
                    matches!(self.nth(next), T::Keyword(K::Table | K::Sequence | K::View))
                        || next == 0
                            && (matches!(self.peek(), T::Keyword(K::Index | K::Trigger))
                                || self.is_kw(K::Unique) && self.nth(1) == &T::Keyword(K::Index));
                if !admitted {
                    return Err(self.expected("schema element"));
                }
                self.create()?
            };
            elements.push(SchemaElement {
                ddl,
                position: self.schema_element_target.take(),
            });
        }
        Ok(Ddl::Schema(Box::new(CreateSchema {
            if_not_exists,
            name,
            owner,
            elements,
        })))
    }
}
