use super::*;
use crate::ast_merge::{Action, Match, Merge, When};

impl Parser<'_> {
    pub(crate) fn merge(&mut self, with: Option<With>) -> Result<Merge> {
        self.need(K::Merge)?;
        self.need(K::Into)?;
        let (table, only) = self.relation_name()?;
        let alias = if self.kw(K::As) {
            Some(self.ident()?)
        } else {
            self.implicit_alias()?
        };
        self.need(K::Using)?;
        let source = self.table_ref()?;
        self.need(K::On)?;
        let on = self.expr()?;
        let mut when = Vec::new();
        let mut unconditional = [false; 3];
        loop {
            self.need(K::When)?;
            let kind = if self.kw(K::Not) {
                self.need(K::Matched)?;
                if self.kw(K::By) && !self.word("target") {
                    self.need_word("source")?;
                    Match::BySource
                } else {
                    Match::ByTarget
                }
            } else {
                self.need(K::Matched)?;
                Match::Matched
            };
            if unconditional[kind as usize] {
                return Err(PgError::error(
                    SqlState::SYNTAX_ERROR,
                    "unreachable WHEN clause specified after unconditional WHEN clause",
                ));
            }
            let predicate = self.predicate(K::And)?;
            unconditional[kind as usize] = predicate.is_none();
            self.need(K::Then)?;
            let action = if self.kw(K::Do) {
                self.need(K::Nothing)?;
                Action::Nothing
            } else if kind == Match::ByTarget {
                self.need(K::Insert)?;
                let InsertColumns {
                    columns,
                    column_indirections,
                    ..
                } = self.insert_columns(false)?;
                let overriding = self.insert_override()?;
                let default = overriding.is_none() && self.kw(K::Default);
                self.need(K::Values)?;
                let values = if default {
                    None
                } else {
                    Some(self.parens(|p| p.list(Self::expr))?)
                };
                Action::Insert {
                    columns,
                    column_indirections,
                    overriding,
                    values,
                }
            } else if self.kw(K::Update) {
                self.need(K::Set)?;
                Action::Update(self.assignments()?)
            } else {
                self.need(K::Delete)?;
                Action::Delete
            };
            when.push(When {
                kind,
                predicate,
                action,
            });
            if !matches!(self.peek(), T::Keyword(K::When)) {
                break;
            }
        }
        let target = alias.as_ref().or_else(|| table.last());
        let (returning_old, returning_new, returning) =
            self.returning(target, std::slice::from_ref(&source))?;
        Ok(Merge {
            with,
            table,
            only,
            alias,
            source,
            on,
            when,
            returning_old,
            returning_new,
            returning,
        })
    }
}
