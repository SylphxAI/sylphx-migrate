//! RETURNING sees the target and all visible source relations, regardless of
//! which MERGE action precedes it.

use super::*;
use crate::{
    ast::Item,
    ast_query::{Factor, Relation, TableRef},
};

impl Parser<'_> {
    pub(super) fn returning(
        &mut self,
        target: Option<&Ident>,
        sources: &[TableRef],
    ) -> Result<(Option<Ident>, Option<Ident>, Vec<Item>)> {
        if !self.kw(K::Returning) {
            return Ok((None, None, vec![]));
        }
        let (mut old, mut new) = (None, None);
        if self.kw(K::With) {
            self.parens(|p| {
                loop {
                    let position = p.position();
                    let (slot, other, kind) = if p.word("old") {
                        (&mut old, &new, "OLD")
                    } else if p.word("new") {
                        (&mut new, &old, "NEW")
                    } else {
                        return Err(p.expected("OLD or NEW"));
                    };
                    p.need(K::As)?;
                    let name = p.ident()?;
                    // PG checks each option in input order, before installing it.
                    let at_option = |error: PgError| {
                        error.with_diagnostics(PgErrorDetail {
                            position: Some(position),
                            ..Default::default()
                        })
                    };
                    if slot.is_some() {
                        return Err(at_option(PgError::error(
                            SqlState::SYNTAX_ERROR,
                            format!("{kind} cannot be specified multiple times"),
                        )));
                    }
                    if target == Some(&name)
                        || other.as_ref() == Some(&name)
                        || sources.iter().any(|source| exposes(source, &name))
                    {
                        return Err(at_option(PgError::error(
                            SqlState::DUPLICATE_ALIAS,
                            format!("table name \"{name}\" specified more than once"),
                        )));
                    }
                    *slot = Some(name);
                    if !p.eat(&T::Comma) {
                        return Ok(());
                    }
                }
            })?;
        }
        Ok((old, new, self.list(Self::item)?))
    }
}

fn exposes(source: &TableRef, name: &str) -> bool {
    factor_exposes(&source.first, name)
        || source.joins.iter().any(|join| {
            join.using_alias.as_deref() == Some(name) || factor_exposes(&join.right, name)
        })
}

fn factor_exposes(factor: &Factor, name: &str) -> bool {
    // An alias on a parenthesized join hides the entire inner namespace.
    if let Some(alias) = &factor.alias {
        return alias == name;
    }
    let function_matches = |expr: &Expr| matches!(expr, Expr::Call(call) if call.name.last().is_some_and(|n| n == name));
    match &factor.source {
        Relation::Table(table, _) => table.last().is_some_and(|n| n == name),
        Relation::Group(group) => exposes(group, name),
        Relation::Query(_) => false,
        Relation::Function(expr) => function_matches(expr),
        Relation::RowsFrom { functions, .. } => functions
            .first()
            .is_some_and(|f| function_matches(&f.function)),
        Relation::JsonTable(_) => name == "json_table",
        Relation::XmlTable(_) => name == "xmltable",
    }
}
