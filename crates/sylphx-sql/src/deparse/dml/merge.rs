use super::Writer;
use crate::ast_merge::{Action, Match, Merge};

impl Writer<'_> {
    pub(in crate::deparse) fn merge(&mut self, m: &Merge) {
        if let Some(with) = &m.with {
            self.with(with);
        }
        self.push("MERGE INTO ");
        if m.only {
            self.push("ONLY ");
        }
        self.name(&m.table);
        if let Some(alias) = &m.alias {
            self.push(" AS ");
            self.ident(alias);
        }
        self.relations(" USING ", std::slice::from_ref(&m.source));
        self.predicate(" ON ", Some(&m.on));
        for when in &m.when {
            self.push(match when.kind {
                Match::Matched => " WHEN MATCHED",
                Match::ByTarget => " WHEN NOT MATCHED BY TARGET",
                Match::BySource => " WHEN NOT MATCHED BY SOURCE",
            });
            self.predicate(" AND ", when.predicate.as_ref());
            self.push(" THEN ");
            match &when.action {
                Action::Nothing => self.push("DO NOTHING"),
                Action::Delete => self.push("DELETE"),
                Action::Update(list) => {
                    self.push("UPDATE SET ");
                    self.assignments(list);
                }
                Action::Insert {
                    columns,
                    column_indirections,
                    overriding,
                    values,
                } => {
                    self.push("INSERT");
                    self.insert_target(columns, column_indirections, *overriding);
                    if let Some(values) = values {
                        self.push(" VALUES (");
                        self.list(values, Self::expr);
                        self.push(")");
                    } else {
                        self.push(" DEFAULT VALUES");
                    }
                }
            }
        }
        if !m.returning.is_empty() {
            self.push(" RETURNING ");
            if m.returning_old.is_some() || m.returning_new.is_some() {
                self.push("WITH (");
                let mut first = true;
                if let Some(old) = &m.returning_old {
                    self.push("OLD AS ");
                    self.ident(old);
                    first = false;
                }
                if let Some(new) = &m.returning_new {
                    if !first {
                        self.push(", ");
                    }
                    self.push("NEW AS ");
                    self.ident(new);
                }
                self.push(") ");
            }
            self.list(&m.returning, Self::item);
        }
    }
}
