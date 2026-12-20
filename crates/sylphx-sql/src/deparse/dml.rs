//! Data changes and COPY rendering.

mod merge;

use super::Writer;
use crate::ast::{
    Assignment, Conflict, ConflictTarget, Copy, CopyEndpoint, CopySource, DataChange, Ident,
    InsertIndirection, InsertOverride, WriteAction,
};

impl Writer<'_> {
    pub(super) fn dml(&mut self, d: &DataChange) {
        if let Some(with) = &d.with {
            self.with(with);
        }
        self.push(match d.action {
            WriteAction::Insert { .. } => "INSERT INTO ",
            WriteAction::Update { .. } => "UPDATE ",
            WriteAction::Delete { .. } => "DELETE FROM ",
        });
        if d.only {
            self.push("ONLY ");
        }
        self.name(&d.table);
        if let Some(alias) = &d.alias {
            self.push(" AS ");
            self.ident(alias);
        }
        match &d.action {
            WriteAction::Insert {
                columns,
                column_indirections,
                overriding,
                source,
                conflict,
                ..
            } => {
                self.insert_target(columns, column_indirections, *overriding);
                if let Some(source) = source {
                    self.push(" ");
                    self.query(source);
                } else {
                    self.push(" DEFAULT VALUES");
                }
                if let Some(conflict) = conflict {
                    self.conflict(conflict);
                }
            }
            WriteAction::Update {
                assignments,
                from,
                filter,
            } => {
                self.push(" SET ");
                self.assignments(assignments);
                self.relations(" FROM ", from);
                self.predicate(" WHERE ", filter.as_ref());
            }
            WriteAction::Delete { using, filter } => {
                self.relations(" USING ", using);
                self.predicate(" WHERE ", filter.as_ref());
            }
        }
        if let Some(cursor) = &d.current_of {
            self.push(" WHERE CURRENT OF ");
            self.ident(cursor);
        }
        if !d.returning.is_empty() {
            self.push(" RETURNING ");
            if d.returning_old.is_some() || d.returning_new.is_some() {
                self.push("WITH (");
                let mut first = true;
                if let Some(old) = &d.returning_old {
                    self.push("OLD AS ");
                    self.ident(old);
                    first = false;
                }
                if let Some(new) = &d.returning_new {
                    if !first {
                        self.push(", ");
                    }
                    self.push("NEW AS ");
                    self.ident(new);
                }
                self.push(") ");
            }
            self.list(&d.returning, Self::item);
        }
    }
    /// Regroups `(a, b) = (SELECT ...)` so replay runs the sub-SELECT once per row.
    fn assignments(&mut self, list: &[Assignment]) {
        let mut rest = list;
        while let [first, ..] = rest {
            if rest.len() != list.len() {
                self.push(", ");
            }
            let width = first.multi.map_or(1, |(_, width)| width).min(rest.len());
            let (group, tail) = rest.split_at(width);
            if first.multi.is_some() {
                self.push("(");
                self.list(group, Self::target);
                self.push(")");
            } else {
                self.target(first);
            }
            self.push(" = ");
            self.expr(&first.value);
            rest = tail;
        }
    }
    fn insert_target(
        &mut self,
        columns: &[Ident],
        indirections: &[Vec<InsertIndirection>],
        overriding: Option<InsertOverride>,
    ) {
        if indirections.is_empty() {
            self.columns(columns);
        } else if !columns.is_empty() {
            self.push(" (");
            for (i, col) in columns.iter().enumerate() {
                if i > 0 {
                    self.push(", ");
                }
                self.ident(col);
                if let Some(steps) = indirections.get(i) {
                    self.indirection(steps);
                }
            }
            self.push(")");
        }
        if let Some(mode) = overriding {
            self.push(match mode {
                InsertOverride::System => " OVERRIDING SYSTEM VALUE",
                InsertOverride::User => " OVERRIDING USER VALUE",
            });
        }
    }
    fn indirection(&mut self, steps: &[InsertIndirection]) {
        for step in steps {
            match step {
                InsertIndirection::Field(f) => {
                    self.push(".");
                    self.ident(f);
                }
                InsertIndirection::Subscript(idx) => {
                    self.push("[");
                    self.expr(idx);
                    self.push("]");
                }
                InsertIndirection::Slice(lo, hi) => {
                    self.push("[");
                    if let Some(lo) = lo {
                        self.expr(lo);
                    }
                    self.push(":");
                    if let Some(hi) = hi {
                        self.expr(hi);
                    }
                    self.push("]");
                }
            }
        }
    }
    fn target(&mut self, a: &Assignment) {
        self.ident(&a.column);
        if !a.indirection.is_empty() {
            self.indirection(&a.indirection);
            return;
        }
        for field in &a.fields {
            self.push(".");
            self.ident(field);
        }
        for sub in &a.subscripts {
            self.push("[");
            self.expr(sub);
            self.push("]");
        }
    }
    fn conflict(&mut self, c: &Conflict) {
        self.push(" ON CONFLICT");
        match &c.target {
            Some(ConflictTarget::Constraint(n)) => {
                self.push(" ON CONSTRAINT ");
                self.ident(n);
            }
            Some(ConflictTarget::Index(keys, filter)) => {
                self.push(" (");
                for (i, key) in keys.iter().enumerate() {
                    if i > 0 {
                        self.push(", ");
                    }
                    self.expr(key);
                    if let Some(opclass) = c.target_opclasses.get(i).and_then(Option::as_ref) {
                        self.push(" ");
                        self.name(opclass);
                    }
                }
                self.push(")");
                self.predicate(" WHERE ", filter.as_ref());
            }
            None => {}
        }
        if let Some(lock) = c.select {
            self.push(" DO SELECT");
            if !lock.is_empty() {
                self.push(" FOR ");
                self.push(lock);
            }
            self.predicate(" WHERE ", c.filter.as_ref());
        } else if c.assignments.is_empty() {
            self.push(" DO NOTHING");
        } else {
            self.push(" DO UPDATE SET ");
            self.assignments(&c.assignments);
            self.predicate(" WHERE ", c.filter.as_ref());
        }
    }
    pub(super) fn copy(&mut self, c: &Copy) {
        self.push("COPY ");
        match &c.source {
            CopySource::Table(name, columns) => {
                self.name(name);
                self.columns(columns);
            }
            CopySource::Query(query) => {
                self.push("(");
                self.statement(query);
                self.push(")");
            }
        }
        match &c.endpoint {
            CopyEndpoint::FromStdin => self.push(" FROM STDIN"),
            CopyEndpoint::FromFile(path) => {
                self.push(" FROM ");
                self.text(path);
            }
            CopyEndpoint::ToStdout => self.push(" TO STDOUT"),
            CopyEndpoint::ToFile(path) => {
                self.push(" TO ");
                self.text(path);
            }
        }
        if !c.options.is_empty() {
            self.push(" WITH (");
            self.list(&c.options, |w, option| {
                w.ident(&option.name);
                if let Some(value) = &option.value {
                    w.push(" ");
                    if let crate::ast_expr::Expr::Row(items) = value {
                        w.push("(");
                        w.list(items, Self::expr);
                        w.push(")");
                    } else {
                        w.expr(value);
                    }
                }
            });
            self.push(")");
        }
        self.predicate(" WHERE ", c.filter.as_ref());
    }
}
