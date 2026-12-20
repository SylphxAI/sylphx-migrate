//! Data-changing statements and SQL utility commands.

mod merge;
mod returning;

use std::num::NonZeroU32;

use sylphx_pg_error::{PgError, PgErrorDetail, SqlState};

use crate::{
    ast::*,
    ast_expr::{Expr, Literal},
    ast_query::With,
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

struct ParsedTarget {
    column: Ident,
    fields: Vec<Ident>,
    subscripts: Vec<Expr>,
    indirection: Vec<InsertIndirection>,
    position: NonZeroU32,
}

#[derive(Default)]
struct InsertColumns {
    columns: Vec<Ident>,
    column_indirections: Vec<Vec<InsertIndirection>>,
    column_positions: Vec<NonZeroU32>,
}

impl Parser<'_> {
    pub(crate) fn dml(&mut self, with: Option<With>) -> Result<DataChange> {
        let insert = self.kw(K::Insert);
        let update = !insert && self.kw(K::Update);
        if insert {
            self.need(K::Into)?;
        } else if !update {
            self.need(K::Delete)?;
            self.need(K::From)?;
        }
        let only = !insert && self.kw(K::Only);
        let table_position = Some(self.position());
        let table = if only && self.at(&T::LParen) {
            self.parens(Self::name)?
        } else {
            self.name()?
        };
        if !insert && !only {
            self.eat(&T::Star);
        }
        let alias = if self.kw(K::As) {
            Some(self.ident()?)
        } else if insert && matches!(self.peek(), T::Keyword(K::Values | K::Overriding)) {
            None
        } else {
            self.implicit_alias()?
        };
        let mut current_of = None;
        let action = if insert {
            let has_columns = self.nth(1) != &T::LParen && !self.query_starts_at(1);
            let InsertColumns {
                columns,
                column_indirections,
                column_positions,
            } = if has_columns {
                self.insert_columns(true)?
            } else {
                InsertColumns::default()
            };
            let overriding = self.insert_override()?;
            let mut value_positions = vec![];
            let source = if overriding.is_none() && self.kw(K::Default) {
                self.need(K::Values)?;
                None
            } else {
                if self.is_kw(K::Values) {
                    let _ = self.checkpoint(|p| -> Result<()> {
                        p.need(K::Values)?;
                        value_positions = p.list(|p| {
                            p.parens(|p| {
                                p.list(|p| {
                                    let pos = p.position();
                                    let _ = p.expr()?;
                                    Ok(pos)
                                })
                            })
                        })?;
                        Err(p.expected("rewind"))
                    });
                }
                Some(Box::new(self.query()?))
            };
            let on_pos = self.position();
            let conflict = if self.kw(K::On) {
                self.need(K::Conflict)?;
                Some(Box::new(self.conflict(on_pos)?))
            } else {
                None
            };
            WriteAction::Insert {
                columns,
                column_indirections,
                column_positions,
                value_positions,
                overriding,
                source,
                conflict,
            }
        } else if update {
            self.need(K::Set)?;
            let assignments = self.assignments()?;
            let from = self.relations_after(K::From)?;
            let filter = self.write_predicate(&mut current_of)?;
            WriteAction::Update {
                assignments,
                from,
                filter,
            }
        } else {
            let using = self.relations_after(K::Using)?;
            let filter = self.write_predicate(&mut current_of)?;
            WriteAction::Delete { using, filter }
        };
        let target = alias.as_ref().or_else(|| table.last());
        let sources = match &action {
            WriteAction::Insert { .. } => &[][..],
            WriteAction::Update { from, .. } => from.as_slice(),
            WriteAction::Delete { using, .. } => using.as_slice(),
        };
        let (returning_old, returning_new, returning) = self.returning(target, sources)?;
        if let WriteAction::Insert {
            conflict: Some(c), ..
        } = &action
            && c.select.is_some()
            && returning.is_empty()
        {
            return Err(PgError::error(
                SqlState::SYNTAX_ERROR,
                "ON CONFLICT DO SELECT requires a RETURNING clause",
            )
            .with_diagnostics(PgErrorDetail {
                position: c.position,
                ..Default::default()
            }));
        }
        Ok(DataChange {
            with,
            table,
            table_position,
            only,
            alias,
            action,
            current_of,
            returning_old,
            returning_new,
            returning,
        })
    }
    fn write_predicate(&mut self, current_of: &mut Option<Ident>) -> Result<Option<Expr>> {
        if !self.kw(K::Where) {
            return Ok(None);
        }
        if self.at(&T::Keyword(K::Current)) && matches!(self.nth(1), T::Keyword(K::Of)) {
            self.need(K::Current)?;
            self.need(K::Of)?;
            *current_of = Some(self.ident()?);
            return Ok(None);
        }
        self.expr().map(Some)
    }

    // MERGE has no column position metadata. Keep indirections sparse until
    // the first non-plain target, then align them with the column list.
    fn insert_columns(&mut self, positions: bool) -> Result<InsertColumns> {
        let mut out = InsertColumns::default();
        if self.eat(&T::LParen) {
            loop {
                if positions {
                    out.column_positions.push(self.position());
                }
                out.columns.push(self.ident()?);
                let steps = self.target_steps()?;
                if !steps.is_empty() && out.column_indirections.is_empty() {
                    out.column_indirections
                        .resize_with(out.columns.len() - 1, Vec::new);
                }
                if !steps.is_empty() || !out.column_indirections.is_empty() {
                    out.column_indirections.push(steps);
                }
                if !self.eat(&T::Comma) {
                    break;
                }
            }
            self.require(&T::RParen, "')'")?;
        }
        Ok(out)
    }

    fn insert_override(&mut self) -> Result<Option<InsertOverride>> {
        if !self.kw(K::Overriding) {
            return Ok(None);
        }
        let mode = if self.kw(K::System) {
            InsertOverride::System
        } else {
            self.need(K::User)?;
            InsertOverride::User
        };
        self.need(K::Value)?;
        Ok(Some(mode))
    }

    fn target_subscript(&mut self) -> Result<InsertIndirection> {
        let lower = if self.eat(&T::Colon) {
            None
        } else {
            let first = self.expr()?;
            if !self.eat(&T::Colon) {
                self.require(&T::RBracket, "']'")?;
                return Ok(InsertIndirection::Subscript(first));
            }
            Some(first)
        };
        let upper = if self.at(&T::RBracket) {
            None
        } else {
            Some(self.expr()?)
        };
        self.require(&T::RBracket, "']'")?;
        Ok(InsertIndirection::Slice(lower, upper))
    }

    fn target_steps(&mut self) -> Result<Vec<InsertIndirection>> {
        let mut steps = vec![];
        loop {
            if self.eat(&T::Dot) {
                steps.push(InsertIndirection::Field(self.label()?));
            } else if self.eat(&T::LBracket) {
                steps.push(self.target_subscript()?);
            } else {
                return Ok(steps);
            }
        }
    }

    fn target(&mut self) -> Result<ParsedTarget> {
        let position = self.position();
        let column = self.ident()?;
        let indirection = self.target_steps()?;
        let mut fields = vec![];
        let mut subscripts = vec![];
        for step in &indirection {
            match step {
                InsertIndirection::Field(field) => fields.push(field.clone()),
                InsertIndirection::Subscript(idx) => subscripts.push(idx.clone()),
                InsertIndirection::Slice(..) => {}
            }
        }
        Ok(ParsedTarget {
            column,
            fields,
            subscripts,
            indirection,
            position,
        })
    }
    /// SET clauses. Like PostgreSQL's analysis, `(a, b) = ROW(x, y)` becomes
    /// one assignment per column; DEFAULT stays available in each slot.
    fn assignments(&mut self) -> Result<Vec<Assignment>> {
        let mut out = vec![];
        loop {
            let multiple = self.at(&T::LParen);
            let targets = if multiple {
                self.parens(|p| p.list(Self::target))?
            } else {
                vec![self.target()?]
            };
            self.require(&T::Eq, "'='")?;
            let value_position = self.position();
            // PostgreSQL locates a non-row source inside any parentheses.
            let inner = self.inner_position();
            let value = self.expr()?;
            let fail = |code, message: &str, position| {
                let detail = PgErrorDetail {
                    position: Some(position),
                    ..Default::default()
                };
                Err(PgError::error(code, message).with_diagnostics(detail))
            };
            let width = targets.len();
            let (values, multi) = match value {
                _ if !multiple => (vec![value], false),
                Expr::Subquery(_) => (vec![value; width], true),
                Expr::Row(values) if !values.iter().any(|v| matches!(v, Expr::Star(_))) => {
                    (values, false)
                }
                // ROW(v.*) needs analysis-time star expansion.
                Expr::Row(_) => (vec![value; width], true),
                _ => {
                    let message = "source for a multiple-column UPDATE item must be a sub-SELECT or ROW() expression";
                    return fail(SqlState::FEATURE_NOT_SUPPORTED, message, inner);
                }
            };
            if values.len() != targets.len() {
                let message = "number of columns does not match number of values";
                return fail(SqlState::SYNTAX_ERROR, message, value_position);
            }
            // A sub-SELECT's width is checked when it is bound.
            for (k, (target, value)) in targets.into_iter().zip(values).enumerate() {
                out.push(Assignment {
                    column: target.column,
                    fields: target.fields,
                    subscripts: target.subscripts,
                    indirection: target.indirection,
                    position: target.position,
                    value,
                    value_position,
                    multi: multi.then_some((k + 1, width)),
                });
            }
            if !self.eat(&T::Comma) {
                return Ok(out);
            }
        }
    }
    fn conflict(&mut self, on_pos: NonZeroU32) -> Result<Conflict> {
        let mut target_opclasses = Vec::new();
        let mut target_position = None;
        let target = if self.kw(K::On) {
            self.need(K::Constraint)?;
            Some(ConflictTarget::Constraint(self.ident()?))
        } else if self.at(&T::LParen) {
            target_position = Some(self.position());
            let pairs = self.parens(|p| {
                p.list(|p| {
                    let elem_pos = p.position();
                    let expr = p.expr()?;
                    let fail =
                        |msg: &str| {
                            Err(PgError::error(SqlState::FEATURE_NOT_SUPPORTED, msg)
                                .with_diagnostics(PgErrorDetail {
                                    position: Some(elem_pos),
                                    ..Default::default()
                                }))
                        };
                    let mut opclass = None;
                    if p.can_ident() && !p.is_kw(K::Asc) && !p.is_kw(K::Desc) && !p.is_word("nulls")
                    {
                        opclass = Some(p.name()?);
                        if p.at(&T::LParen) {
                            let _ = p.parens(|p| p.list(Self::expr))?;
                            return fail(
                                "operator class options are not allowed in ON CONFLICT clause",
                            );
                        }
                    }
                    if p.kw(K::Asc) || p.kw(K::Desc) {
                        return fail("ASC/DESC is not allowed in ON CONFLICT clause");
                    }
                    if p.word("nulls") {
                        if !p.word("first") {
                            p.need_word("last")?;
                        }
                        return fail("NULLS FIRST/LAST is not allowed in ON CONFLICT clause");
                    }
                    Ok((expr, opclass))
                })
            })?;
            let mut exprs = Vec::with_capacity(pairs.len());
            for (expr, opclass) in pairs {
                exprs.push(expr);
                target_opclasses.push(opclass);
            }
            Some(ConflictTarget::Index(exprs, self.predicate(K::Where)?))
        } else {
            None
        };
        self.need(K::Do)?;
        let (assignments, filter) = if self.kw(K::Nothing) {
            (vec![], None)
        } else if self.kw(K::Select) {
            if target.is_none() {
                return Err(PgError::error(
                    SqlState::SYNTAX_ERROR,
                    "ON CONFLICT DO SELECT requires inference specification or constraint name",
                )
                .with_diagnostics(PgErrorDetail {
                    position: Some(on_pos),
                    hint: Some("For example, ON CONFLICT (column_name).".into()),
                    ..Default::default()
                }));
            }
            let lock = self.kw(K::For).then(|| self.lock_strength()).transpose()?;
            return Ok(Conflict {
                target,
                target_opclasses,
                position: Some(on_pos),
                target_position,
                select: Some(lock.unwrap_or("")),
                assignments: vec![],
                filter: self.predicate(K::Where)?,
            });
        } else if self.kw(K::Update) {
            if target.is_none() {
                return Err(PgError::error(
                    SqlState::SYNTAX_ERROR,
                    "ON CONFLICT DO UPDATE requires inference specification or constraint name",
                )
                .with_diagnostics(PgErrorDetail {
                    position: Some(on_pos),
                    hint: Some("For example, ON CONFLICT (column_name).".into()),
                    ..Default::default()
                }));
            }
            self.need(K::Set)?;
            (self.assignments()?, self.predicate(K::Where)?)
        } else {
            return Err(self.expected("NOTHING, SELECT, or UPDATE"));
        };
        Ok(Conflict {
            target,
            target_opclasses,
            position: Some(on_pos),
            target_position,
            select: None,
            assignments,
            filter,
        })
    }
    pub(crate) fn copy(&mut self) -> Result<Copy> {
        self.need(K::Copy)?;
        let binary_at = self.position();
        let binary = self.word("binary");
        let source = if !binary && self.at(&T::LParen) {
            CopySource::Query(Box::new(self.parens(Self::statement)?))
        } else {
            CopySource::Table(self.name()?, self.columns()?)
        };
        let endpoint = if matches!(source, CopySource::Table(..)) && self.kw(K::From) {
            if self.kw(K::Stdin) || self.kw(K::Stdout) {
                CopyEndpoint::FromStdin
            } else {
                CopyEndpoint::FromFile(self.string()?)
            }
        } else {
            self.need(K::To)?;
            if self.kw(K::Stdout) {
                CopyEndpoint::ToStdout
            } else {
                CopyEndpoint::ToFile(self.string()?)
            }
        };
        let mut options = vec![];
        if binary {
            options.push(copy_text("format", "binary".into(), binary_at));
        }
        if matches!(source, CopySource::Table(..)) {
            let using = self.kw(K::Using);
            if using || self.is_word("delimiters") {
                let position = self.position();
                self.need_word("delimiters")?;
                options.push(copy_text("delimiter", self.string()?, position));
            }
        }
        self.kw(K::With);
        if self.at(&T::LParen) {
            options.extend(self.parens(|p| p.list(Self::copy_option))?);
        } else {
            while let Some(option) = self.copy_legacy_option()? {
                options.push(option);
            }
        }
        let where_at = self.position();
        let filter = if matches!(source, CopySource::Table(..)) {
            self.predicate(K::Where)?
        } else {
            None
        };
        if filter.is_some() && matches!(endpoint, CopyEndpoint::ToStdout | CopyEndpoint::ToFile(_))
        {
            return Err(PgError::error(
                SqlState::SYNTAX_ERROR,
                "WHERE clause not allowed with COPY TO",
            )
            .with_diagnostics(PgErrorDetail {
                position: Some(where_at),
                hint: Some("Try the COPY (SELECT ... WHERE ...) TO variant.".into()),
                ..PgErrorDetail::default()
            }));
        }
        Ok(Copy {
            source,
            endpoint,
            options,
            filter,
        })
    }
    pub(crate) fn explain(&mut self) -> Result<Explain> {
        self.need(K::Explain)?;
        let options = if self.at(&T::LParen) {
            self.options()?
        } else {
            [K::Analyze, K::Verbose]
                .into_iter()
                .filter(|&k| self.kw(k))
                .map(|k| OptionValue {
                    position: None,
                    name: k.as_str().into(),
                    value: None,
                })
                .collect()
        };
        let statement = self.statement()?;
        if !matches!(
            statement,
            Statement::Query(_)
                | Statement::Dml(_)
                | Statement::Merge(_)
                | Statement::Execute(_)
                | Statement::DeclareCursor(_)
                | Statement::CreateTableAs(_)
                | Statement::CreateTableAsExecute(_)
        ) && !matches!(&statement, Statement::Ddl(ddl) if matches!(ddl.as_ref(), crate::ast_ddl::Ddl::MaterializedView(..)))
        {
            return Err(self.expected("explainable statement"));
        }
        Ok(Explain { options, statement })
    }
    pub(crate) fn options(&mut self) -> Result<Vec<OptionValue>> {
        self.parens(|p| {
            p.list(|p| {
                let position = Some(p.position());
                let name = p.label()?;
                let eq = p.eat(&T::Eq);
                let value = if eq || !(p.at(&T::Comma) || p.at(&T::RParen)) {
                    Some(p.option_value()?)
                } else {
                    None
                };
                Ok(OptionValue {
                    position,
                    name,
                    value,
                })
            })
        })
    }
    fn copy_option(&mut self) -> Result<OptionValue> {
        let position = Some(self.position());
        let name = self.label()?;
        let eq = self.eat(&T::Eq);
        let value = if self.at(&T::LParen) {
            Some(Expr::Row(self.parens(|p| {
                p.list(|p| {
                    if matches!(p.peek(), T::StringLit(_)) {
                        Ok(Expr::Literal(Literal::Text(p.string()?.into())))
                    } else {
                        p.label().map(|v| Expr::Name(vec![v].into()))
                    }
                })
            })?))
        } else if eq || !(self.at(&T::Comma) || self.at(&T::RParen)) {
            Some(self.option_value()?)
        } else {
            None
        };
        Ok(OptionValue {
            position,
            name,
            value,
        })
    }

    /// Pre-9.0 `copy_opt_item`s that map onto implemented generic options.
    fn copy_legacy_option(&mut self) -> Result<Option<OptionValue>> {
        let position = self.position();
        Ok(Some(
            if let Some(format) = ["binary", "csv", "json"].into_iter().find(|f| self.word(f)) {
                copy_text("format", format.into(), position)
            } else if let Some(name) = ["header", "freeze"].into_iter().find(|n| self.word(n)) {
                OptionValue {
                    position: Some(position),
                    name: name.into(),
                    value: None,
                }
            } else if self.word("encoding") {
                copy_text("encoding", self.string()?, position)
            } else if self.kw(K::Force) {
                let name = if self.word("quote") {
                    "force_quote"
                } else if self.kw(K::Not) {
                    self.need(K::Null)?;
                    "force_not_null"
                } else {
                    self.need(K::Null)?;
                    "force_null"
                };
                let value = if self.eat(&T::Star) {
                    Expr::Star(vec![])
                } else {
                    Expr::Row(self.list(|p| Ok(Expr::Name(vec![p.ident()?].into())))?)
                };
                OptionValue {
                    position: Some(position),
                    name: name.into(),
                    value: Some(value),
                }
            } else if let Some(name) = ["delimiter", "null", "quote", "escape"]
                .into_iter()
                .find(|name| self.word(name))
            {
                self.word("as");
                copy_text(name, self.string()?, position)
            } else {
                return Ok(None);
            },
        ))
    }
    fn option_value(&mut self) -> Result<Expr> {
        if matches!(self.peek(), T::Keyword(k) if !matches!(k, K::True | K::False | K::Null | K::Default))
        {
            Ok(Expr::Name(vec![self.label()?].into()))
        } else {
            self.expr()
        }
    }
    pub(crate) fn transaction(&mut self) -> Result<Transaction> {
        if self.kw(K::Set) {
            let session = self.kw(K::Session);
            if session {
                self.need(K::Characteristics)?;
                self.need(K::As)?;
            }
            self.need(K::Transaction)?;
            if !session && self.word("snapshot") {
                return self.string().map(Transaction::SetSnapshot);
            }
            if !self.starts_transaction_mode() {
                return Err(self.expected("transaction mode"));
            }
            return self.transaction_modes().map(if session {
                Transaction::SetSession
            } else {
                Transaction::Set
            });
        }
        if self.kw(K::Start) {
            self.need(K::Transaction)?;
            return self.transaction_modes().map(Transaction::Begin);
        }
        if self.kw(K::Begin) {
            self.transaction_word();
            return self.transaction_modes().map(Transaction::Begin);
        }
        if self.kw(K::Savepoint) {
            return self.ident().map(Transaction::Savepoint);
        }
        if self.kw(K::Release) {
            self.kw(K::Savepoint);
            return self.ident().map(Transaction::Release);
        }
        let commit_keyword = self.kw(K::Commit);
        let commit = commit_keyword || self.kw(K::End);
        let abort = !commit && self.kw(K::Abort);
        if !commit && !abort {
            self.need(K::Rollback)?;
        }
        if (commit_keyword || (!commit && !abort)) && self.kw(K::Prepared) {
            return self
                .string()
                .map(|gid| Transaction::FinishPrepared { gid, commit });
        }
        self.transaction_word();
        // ABORT aliases full ROLLBACK, not ROLLBACK TO SAVEPOINT.
        if !commit && !abort && self.kw(K::To) {
            self.kw(K::Savepoint);
            return self.ident().map(Transaction::RollbackTo);
        }
        let chain = if self.kw(K::And) {
            let no = self.kw(K::No);
            self.need_word("chain")?;
            Some(!no)
        } else {
            None
        };
        Ok(if commit {
            Transaction::Commit(chain)
        } else {
            Transaction::Rollback(chain)
        })
    }
    /// Stock transaction_mode_list: items separated by commas or spaces.
    fn transaction_modes(&mut self) -> Result<Vec<TransactionMode>> {
        let mut modes = Vec::new();
        loop {
            let mode = if self.kw(K::Isolation) {
                self.need(K::Level)?;
                TransactionMode::Isolation(if self.kw(K::Serializable) {
                    IsolationLevel::Serializable
                } else if self.kw(K::Repeatable) {
                    self.need(K::Read)?;
                    IsolationLevel::RepeatableRead
                } else {
                    self.need(K::Read)?;
                    if self.kw(K::Uncommitted) {
                        IsolationLevel::ReadUncommitted
                    } else {
                        self.need(K::Committed)?;
                        IsolationLevel::ReadCommitted
                    }
                })
            } else if self.kw(K::Read) {
                if self.kw(K::Only) {
                    TransactionMode::ReadOnly(true)
                } else {
                    self.need(K::Write)?;
                    TransactionMode::ReadOnly(false)
                }
            } else if self.kw(K::Deferrable) {
                TransactionMode::Deferrable(true)
            } else if self.kw(K::Not) {
                self.need(K::Deferrable)?;
                TransactionMode::Deferrable(false)
            } else if modes.is_empty() {
                return Ok(modes);
            } else {
                return Err(self.expected("transaction mode"));
            };
            modes.push(mode);
            if !self.eat(&T::Comma) && !self.starts_transaction_mode() {
                return Ok(modes);
            }
        }
    }
    fn starts_transaction_mode(&self) -> bool {
        [K::Isolation, K::Read, K::Deferrable, K::Not]
            .into_iter()
            .any(|k| self.is_kw(k))
    }
    fn transaction_word(&mut self) {
        if !self.kw(K::Transaction) {
            self.kw(K::Work);
        }
    }
    pub(crate) fn setting(&mut self) -> Result<Setting> {
        if self.kw(K::Set) {
            let local = self.kw(K::Local);
            if !local && self.word("constraints") {
                let names = if self.kw(K::All) {
                    Vec::new()
                } else {
                    let mut names = vec![self.name()?];
                    while self.eat(&T::Comma) {
                        names.push(self.name()?);
                    }
                    names
                };
                let deferred = if self.kw(K::Deferred) {
                    true
                } else if self.kw(K::Immediate) {
                    false
                } else {
                    return Err(self.expected("DEFERRED or IMMEDIATE"));
                };
                return Ok(Setting::SetConstraints(names, deferred));
            }
            let authorization = if local {
                if self.is_kw(K::Session) && matches!(self.nth(1), T::Keyword(K::Authorization)) {
                    self.skip();
                    self.skip();
                    true
                } else {
                    false
                }
            } else {
                self.kw(K::Session) && self.kw(K::Authorization)
            };
            if authorization || self.kw(K::Role) {
                let name = if authorization {
                    "session_authorization"
                } else {
                    // Normalize the SET-variable spellings to the same role
                    // setting as the SQL-standard SET ROLE name form.
                    if !self.kw(K::To) {
                        self.eat(&T::Eq);
                    }
                    "role"
                };
                return Ok(Setting::Set(
                    local,
                    vec![name.into()],
                    vec![self.identity_value()?],
                ));
            }
            let timezone = self.is_kw(K::Time);
            let name = if self.kw(K::Time) {
                self.need_word("zone")?;
                vec!["timezone".into()]
            } else {
                self.name()?
            };
            if !(self.kw(K::To) || self.eat(&T::Eq)) && !timezone {
                return Err(self.expected("TO or '=' in SET"));
            }
            let mut values = self.setting_values()?;
            if name.as_slice() == ["timezone"] {
                if timezone
                    && matches!(values.as_slice(), [Expr::Literal(Literal::Text(s))] if s == "local")
                {
                    values = vec![Expr::Default];
                }
                if let [Expr::TypedLiteral(_, ty)] = values.as_slice()
                    && ty.name.as_slice() == ["interval"]
                    && !matches!(ty.suffix, None | Some("HOUR" | "HOUR TO MINUTE"))
                {
                    return Err(self.expected("HOUR or HOUR TO MINUTE for a time zone interval"));
                }
            }
            Ok(Setting::Set(local, name, values))
        } else {
            let reset = self.kw(K::Reset);
            if !reset {
                self.need(K::Show)?;
            }
            let name = if self.kw(K::All) {
                None
            } else if self.kw(K::Session) {
                self.need(K::Authorization)?;
                Some(vec!["session_authorization".into()])
            } else if self.kw(K::Role) {
                Some(vec!["role".into()])
            } else if self.kw(K::Time) {
                self.need_word("zone")?;
                Some(vec!["timezone".into()])
            } else {
                Some(self.name()?)
            };
            Ok(if reset {
                Setting::Reset(name)
            } else {
                Setting::Show(name)
            })
        }
    }
    fn identity_value(&mut self) -> Result<Expr> {
        if self.kw(K::Default) || self.kw(K::None) {
            Ok(Expr::Default)
        } else if matches!(self.peek(), T::StringLit(_)) {
            Ok(Expr::Literal(Literal::Text(self.text_literal()?)))
        } else {
            Ok(Expr::Name(vec![self.ident()?].into()))
        }
    }
    pub(crate) fn setting_values(&mut self) -> Result<Vec<Expr>> {
        if self.kw(K::Null) {
            return Ok(vec![Expr::Literal(Literal::Null)]);
        }
        self.list(|p| {
            if p.word("on") {
                Ok(Expr::Name(vec!["on".into()].into()))
            } else if p.word("off") {
                Ok(Expr::Name(vec!["off".into()].into()))
            } else if p.word("local") {
                Ok(Expr::Literal(Literal::Text("local".into())))
            } else {
                p.expr()
            }
        })
    }
}

fn copy_text(name: &str, value: String, position: std::num::NonZeroU32) -> OptionValue {
    OptionValue {
        position: Some(position),
        name: name.into(),
        value: Some(Expr::Literal(Literal::Text(value.into()))),
    }
}
