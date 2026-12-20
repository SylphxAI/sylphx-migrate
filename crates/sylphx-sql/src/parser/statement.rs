use super::{K, Parser, Result, SyntaxMessage, T, parser_with_notices};
use crate::ast::{Execute, Statement};

/// Parses a semicolon-separated SQL script. Empty statements are ignored.
///
/// This is syntax analysis only. In particular it does not resolve names, bind
/// parameters, authorize statements, or validate procedural function bodies.
pub fn parse_sql(sql: &str) -> Result<Vec<Statement>> {
    parse_script(sql, SyntaxMessage::Redacted).map(|(stmts, _)| stmts)
}

/// Parses SQL received directly from a client. Returned errors may include the
/// offending token verbatim and must only be sent back to that same client.
pub fn parse_client_sql(sql: &str) -> Result<Vec<Statement>> {
    parse_script(sql, SyntaxMessage::Client).map(|(stmts, _)| stmts)
}

/// Parses SQL received directly from a client and returns any lexer notices
/// (such as overlength identifier truncation notices).
pub fn parse_client_sql_with_notices(sql: &str) -> Result<(Vec<Statement>, Vec<String>)> {
    parse_script(sql, SyntaxMessage::Client)
}

fn parse_script(sql: &str, syntax_message: SyntaxMessage) -> Result<(Vec<Statement>, Vec<String>)> {
    let (mut p, notices) = parser_with_notices(sql, syntax_message)?;
    let mut out = Vec::new();
    while !p.at(&T::Eof) {
        if p.eat(&T::Semi) {
            continue;
        }
        out.push(p.statement()?);
        if !p.at(&T::Eof) {
            p.require(&T::Semi, "';' between statements")?;
        }
    }
    Ok((out, notices))
}

impl Parser<'_> {
    fn notification_channel(&mut self) -> Result<String> {
        // The lexer folds or unquotes identifiers and rejects empty ones. Apply
        // PostgreSQL's default NAMEDATALEN - 1 limit to the decoded channel.
        let mut channel = self.ident()?;
        channel.truncate(channel.floor_char_boundary(63));
        Ok(channel)
    }
    pub(crate) fn statement(&mut self) -> Result<Statement> {
        self.nested(Self::statement_inner)
    }
    fn lock_table(&mut self) -> Result<Statement> {
        use crate::ast::{LockTable, TableLockMode::*};
        self.skip(); // LOCK
        self.kw(K::Table);
        let relations = self.list(Self::relation_name)?;
        let mode = if self.kw(K::In) {
            let mode = if self.kw(K::Access) {
                if self.kw(K::Share) {
                    AccessShare
                } else {
                    self.need_word("exclusive")?;
                    AccessExclusive
                }
            } else if self.kw(K::Row) {
                if self.kw(K::Share) {
                    RowShare
                } else {
                    self.need_word("exclusive")?;
                    RowExclusive
                }
            } else if self.kw(K::Share) {
                if self.kw(K::Update) {
                    self.need_word("exclusive")?;
                    ShareUpdateExclusive
                } else if self.kw(K::Row) {
                    self.need_word("exclusive")?;
                    ShareRowExclusive
                } else {
                    Share
                }
            } else {
                self.need_word("exclusive")?;
                Exclusive
            };
            self.need_word("mode")?;
            mode
        } else {
            AccessExclusive
        };
        let nowait = self.kw(K::Nowait);
        Ok(Statement::LockTable(LockTable {
            relations,
            mode,
            nowait,
        }))
    }

    fn anonymous_block(&mut self) -> Result<Statement> {
        self.need(K::Do)?;
        let language = |p: &mut Self| {
            if matches!(p.peek(), T::StringLit(_)) {
                p.string()
            } else {
                p.ident()
            }
        };
        let (code, language, body_position) = if self.kw(K::Language) {
            let name = language(self)?;
            let pos = self.string_content_position();
            (self.string()?, name, pos)
        } else {
            let pos = self.string_content_position();
            let code = self.string()?;
            let name = if self.kw(K::Language) {
                language(self)?
            } else {
                "plpgsql".into()
            };
            (code, name, pos)
        };
        Ok(Statement::Do {
            code,
            language,
            body_position: crate::ast_ddl::SourcePos(body_position),
        })
    }
    fn prepared_name(&mut self) -> Result<String> {
        let mut name = self.ident()?;
        name.truncate(name.floor_char_boundary(63));
        Ok(name)
    }

    fn prepare(&mut self) -> Result<Statement> {
        self.need(K::Prepare)?;
        if matches!(self.peek(), T::Keyword(K::Transaction))
            && !matches!(self.nth(1), T::Keyword(K::As) | T::LParen)
        {
            self.need(K::Transaction)?;
            return self
                .string()
                .map(|gid| Statement::Transaction(crate::ast::Transaction::Prepare(gid)));
        }
        let name = self.prepared_name()?;
        let types = if self.at(&T::LParen) {
            self.parens(|p| p.list(Self::type_name))?
        } else {
            vec![]
        };
        self.need(K::As)?;
        let statement = self.statement()?;
        if !matches!(
            statement,
            Statement::Query(_) | Statement::Dml(_) | Statement::Merge(_)
        ) {
            return Err(self.expected("a preparable query or data change"));
        }
        Ok(Statement::Prepare {
            name,
            types,
            statement: Box::new(statement),
        })
    }

    pub(crate) fn execute(&mut self) -> Result<Execute> {
        self.need(K::Execute)?;
        let name = self.prepared_name()?;
        let mut arg_positions = Vec::new();
        let args = if self.at(&T::LParen) {
            self.parens(|p| {
                p.list(|p| {
                    arg_positions.push(p.direct_column_start());
                    p.expr()
                })
            })?
        } else {
            vec![]
        };
        Ok(Execute {
            name,
            args,
            arg_positions,
        })
    }

    fn statement_inner(&mut self) -> Result<Statement> {
        use K::{
            Abort, Alter, Begin, Commit, Copy, Create, Delete, Drop, End, Explain, Grant, Insert,
            Listen, Notify, Release, Reset, Revoke, Rollback, Savepoint, Select, Set, Show, Start,
            Table, Truncate, Unlisten, Update, Values, With,
        };
        let with = if self.kw(With) {
            Some(self.with_clause()?)
        } else {
            None
        };
        match self.peek() {
            T::Keyword(Insert | Update | Delete) => {
                return Ok(Statement::Dml(Box::new(self.dml(with)?)));
            }
            T::Keyword(K::Merge) => return Ok(Statement::Merge(Box::new(self.merge(with)?))),
            T::Keyword(Select | Values | Table) | T::LParen => {
                return self.query_statement(with);
            }
            _ if with.is_some() => return Err(self.expected("query or data change after WITH")),
            _ => {}
        }
        if self.word("refresh") {
            self.need_word("materialized")?;
            self.need(K::View)?;
            let concurrently = self.kw(K::Concurrently);
            let name = self.name()?;
            let no_data = self.table_as_no_data()?;
            return Ok(Statement::Ddl(Box::new(
                crate::ast_ddl::Ddl::RefreshMaterializedView(name, concurrently, no_data),
            )));
        }
        if self.is_word("reassign") {
            return Ok(Statement::Ddl(Box::new(self.ddl()?)));
        }
        if self.word("declare") {
            return self
                .declare_cursor()
                .map(|c| Statement::DeclareCursor(Box::new(c)));
        }
        if self.is_word("fetch") || self.is_word("move") {
            let move_only = self.word("move");
            if !move_only {
                self.skip();
            }
            return self.fetch_cursor(move_only).map(Statement::FetchCursor);
        }
        if self.word("close") {
            return Ok(Statement::CloseCursor(if self.kw(K::All) {
                None
            } else {
                Some(self.ident()?)
            }));
        }
        match self.peek() {
            T::Keyword(K::Prepare) => self.prepare(),
            T::Keyword(K::Execute) => self.execute().map(Statement::Execute),
            T::Keyword(K::Discard) => {
                self.skip();
                if self.kw(K::All) {
                    Ok(Statement::DiscardAll)
                } else if self.kw(K::Temp) || self.kw(K::Temporary) {
                    Ok(Statement::DiscardTemp)
                } else {
                    self.need_word("sequences")?;
                    Ok(Statement::DiscardSequences)
                }
            }
            T::Keyword(K::Deallocate) => {
                self.skip();
                self.kw(K::Prepare);
                Ok(Statement::Deallocate(if self.kw(K::All) {
                    None
                } else {
                    Some(self.prepared_name()?)
                }))
            }
            T::Keyword(Create | Alter | Drop | Grant | Revoke | Truncate) => {
                let pos = self.pos;
                if let Some(statement) = self.maybe_table_as()? {
                    return Ok(statement);
                }
                self.pos = pos;
                Ok(Statement::Ddl(Box::new(self.ddl()?)))
            }
            T::Keyword(K::Cluster) => {
                self.skip();
                if matches!(self.peek(), T::Semi | T::Eof) {
                    return Ok(Statement::Ddl(Box::new(crate::ast_ddl::Ddl::Cluster(
                        None, None,
                    ))));
                }
                let mut table = self.name()?;
                // PostgreSQL also accepts CLUSTER index_name ON qualified_table.
                // Lower both spellings to the same lock, ACL and rewrite path.
                let index = if table.len() == 1 && self.kw(K::On) {
                    let index = table.pop().expect("one index name");
                    table = self.name()?;
                    Some(index)
                } else {
                    self.kw(K::Using).then(|| self.ident()).transpose()?
                };
                Ok(Statement::Ddl(Box::new(crate::ast_ddl::Ddl::Cluster(
                    Some(table),
                    index,
                ))))
            }
            T::Keyword(K::Reindex) => {
                self.skip();
                use crate::ast_ddl::{Ddl, ReindexSpec};
                let mut concurrently = false;
                let mut tablespace = None;
                let mut verbose = false;
                let mut has_opts = false;
                if self.at(&T::LParen) {
                    has_opts = true;
                    for opt in self.options()? {
                        match opt.name.to_ascii_lowercase().as_str() {
                            "tablespace" => {
                                let name = match opt.value {
                                    Some(crate::ast_expr::Expr::Name(parts))
                                        if parts.len() == 1 =>
                                    {
                                        parts[0].clone()
                                    }
                                    Some(crate::ast_expr::Expr::Literal(
                                        crate::ast_expr::Literal::Text(t),
                                    )) => t.to_string(),
                                    _ => return Err(self.expected("tablespace name")),
                                };
                                tablespace = Some(name);
                            }
                            "concurrently" => {
                                concurrently = match opt.value {
                                    None => true,
                                    Some(crate::ast_expr::Expr::Literal(
                                        crate::ast_expr::Literal::Boolean(b),
                                    )) => b,
                                    Some(crate::ast_expr::Expr::Literal(
                                        crate::ast_expr::Literal::Integer(n),
                                    )) if n == "0" || n == "1" => n == "1",
                                    _ => true,
                                };
                            }
                            "verbose" => {
                                verbose = match opt.value {
                                    None => true,
                                    Some(crate::ast_expr::Expr::Literal(
                                        crate::ast_expr::Literal::Boolean(b),
                                    )) => b,
                                    Some(crate::ast_expr::Expr::Literal(
                                        crate::ast_expr::Literal::Integer(n),
                                    )) if n == "0" || n == "1" => n == "1",
                                    _ => true,
                                };
                            }
                            _ => {
                                return Err(sylphx_pg_error::PgError::error(
                                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                                    format!("unrecognized REINDEX option \"{}\"", opt.name),
                                ));
                            }
                        }
                    }
                }
                let use_spec = tablespace.is_some() || verbose;
                let spec = if self.kw(K::Schema) {
                    concurrently |= self.kw(K::Concurrently);
                    let name = self.ident()?;
                    if use_spec {
                        Ddl::ReindexSpec(Box::new(ReindexSpec {
                            kind: "SCHEMA",
                            name: vec![name],
                            concurrently,
                            tablespace,
                            verbose,
                        }))
                    } else {
                        Ddl::ReindexSchema(name, concurrently)
                    }
                } else if self.kw(K::Index) {
                    concurrently |= self.kw(K::Concurrently);
                    let name = self.name()?;
                    if use_spec {
                        Ddl::ReindexSpec(Box::new(ReindexSpec {
                            kind: "INDEX",
                            name,
                            concurrently,
                            tablespace,
                            verbose,
                        }))
                    } else {
                        Ddl::Reindex(name, concurrently)
                    }
                } else if self.kw(K::Table) {
                    concurrently |= self.kw(K::Concurrently);
                    let name = self.name()?;
                    if use_spec {
                        Ddl::ReindexSpec(Box::new(ReindexSpec {
                            kind: "TABLE",
                            name,
                            concurrently,
                            tablespace,
                            verbose,
                        }))
                    } else {
                        Ddl::ReindexTable(name, concurrently)
                    }
                } else if self.kw(K::System) {
                    concurrently |= self.kw(K::Concurrently);
                    let name = if matches!(self.peek(), T::Semi | T::Eof) {
                        String::new()
                    } else {
                        self.ident()?
                    };
                    if concurrently {
                        return Err(sylphx_pg_error::PgError::error(
                            sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                            "cannot reindex system catalogs concurrently",
                        ));
                    }
                    Ddl::ReindexSpec(Box::new(ReindexSpec {
                        kind: "SYSTEM",
                        name: if name.is_empty() { vec![] } else { vec![name] },
                        concurrently,
                        tablespace,
                        verbose,
                    }))
                } else if self.kw(K::Database) {
                    concurrently |= self.kw(K::Concurrently);
                    let name = if matches!(self.peek(), T::Semi | T::Eof) {
                        String::new()
                    } else {
                        self.ident()?
                    };
                    Ddl::ReindexSpec(Box::new(ReindexSpec {
                        kind: "DATABASE",
                        name: if name.is_empty() { vec![] } else { vec![name] },
                        concurrently,
                        tablespace,
                        verbose,
                    }))
                } else {
                    let _ = has_opts;
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                        "only REINDEX INDEX, SCHEMA and TABLE CONCURRENTLY are supported",
                    ));
                };
                Ok(Statement::Ddl(Box::new(spec)))
            }
            T::Keyword(K::Security) => Ok(Statement::Ddl(Box::new(self.security_label()?))),
            T::Keyword(K::Comment) => Ok(Statement::Ddl(Box::new(self.comment()?))),
            T::Keyword(K::Checkpoint) => {
                self.skip();
                let options = if self.at(&T::LParen) {
                    self.options()?
                } else {
                    Vec::new()
                };
                Ok(Statement::Checkpoint(options))
            }
            T::Keyword(K::Vacuum | K::Analyze) => {
                Ok(Statement::Maintenance(Box::new(self.maintenance()?)))
            }
            T::Keyword(Copy) => Ok(Statement::Copy(Box::new(self.copy()?))),
            T::Keyword(K::Do) => self.anonymous_block(),
            T::Keyword(K::Lock) => self.lock_table(),
            T::Keyword(Explain) => Ok(Statement::Explain(Box::new(self.explain()?))),
            T::Keyword(Begin | Start | Commit | End | Rollback | Abort | Savepoint | Release) => {
                self.transaction().map(Statement::Transaction)
            }
            T::Keyword(Set)
                if matches!(self.nth(1), T::Keyword(K::Transaction))
                    || (matches!(self.nth(1), T::Keyword(K::Session))
                        && matches!(self.nth(2), T::Keyword(K::Characteristics))) =>
            {
                self.transaction().map(Statement::Transaction)
            }
            T::Keyword(Set | Reset | Show) => self.setting().map(Statement::Setting),
            T::Keyword(Listen) => {
                self.skip();
                self.notification_channel().map(Statement::Listen)
            }
            T::Keyword(Unlisten) => {
                self.skip();
                let channel = if self.eat(&T::Star) {
                    None
                } else {
                    Some(self.notification_channel()?)
                };
                Ok(Statement::Unlisten(channel))
            }
            T::Keyword(Notify) => {
                self.skip();
                let channel = self.notification_channel()?;
                let payload = if self.eat(&T::Comma) {
                    Some(self.string()?)
                } else {
                    None
                };
                Ok(Statement::Notify { channel, payload })
            }
            T::Ident {
                value,
                quoted: false,
            } if value.eq_ignore_ascii_case("repack") => {
                self.skip();
                let options = if self.at(&T::LParen) {
                    self.options()?
                } else {
                    Vec::new()
                };
                let (table, columns, using_index) = if matches!(self.peek(), T::Semi | T::Eof) {
                    (None, Vec::new(), None)
                } else if self.kw(K::Using) {
                    self.need(K::Index)?;
                    let idx = self.can_ident().then(|| self.ident()).transpose()?;
                    (None, Vec::new(), Some(idx))
                } else {
                    let table = self.name()?;
                    let columns = if self.at(&T::LParen) {
                        self.columns()?
                    } else {
                        Vec::new()
                    };
                    let using_index = if self.kw(K::Using) {
                        self.need(K::Index)?;
                        let idx = self.can_ident().then(|| self.ident()).transpose()?;
                        Some(idx)
                    } else {
                        None
                    };
                    (Some(table), columns, using_index)
                };
                Ok(Statement::Ddl(Box::new(crate::ast_ddl::Ddl::Repack(
                    Box::new(crate::ast_ddl::Repack {
                        options,
                        table,
                        columns,
                        using_index,
                    }),
                ))))
            }
            T::Ident {
                value,
                quoted: false,
            } if value.eq_ignore_ascii_case("import") => {
                self.skip();
                self.need(K::Foreign)?;
                self.need(K::Schema)?;
                let remote_schema = self.ident()?;
                if self.kw(K::Limit) {
                    self.need(K::To)?;
                    let _ = self.parens(|p| p.list(Self::ident))?;
                } else if self.kw(K::Except) {
                    let _ = self.parens(|p| p.list(Self::ident))?;
                }
                self.need(K::From)?;
                self.need_word("server")?;
                let server = self.ident()?;
                self.need(K::Into)?;
                let local_schema = self.ident()?;
                let options = if self.word("options") {
                    self.parse_generic_options(false)?
                } else {
                    Vec::new()
                };
                Ok(Statement::Ddl(Box::new(
                    crate::ast_ddl::Ddl::ImportForeignSchema {
                        remote_schema,
                        server,
                        local_schema,
                        options,
                    },
                )))
            }
            T::Ident {
                value,
                quoted: false,
            } if value.eq_ignore_ascii_case("load") => {
                self.skip();
                Ok(Statement::Load(self.string()?))
            }
            T::Ident {
                value,
                quoted: false,
            } if value.eq_ignore_ascii_case("call") => {
                self.skip();
                let position = self.position();
                let name = self.name()?;
                let crate::ast_expr::Expr::Call(call) = self.call(name, position, false)? else {
                    return Err(self.expected("procedure call"));
                };
                if call.distinct
                    || !call.order.is_empty()
                    || call.within_group
                    || call.filter.is_some()
                    || call.null_treatment.is_some()
                    || call.over.is_some()
                {
                    return Err(self.expected("procedure call without aggregate/window clauses"));
                }
                Ok(Statement::Call(call))
            }
            _ => Err(self.expected("SQL statement")),
        }
    }
}
