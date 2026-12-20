//! Query productions, adapted from the PostgreSQL query frontend.

mod function_columns;
mod grouping;
mod locking;

use crate::{
    ast::{Item, Name, Statement},
    ast_ctas::{CreateTableAs, QueryTable},
    ast_expr::{Expr, Literal},
    ast_query::*,
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn with_clause(&mut self) -> Result<With> {
        let recursive = self.kw(K::Recursive);
        let ctes = self.list(|p| {
            let pos = Some(p.position());
            let name = p.ident()?;
            let columns = p.columns()?;
            p.need(K::As)?;
            let materialized = if p.kw(K::Not) {
                p.need(K::Materialized)?;
                Some(false)
            } else if p.kw(K::Materialized) {
                Some(true)
            } else {
                None
            };
            let prev_offset_pos = p.last_offset_pos.take();
            let statement = p.parens(Self::statement)?;
            let offset_pos = p.last_offset_pos;
            p.last_offset_pos = prev_offset_pos;
            if !matches!(
                statement,
                Statement::Query(_) | Statement::Dml(_) | Statement::Merge(_)
            ) {
                return Err(p.expected("query or data change in CTE"));
            }
            let search_pos = Some(p.position());
            let search = if p.kw(K::Search) {
                let depth_first = if p.kw(K::Depth) {
                    true
                } else if p.kw(K::Breadth) {
                    false
                } else {
                    return Err(p.expected("BREADTH or DEPTH"));
                };
                p.need(K::First)?;
                p.need(K::By)?;
                let by = p.list(Parser::ident)?;
                p.need(K::Set)?;
                let set = p.ident()?;
                Some(CteSearch {
                    pos: search_pos,
                    depth_first,
                    by,
                    set,
                })
            } else {
                None
            };
            let cycle_pos = Some(p.position());
            let cycle = if p.kw(K::Cycle) {
                let columns = p.list(Parser::ident)?;
                p.need(K::Set)?;
                let set = p.ident()?;
                let mut default_pos = None;
                let mark = if p.kw(K::To) {
                    let val = p.aexpr_const()?;
                    p.need(K::Default)?;
                    default_pos = Some(p.position());
                    let default = p.aexpr_const()?;
                    Some((val, default))
                } else {
                    None
                };
                p.need(K::Using)?;
                let using = p.ident()?;
                Some(CteCycle {
                    pos: cycle_pos,
                    columns,
                    set,
                    mark,
                    default_pos,
                    using,
                })
            } else {
                None
            };
            Ok(Cte {
                name,
                pos,
                offset_pos,
                columns,
                materialized,
                statement,
                search,
                cycle,
            })
        })?;
        Ok(With { recursive, ctes })
    }
    pub(crate) fn query_starts_at(&self, offset: usize) -> bool {
        // VALUES is also a legal column or relation name. A VALUES query
        // must start with a parenthesized row, unlike a bare identifier.
        match self.nth(offset) {
            T::Keyword(K::Select | K::With | K::Table) => true,
            T::Keyword(K::Values) => self.nth(offset + 1) == &T::LParen,
            _ => false,
        }
    }
    pub(crate) fn query(&mut self) -> Result<Query> {
        self.nested(|p| {
            let with = if p.kw(K::With) {
                Some(p.with_clause()?)
            } else {
                None
            };
            p.query_body(with)
        })
    }
    pub(crate) fn query_body(&mut self, with: Option<With>) -> Result<Query> {
        self.query_body_with_into(with, None)
    }
    pub(crate) fn query_statement(&mut self, with: Option<With>) -> Result<Statement> {
        let mut into = None;
        let query = self.query_body_with_into(with, Some(&mut into))?;
        Ok(if let Some(table) = into {
            Statement::CreateTableAs(Box::new(CreateTableAs {
                table,
                query,
                select_into: true,
                if_not_exists: false,
                no_data: false,
            }))
        } else {
            Statement::Query(Box::new(query))
        })
    }
    fn query_body_with_into(
        &mut self,
        with: Option<With>,
        into: Option<&mut Option<QueryTable>>,
    ) -> Result<Query> {
        let body = self.set_expr(0, into)?;
        self.query_tail(with, body)
    }
    fn query_tail(&mut self, with: Option<With>, body: SetExpr) -> Result<Query> {
        // Merge SELECT options across parentheses, never across set operands.
        let mut query = Query::from_body(body);
        if with.is_some()
            || matches!(
                self.peek(),
                T::Keyword(K::Order | K::Limit | K::Offset | K::Fetch | K::For)
            )
        {
            while let SetExpr::Nested(inner) = query.body {
                query = *inner;
            }
        }
        if with.is_some() {
            if query.with.is_some() {
                return Err(self.error_at_offset(
                    self.offset(),
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    "multiple WITH clauses not allowed",
                ));
            }
            query.with = with;
        }
        if self.is_kw(K::Order) {
            if !query.order.is_empty() {
                return Err(self.error_at_offset(
                    self.offset(),
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    "multiple ORDER BY clauses not allowed",
                ));
            }
            query.order = self.order_by_with(true)?;
        }
        // A locking group may precede or follow the entire LIMIT/OFFSET pair.
        let locks_first = self.locking_clause(&mut query.locks)?;
        let mut with_ties_offset =
            matches!(query.limit, Some(Limit::WithTies(_))).then(|| self.offset());
        loop {
            if query.limit.is_none() && self.kw(K::Limit) {
                query.limit = Some(if self.kw(K::All) {
                    Limit::All
                } else {
                    Limit::Count(self.expr()?)
                });
            } else if query.limit.is_none() && self.kw(K::Fetch) {
                if !(self.kw(K::First) || self.kw(K::Next)) {
                    return Err(self.expected("FIRST or NEXT"));
                }
                let count = if self.is_kw(K::Row) || self.is_kw(K::Rows) {
                    Expr::Literal(Literal::Integer("1".into()))
                } else {
                    self.expr()?
                };
                if !(self.kw(K::Row) || self.kw(K::Rows)) {
                    return Err(self.expected("ROW or ROWS"));
                }
                let with_pos = self.offset();
                let with_ties = if self.kw(K::Only) {
                    false
                } else if self.kw(K::With) {
                    self.need(K::Ties)?;
                    true
                } else {
                    return Err(self.expected("ONLY or WITH TIES"));
                };
                query.limit = Some(if with_ties {
                    if query.order.is_empty() {
                        return Err(self.error_at_offset(
                            with_pos,
                            sylphx_pg_error::SqlState::SYNTAX_ERROR,
                            "WITH TIES cannot be specified without ORDER BY clause",
                        ));
                    }
                    with_ties_offset = Some(with_pos);
                    Limit::WithTies(count)
                } else {
                    Limit::Count(count)
                });
            } else if query.offset.is_none() && self.kw(K::Offset) {
                self.last_offset_pos = Some(self.position());
                query.offset = Some(self.expr()?);
                if !self.kw(K::Row) {
                    self.kw(K::Rows);
                }
            } else {
                break;
            }
        }
        if !locks_first {
            self.locking_clause(&mut query.locks)?;
        }
        if let Some(with_pos) = with_ties_offset
            && query
                .locks
                .iter()
                .any(|lock| lock.wait == Some("SKIP LOCKED"))
        {
            return Err(self.error_at_position_only(
                with_pos,
                sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                "SKIP LOCKED and WITH TIES options cannot be used together",
            ));
        }
        Ok(query)
    }
    fn set_expr(&mut self, min: u8, into: Option<&mut Option<QueryTable>>) -> Result<SetExpr> {
        let left = if self.kw(K::Select) {
            SetExpr::Select(Box::new(self.select(into)?))
        } else if self.kw(K::Values) {
            SetExpr::Values(self.list(|p| p.parens(|p| p.list(Self::expr)))?)
        } else if self.kw(K::Table) {
            SetExpr::Table(self.table_name()?)
        } else if self.at(&T::LParen) {
            SetExpr::Nested(Box::new(self.parens(Self::query)?))
        } else {
            return Err(self.expected("SELECT, VALUES or TABLE"));
        };
        self.set_tail(left, min)
    }
    fn set_tail(&mut self, mut left: SetExpr, min: u8) -> Result<SetExpr> {
        let mut chain = 0;
        loop {
            let (op, bp) = match self.peek() {
                T::Keyword(K::Union) => (SetOperator::Union, 1),
                T::Keyword(K::Except) => (SetOperator::Except, 1),
                T::Keyword(K::Intersect) => (SetOperator::Intersect, 2),
                _ => break,
            };
            if bp <= min {
                break;
            }
            chain += 1;
            self.check_depth(chain)?;
            self.skip();
            let all = self.kw(K::All);
            if !all {
                self.kw(K::Distinct);
            }
            let right = self.nested(|p| p.set_expr(bp, None))?;
            left = SetExpr::Op(Box::new(left), op, all, Box::new(right));
        }
        Ok(left)
    }
    fn select(&mut self, into: Option<&mut Option<QueryTable>>) -> Result<Select> {
        let distinct = if self.kw(K::Distinct) {
            Some(if self.kw(K::On) {
                SelectKeys::parsed(self.parens(|p| {
                    p.list(|p| {
                        let position = p.direct_column_start();
                        Ok((p.expr()?, position))
                    })
                })?)
            } else {
                SelectKeys::default()
            })
        } else {
            self.kw(K::All);
            None
        };
        let items = if distinct.is_none()
            && matches!(
                self.peek(),
                T::Eof
                    | T::Semi
                    | T::RParen
                    | T::Keyword(
                        K::Into
                            | K::From
                            | K::Where
                            | K::Group
                            | K::Having
                            | K::Window
                            | K::Union
                            | K::Intersect
                            | K::Except
                            | K::Order
                            | K::Limit
                            | K::Offset
                            | K::For
                            | K::Returning
                            | K::On
                    )
            ) {
            SelectItems::parsed(vec![])
        } else {
            SelectItems::parsed(self.list(|p| {
                let position = p.direct_column_start();
                Ok((p.item()?, position))
            })?)
        };
        if let Some(into) = into {
            if self.kw(K::Into) {
                *into = Some(self.select_into_target()?);
            }
        } else if self.kw(K::Into) {
            let pos = self.position();
            let _ = self.select_into_target()?;
            return Err(sylphx_pg_error::PgError::error(
                sylphx_pg_error::SqlState::SYNTAX_ERROR,
                "SELECT ... INTO is not allowed here",
            )
            .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                position: Some(pos),
                ..Default::default()
            }));
        }
        let from = self.relations_after(K::From)?;
        let filter = self.predicate(K::Where)?;
        let group = self.group_by()?;
        let having = self.predicate(K::Having)?;
        let windows = if self.kw(K::Window) {
            self.list(|p| {
                let name = p.ident()?;
                p.need(K::As)?;
                let wpos = p.position();
                let mut w = p.parens(Self::window)?;
                w.position = Some(wpos);
                Ok((name, w))
            })?
        } else {
            vec![]
        };
        Ok(Select {
            distinct,
            items,
            from,
            filter,
            group,
            having,
            windows,
        })
    }
    pub(crate) fn item(&mut self) -> Result<Item> {
        let expr = self.expr()?;
        let alias = if self.kw(K::As) {
            Some(self.label()?)
        } else {
            self.implicit_alias()?
        };
        Ok(Item { expr, alias })
    }
    pub(crate) fn implicit_alias(&mut self) -> Result<Option<String>> {
        if self.can_ident()
            && !matches!(self.peek(), T::Keyword(k) if k.stops_implicit_alias())
            && !(self.is_word("format") && self.nth_word(1, "json"))
            && ![
                "set",
                "where",
                "returning",
                "partition",
                "tablespace",
                "tablesample",
                "using",
                "on",
                "with",
                "union",
                "intersect",
                "except",
                "limit",
                "offset",
            ]
            .iter()
            .any(|s| self.is_word(s))
        {
            Ok(Some(self.ident()?))
        } else {
            Ok(None)
        }
    }
    pub(crate) fn relations_after(&mut self, keyword: K) -> Result<Vec<TableRef>> {
        if self.kw(keyword) {
            self.list(Self::table_ref)
        } else {
            Ok(vec![])
        }
    }
    pub(crate) fn table_ref(&mut self) -> Result<TableRef> {
        let first = self.factor()?;
        let mut joins = Vec::new();
        while self.is_join_start() {
            joins.push(self.parse_one_join()?);
        }
        Ok(TableRef { first, joins })
    }
    fn is_join_start(&self) -> bool {
        matches!(
            self.peek(),
            T::Keyword(K::Join | K::Natural | K::Inner | K::Left | K::Right | K::Full | K::Cross)
        )
    }
    fn parse_one_join(&mut self) -> Result<Join> {
        let natural = self.kw(K::Natural);
        let kind = if self.kw(K::Left) {
            "LEFT"
        } else if self.kw(K::Right) {
            "RIGHT"
        } else if self.kw(K::Full) {
            "FULL"
        } else if self.kw(K::Cross) {
            "CROSS"
        } else {
            self.kw(K::Inner);
            "INNER"
        };
        if matches!(kind, "LEFT" | "RIGHT" | "FULL") {
            self.kw(K::Outer);
        }
        self.need(K::Join)?;
        let mut right = self.factor()?;
        // PostgreSQL joined_table allows right-nested qualified joins without
        // parentheses: `A LEFT JOIN B INNER JOIN C ON c1 ON c2`.
        if !natural && kind != "CROSS" && self.is_join_start() {
            let mut inner_joins = Vec::new();
            while self.is_join_start() {
                inner_joins.push(self.nested(Self::parse_one_join)?);
            }
            right = Factor {
                source: Relation::Group(Box::new(TableRef {
                    first: right,
                    joins: inner_joins,
                })),
                alias: None,
                columns: Vec::new(),
                lateral: false,
                tablesample: None,
            };
        }
        let condition = if natural && kind != "CROSS" {
            JoinCondition::Natural
        } else if !natural && kind == "CROSS" {
            JoinCondition::None
        } else if !natural && self.kw(K::On) {
            JoinCondition::On(self.expr()?)
        } else if !natural && self.kw(K::Using) {
            JoinCondition::Using(self.parens(|p| p.list(Self::ident))?)
        } else {
            return Err(self.expected("JOIN qualification"));
        };
        let using_alias = if matches!(condition, JoinCondition::Using(_)) && self.kw(K::As) {
            Some(self.ident()?)
        } else {
            None
        };
        Ok(Join {
            kind,
            right,
            condition,
            using_alias,
        })
    }
    pub(crate) fn table_name(&mut self) -> Result<TableName> {
        let position = self.position();
        Ok(TableName::located(self.name()?, position))
    }

    fn factor(&mut self) -> Result<Factor> {
        self.nested(Self::factor_inner)
    }
    fn parenthesized_relation(&mut self) -> Result<Relation> {
        if self.query_starts_at(0) {
            return Ok(Relation::Query(Box::new(self.query()?)));
        }
        let table = self.table_ref()?;
        // An unadorned parenthesized query can be the left term of a query
        // at this level. An alias, LATERAL or a join instead makes it a
        // table reference. Parse the shared prefix only once.
        if table.joins.is_empty()
            && table.first.alias.is_none()
            && !table.first.lateral
            && let Relation::Query(query) = table.first.source
        {
            let query = self.nested(|p| {
                let body = p.set_tail(SetExpr::Nested(query), 0)?;
                p.query_tail(None, body)
            })?;
            return Ok(Relation::Query(Box::new(query)));
        }
        Ok(Relation::Group(Box::new(table)))
    }
    fn factor_inner(&mut self) -> Result<Factor> {
        let lateral = self.kw(K::Lateral);
        let rows_from = self.is_kw(K::Rows) && self.nth(1) == &T::Keyword(K::From);
        let source = if rows_from {
            self.skip();
            self.skip();
            let functions = self.parens(|p| p.list(Self::rows_from_function))?;
            let ordinality = if self.kw(K::With) {
                self.need(K::Ordinality)?;
                true
            } else {
                false
            };
            Relation::RowsFrom {
                functions,
                ordinality,
            }
        } else if let Some(function) = self.special_from_function()? {
            self.function_relation(function)?
        } else if self.is_word("xmltable") && self.nth(1) == &T::LParen {
            self.need_word("xmltable")?;
            Relation::XmlTable(Box::new(self.parens(Self::xml_table)?))
        } else if self.is_kw(K::JsonTable) && self.nth(1) == &T::LParen {
            self.skip();
            Relation::JsonTable(Box::new(self.json_table()?))
        } else if self.at(&T::LParen) {
            self.parens(Self::parenthesized_relation)?
        } else {
            let only = self.kw(K::Only);
            if only && self.at(&T::LParen) {
                Relation::Table(self.parens(Self::table_name)?, true)
            } else {
                let position = self.position();
                let overlay_syntax = self.overlay_keyword();
                let name = self.name()?;
                if !only && self.at(&T::LParen) {
                    let function = self.call_in_from(name, position, overlay_syntax)?;
                    self.function_relation(function)?
                } else {
                    // A trailing * explicitly selects the default inheritance scan.
                    if !only {
                        self.eat(&T::Star);
                    }
                    Relation::Table(TableName::located(name, position), only)
                }
            }
        };
        if lateral
            && !matches!(
                source,
                Relation::Query(_)
                    | Relation::Function(_)
                    | Relation::RowsFrom { .. }
                    | Relation::JsonTable(_)
                    | Relation::XmlTable(_)
            )
        {
            return Err(self.expected("query or function after LATERAL"));
        }
        let had_as = self.kw(K::As);
        let alias = if had_as {
            if self.at(&T::LParen) {
                None
            } else {
                Some(self.ident()?)
            }
        } else if matches!(self.peek(), T::Keyword(K::Over | K::Filter | K::Within)) {
            // PG `alias_clause` accepts `ColId` (including `UNRESERVED_KEYWORD`
            // `OVER`), whereas `BareColLabel` in target lists does not.
            Some(self.ident()?)
        } else {
            self.implicit_alias()?
        };
        let (source, columns) = if (alias.is_some() || had_as) && self.at(&T::LParen) {
            self.factor_columns(source, alias.is_some(), rows_from)?
        } else {
            (source, vec![])
        };
        let tablesample = if matches!(source, Relation::Table(..)) && self.word("tablesample") {
            let method_pos = self.position();
            let method = self.name()?;
            let args = self.parens(|p| {
                if p.at(&T::RParen) {
                    Ok(Vec::new())
                } else {
                    p.list(Self::expr)
                }
            })?;
            let repeatable = if self.word("repeatable") {
                Some(Box::new(self.parens(Self::expr)?))
            } else {
                None
            };
            Some(crate::ast_query::TableSample {
                method: TableName::located(method, method_pos),
                args,
                repeatable,
            })
        } else {
            None
        };
        Ok(Factor {
            source,
            alias,
            columns,
            lateral,
            tablesample,
        })
    }

    fn json_table(&mut self) -> Result<JsonTable> {
        self.parens(|p| {
            let context_item = p.expr()?;
            p.json_path_format()?;
            p.require(&T::Comma, "','")?;
            let path_pos = p.position();
            let path = p.expr()?;
            if !matches!(path, Expr::Literal(crate::ast_expr::Literal::Text(_))) {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                    "only string constants are supported in JSON_TABLE path specification",
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(path_pos),
                    ..Default::default()
                }));
            }
            let mut seen = std::collections::HashSet::new();
            let path_name = if p.kw(K::As) {
                let name = p.ident()?;
                seen.insert(name.clone());
                Some(name)
            } else {
                None
            };
            let passing = p.json_passing()?;
            p.need(K::Columns)?;
            let mut has_ord = false;
            let columns = p.parens(|p| p.list(|p| p.json_table_column(&mut seen, &mut has_ord)))?;
            let clauses = p.json_behavior_clauses_spanned(false)?;
            let error_on_error = match clauses.on_error {
                crate::ast_expr::JsonBehavior::DefaultBehavior
                | crate::ast_expr::JsonBehavior::EmptyArray => false,
                crate::ast_expr::JsonBehavior::Error => true,
                _ => {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::SYNTAX_ERROR,
                        "invalid ON ERROR behavior",
                    )
                    .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                        position: clauses.on_error_pos,
                        detail: Some(
                            "Only EMPTY [ ARRAY ] or ERROR is allowed in the top-level ON ERROR clause."
                                .into(),
                        ),
                        ..Default::default()
                    }));
                }
            };
            Ok(JsonTable {
                context_item,
                path,
                path_name,
                passing,
                columns,
                error_on_error,
            })
        })
    }

    fn json_table_column(
        &mut self,
        seen: &mut std::collections::HashSet<String>,
        has_ordinality: &mut bool,
    ) -> Result<JsonTableColumn> {
        if self.kw(K::Nested) {
            self.kw(K::Path);
            let path = self.string()?;
            let path_name = if self.kw(K::As) {
                let pos = self.position();
                let name = self.ident()?;
                if !seen.insert(name.clone()) {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::DUPLICATE_COLUMN,
                        format!("duplicate JSON_TABLE column or path name: {name}"),
                    )
                    .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                        position: Some(pos),
                        ..Default::default()
                    }));
                }
                Some(name)
            } else {
                None
            };
            self.need(K::Columns)?;
            let mut nested_ord = false;
            let columns =
                self.parens(|p| p.list(|p| p.json_table_column(seen, &mut nested_ord)))?;
            return Ok(JsonTableColumn::Nested {
                path,
                path_name,
                columns,
            });
        }
        let name_pos = self.position();
        let name = self.ident()?;
        if !seen.insert(name.clone()) {
            return Err(sylphx_pg_error::PgError::error(
                sylphx_pg_error::SqlState::DUPLICATE_COLUMN,
                format!("duplicate JSON_TABLE column or path name: {name}"),
            )
            .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                position: Some(name_pos),
                ..Default::default()
            }));
        }
        if self.kw(K::For) {
            self.need(K::Ordinality)?;
            if *has_ordinality {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    "only one FOR ORDINALITY column is allowed",
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(name_pos),
                    ..Default::default()
                }));
            }
            *has_ordinality = true;
            return Ok(JsonTableColumn::Ordinality(name));
        }
        let ty = self.type_name()?;
        let exists = self.kw(K::Exists);
        let format_json = !exists && self.json_path_format()?.is_some();
        let path = if self.kw(K::Path) {
            Some(self.string()?)
        } else {
            None
        };
        let (wrapper, quotes, explicit_format) = if !exists {
            let saw_wrapper = matches!(self.peek(), T::Keyword(K::With | K::Without));
            let w = self.json_wrapper()?;
            let saw_quotes = matches!(self.peek(), T::Keyword(K::Keep | K::Omit));
            let q = self.json_quotes()?;
            if w != crate::ast_expr::JsonWrapper::Without && q == crate::ast_expr::JsonQuotes::Omit
            {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    "SQL/JSON QUOTES behavior must not be specified when WITH WRAPPER is used",
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(name_pos),
                    ..Default::default()
                }));
            }
            (w, q, saw_wrapper || saw_quotes)
        } else {
            (
                crate::ast_expr::JsonWrapper::Without,
                crate::ast_expr::JsonQuotes::Keep,
                false,
            )
        };
        let clauses = self.json_behavior_clauses_spanned(!exists)?;
        let is_formatted = format_json
            || explicit_format
            || !ty.array.is_empty()
            || matches!(ty.name.last().map(String::as_str), Some("json" | "jsonb"));
        let validate_col_behavior = |behavior: &crate::ast_expr::JsonBehavior,
                                     pos: Option<std::num::NonZeroU32>,
                                     clause: &str|
         -> Result<()> {
            use crate::ast_expr::JsonBehavior as B;
            if matches!(behavior, B::DefaultBehavior) {
                return Ok(());
            }
            let (ok, detail) = if exists {
                (
                    matches!(behavior, B::Error | B::True | B::False | B::Unknown),
                    format!(
                        "Only ERROR, TRUE, FALSE, or UNKNOWN is allowed in {clause} for EXISTS columns."
                    ),
                )
            } else if is_formatted {
                (
                    matches!(
                        behavior,
                        B::Error | B::Null | B::EmptyArray | B::EmptyObject | B::Default(_)
                    ),
                    format!(
                        "Only ERROR, NULL, EMPTY ARRAY, EMPTY OBJECT, or DEFAULT expression is allowed in {clause} for formatted columns."
                    ),
                )
            } else {
                (
                    matches!(behavior, B::Error | B::Null | B::Default(_)),
                    format!(
                        "Only ERROR, NULL, or DEFAULT expression is allowed in {clause} for scalar columns."
                    ),
                )
            };
            if !ok {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    format!("invalid {clause} behavior for column \"{name}\""),
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: pos,
                    detail: Some(detail),
                    ..Default::default()
                }));
            }
            Ok(())
        };
        validate_col_behavior(&clauses.on_empty, clauses.on_empty_pos, "ON EMPTY")?;
        validate_col_behavior(&clauses.on_error, clauses.on_error_pos, "ON ERROR")?;
        Ok(JsonTableColumn::Regular {
            name,
            ty,
            exists,
            format_json,
            explicit_format,
            path,
            wrapper,
            quotes,
            on_empty: clauses.on_empty,
            on_error: clauses.on_error,
        })
    }
    fn function_relation(&mut self, function: Expr) -> Result<Relation> {
        Ok(if self.kw(K::With) {
            self.need(K::Ordinality)?;
            Relation::RowsFrom {
                functions: vec![RowsFromFunction {
                    function,
                    columns: vec![],
                    columns_position: None,
                }],
                ordinality: true,
            }
        } else {
            Relation::Function(function)
        })
    }
    // Both LATERAL func_table and each ROWS FROM item use func_expr_windowless.
    fn special_from_function(&mut self) -> Result<Option<Expr>> {
        if (self.is_kw(K::Cast) && self.nth(1) == &T::LParen)
            || (self.is_kw(K::Collation)
                && self.nth(1) == &T::Keyword(K::For)
                && self.nth(2) == &T::LParen)
            || matches!(self.peek(), T::Keyword(k) if k.is_special_value())
        {
            self.prefix(false).map(Some)
        } else if self.is_special_call() && self.nth(1) == &T::LParen {
            self.named_expr(false).map(Some)
        } else {
            self.xml_constructor()
        }
    }
    fn rows_from_function(&mut self) -> Result<RowsFromFunction> {
        let function = if let Some(expr) = self.special_from_function()? {
            expr
        } else {
            let position = self.position();
            let overlay_syntax = self.overlay_keyword();
            let name = self.name()?;
            self.call_in_from(name, position, overlay_syntax)?
        };
        let (columns, columns_position) = if self.kw(K::As) {
            let mut first_pos = None;
            let cols = self.parens(|p| {
                first_pos = Some(p.position());
                p.list(|p| Ok((p.ident()?, p.type_name()?)))
            })?;
            (cols, first_pos)
        } else {
            (Vec::new(), None)
        };
        Ok(RowsFromFunction {
            function,
            columns,
            columns_position,
        })
    }
    pub(crate) fn order_by(&mut self) -> Result<Vec<Order>> {
        self.order_by_with(true)
    }
    /// ORDER BY list; `using` admits PostgreSQL's `sortby: a_expr USING qual_all_Op`.
    fn order_by_with(&mut self, using: bool) -> Result<Vec<Order>> {
        if self.kw(K::Order) {
            self.need(K::By)?;
            self.list(|p| p.sort_item(using))
        } else {
            Ok(vec![])
        }
    }
    pub(crate) fn index_key(
        &mut self,
    ) -> Result<(Order, Option<Name>, Vec<crate::ast_ddl::RelOption>)> {
        let parenthesized = self.at(&T::LParen);
        let position = self.direct_column_start();
        let expr = self.expr()?;
        let position = if parenthesized && matches!(expr, Expr::Collate(..)) {
            None
        } else {
            position
        };
        let (opclass, opclass_options) = if !self.is_kw(K::Asc)
            && !self.is_kw(K::Desc)
            && !self.is_kw(K::Nulls)
            && self.can_ident()
        {
            let name = self.name()?;
            let options = if self.at(&T::LParen) {
                self.parens(|p| p.list(Self::reloption))?
            } else {
                Vec::new()
            };
            (Some(name), options)
        } else {
            (None, Vec::new())
        };
        Ok((
            self.finish_order(false, position, expr)?,
            opclass,
            opclass_options,
        ))
    }
    fn sort_item(&mut self, using: bool) -> Result<Order> {
        let parenthesized = self.at(&T::LParen);
        let start_pos = Some(self.position());
        let position = self.direct_column_start();
        let expr = self.expr()?;
        let position = if matches!(expr, Expr::Subquery(..)) {
            start_pos
        } else if parenthesized && matches!(expr, Expr::Collate(..)) {
            None
        } else {
            position
        };
        self.finish_order(using, position, expr)
    }
    fn finish_order(
        &mut self,
        using: bool,
        position: Option<std::num::NonZeroU32>,
        expr: Expr,
    ) -> Result<Order> {
        let mut operator = None;
        let descending = if using && self.kw(K::Using) {
            let op = if self.is_kw(K::Operator) {
                self.explicit_operator()?
            } else {
                let symbol = crate::parser_expr::symbolic_operator(self.peek())
                    .ok_or_else(|| self.expected("operator"))?
                    .to_owned();
                self.bare_operator(symbol)
            };
            // Only btree `<` and `>` order rows; they are ASC and DESC, as in ruleutils.
            match (op.symbol.as_str(), op.schema.as_deref()) {
                ("<", None | Some("pg_catalog")) => None,
                (">", None | Some("pg_catalog")) => Some(true),
                _ => {
                    operator = Some(Box::new(op));
                    None
                }
            }
        } else if self.kw(K::Asc) {
            Some(false)
        } else if self.kw(K::Desc) {
            Some(true)
        } else {
            None
        };
        let nulls_first = if self.kw(K::Nulls) {
            Some(if self.kw(K::First) {
                true
            } else {
                self.need(K::Last)?;
                false
            })
        } else {
            None
        };
        Ok(Order {
            expr,
            position,
            descending,
            nulls_first,
            using: operator,
        })
    }
}
