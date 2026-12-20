//! Primary expressions and function calls.

use crate::{
    ast::Name,
    ast_expr::*,
    parser::{Parser, Result},
    parser_expr::{CUSTOM, unary_precedence},
    token::{Keyword as K, TokenKind as T},
};

impl K {
    pub(crate) fn is_special_value(self) -> bool {
        matches!(
            self,
            K::CurrentDate
                | K::CurrentTime
                | K::CurrentTimestamp
                | K::Localtime
                | K::Localtimestamp
                | K::CurrentUser
                | K::SessionUser
                | K::SystemUser
                | K::CurrentSchema
                | K::CurrentRole
                | K::CurrentCatalog
                | K::User,
        )
    }
}

impl Parser<'_> {
    #[inline(never)]
    pub(crate) fn prefix(&mut self, restricted: bool) -> Result<Expr> {
        if self.is_word("normalize") && self.nth(1) == &T::LParen {
            return self.normalize_call();
        }
        match self.peek() {
            T::Keyword(K::Not) if !restricted => return self.unary("NOT", restricted),
            T::Plus => return self.unary("+", restricted),
            T::Minus => return self.unary("-", restricted),
            T::Op(_) | T::Keyword(K::Operator) => {
                let op = if let T::Op(symbol) = self.peek() {
                    self.bare_operator(symbol.clone())
                } else {
                    self.explicit_operator()?
                };
                return Ok(Expr::CustomOperator(
                    None,
                    Box::new(op),
                    Box::new(self.bp(CUSTOM, restricted)?),
                ));
            }
            T::Star => {
                self.skip();
                return Ok(Expr::Star(vec![]));
            }
            T::Keyword(K::Default) => {
                self.skip();
                return Ok(Expr::Default);
            }
            T::Keyword(K::Case) => {
                self.skip();
                return self.case();
            }
            T::Keyword(K::Cast) => {
                let cast_position = Some(self.position());
                self.skip();
                return self.parens(|p| {
                    let e = Box::new(p.expr()?);
                    p.need(K::As)?;
                    let mut ty = p.type_name()?;
                    ty.cast_position = cast_position;
                    Ok(Expr::Cast(e, Box::new(ty)))
                });
            }
            T::Keyword(K::Collation)
                if self.nth(1) == &T::Keyword(K::For) && self.nth(2) == &T::LParen =>
            {
                let position = self.position();
                self.skip();
                self.skip();
                return self.parens(|p| {
                    Ok(Call::sql_syntax(
                        "pg_collation_for",
                        vec![p.expr()?],
                        position,
                    ))
                });
            }
            T::Keyword(k @ (K::Substring | K::Position | K::Trim)) if self.nth(1) == &T::LParen => {
                return self.string_function(*k);
            }
            T::Keyword(K::Extract) if self.nth(1) == &T::LParen => {
                let position = self.position();
                self.skip();
                return self.parens(|p| {
                    let field = match p.peek() {
                        T::StringLit(_) => p.string()?,
                        T::Ident { .. } => p.ident()?,
                        T::Keyword(k)
                            if matches!(
                                k.as_str(),
                                "year" | "month" | "day" | "hour" | "minute" | "second"
                            ) =>
                        {
                            p.ident()?
                        }
                        _ => return Err(p.expected("EXTRACT field")),
                    };
                    p.need(K::From)?;
                    Ok(Call::sql_syntax(
                        "extract",
                        vec![Expr::Literal(Literal::Text(field.into())), p.expr()?],
                        position,
                    ))
                });
            }
            T::Keyword(K::JsonTable) if self.nth(1) == &T::LParen => {
                self.skip();
                return Err(self.expected("expression"));
            }
            T::Keyword(k @ (K::JsonExists | K::JsonValue | K::JsonQuery))
                if self.nth(1) == &T::LParen =>
            {
                let position = self.position();
                let kind = match *k {
                    K::JsonExists => JsonSqlKind::Exists,
                    K::JsonValue => JsonSqlKind::Value,
                    _ => JsonSqlKind::Query,
                };
                self.skip();
                return self.json_sql(kind, position);
            }
            T::Keyword(K::JsonObject) if self.nth(1) == &T::LParen => {
                let position = self.position();
                self.skip();
                return self.json_object(position);
            }
            T::Keyword(K::JsonArray) if self.nth(1) == &T::LParen => {
                let position = self.position();
                self.skip();
                return self.json_array(position);
            }
            T::Keyword(K::Json) if self.nth(1) == &T::LParen => {
                let position = self.position();
                self.skip();
                return self.json_ctor(position);
            }
            T::Keyword(K::JsonScalar) if self.nth(1) == &T::LParen => {
                let position = self.position();
                self.skip();
                return self.json_scalar(position);
            }
            T::Keyword(K::JsonSerialize) if self.nth(1) == &T::LParen => {
                let position = self.position();
                self.skip();
                return self.json_serialize(position);
            }
            T::Ident { .. }
                if (self.is_word("json_arrayagg") || self.is_word("json_objectagg"))
                    && self.nth(1) == &T::LParen =>
            {
                let position = self.position();
                let is_obj = self.is_word("json_objectagg");
                self.skip();
                return if is_obj {
                    self.json_objectagg(position)
                } else {
                    self.json_arrayagg(position)
                };
            }
            T::Keyword(K::Exists) => {
                self.skip();
                return Ok(Expr::Exists(Box::new(self.parens(Self::query)?)));
            }
            T::Keyword(K::Array) => {
                let position = self.position();
                self.skip();
                if self.at(&T::LParen) {
                    return Ok(Expr::ArraySubquery(
                        Box::new(self.parens(Self::query)?),
                        position,
                    ));
                }
                return self.array();
            }
            T::Keyword(K::Row) if self.nth(1) == &T::LParen => {
                self.skip();
                return self
                    .parens(|p| p.maybe_expr_list(&T::RParen))
                    .map(Expr::Row);
            }
            T::LParen => {
                let position = self.position();
                return self.parens(|p| {
                    if p.query_starts_at(0) {
                        return Ok(Expr::Subquery(Sublink {
                            query: Box::new(p.query()?),
                            position,
                        }));
                    }
                    let first = p.expr()?;
                    if p.eat(&T::Comma) {
                        let mut row = vec![first];
                        row.extend(p.list(Self::expr)?);
                        Ok(Expr::Row(row))
                    } else {
                        Ok(first)
                    }
                });
            }
            T::Param(n) => {
                let n = *n;
                self.skip();
                return Ok(Expr::Parameter(n));
            }
            T::Keyword(k) if k.is_special_value() => {
                let k = *k;
                self.skip();
                let precision = if matches!(
                    k,
                    K::CurrentTime | K::CurrentTimestamp | K::Localtime | K::Localtimestamp
                ) && self.at(&T::LParen)
                {
                    Some(self.parens(|p| match p.peek() {
                        T::IntLit(n) if n.parse::<i32>().is_ok() => {
                            let n = n.clone();
                            p.skip();
                            Ok(n)
                        }
                        _ => Err(p.expected("time precision")),
                    })?)
                } else {
                    None
                };
                if k == K::CurrentSchema && self.at(&T::LParen) {
                    self.parens(|_| Ok(()))?;
                }
                return Ok(Expr::Special(k, precision));
            }
            _ => {}
        }
        if let Some(value) = self.plain_literal()? {
            return Ok(Expr::Literal(value));
        }
        self.named_expr(true)
    }

    fn plain_literal(&mut self) -> Result<Option<Literal>> {
        let value = match self.peek() {
            T::Keyword(K::Null) => Literal::Null,
            T::Keyword(K::True | K::False) => Literal::Boolean(self.is_kw(K::True)),
            T::IntLit(n) => Literal::Integer(n.clone()),
            T::FloatLit(n) => Literal::Numeric(n.clone()),
            T::StringLit(_) => return Ok(Some(Literal::Text(self.text_literal()?))),
            T::BitStringLit(s) => Literal::Bits(s.clone()),
            T::HexStringLit(s) => Literal::Hex(s.clone()),
            _ => return Ok(None),
        };
        self.skip();
        Ok(Some(value))
    }

    // PostgreSQL's AexprConst includes prefix type literals, but not casts,
    // parenthesized expressions or even unary signs.
    pub(crate) fn aexpr_const(&mut self) -> Result<Expr> {
        if let Some(value) = self.plain_literal()? {
            return Ok(Expr::Literal(value));
        }
        self.typed_literal()?
            .ok_or_else(|| self.expected("constant"))
    }
    fn unary(&mut self, op: &'static str, restricted: bool) -> Result<Expr> {
        self.skip();
        Ok(Expr::Unary(
            op,
            Box::new(self.bp(unary_precedence(op), restricted)?),
        ))
    }
    pub(crate) fn is_special_call(&self) -> bool {
        self.is_word("coalesce")
            || self.is_word("greatest")
            || self.is_word("least")
            || self.is_word("nullif")
    }
    pub(crate) fn named_expr(&mut self, allow_suffix: bool) -> Result<Expr> {
        if let Some(expr) = self.xml_constructor()? {
            return Ok(expr);
        }
        if self.is_kw(K::Grouping) && self.nth(1) == &T::LParen {
            let position = self.position();
            self.skip();
            let args = self.parens(|p| p.list(Self::expr))?;
            return Ok(Call::sql_syntax("grouping", args, position));
        }
        let builtin = self.is_special_call();
        if !builtin && let Some(expr) = self.typed_literal()? {
            return Ok(expr);
        }
        let position = self.position();
        let overlay_syntax = self.overlay_keyword();
        let mut name = vec![if builtin {
            self.label()?
        } else if self.can_ident() {
            self.ident()?
        } else {
            return Err(self.expected("expression"));
        }];
        while self.eat(&T::Dot) {
            if self.eat(&T::Star) {
                return Ok(Expr::Star(name));
            }
            name.push(self.label()?);
        }
        if self.at(&T::LParen) {
            self.call_with_kind(name, builtin, position, overlay_syntax, allow_suffix)
        } else if builtin {
            Err(self.expected("'('"))
        } else {
            Ok(Expr::Name(ColumnName::located(name, position)))
        }
    }
    pub(crate) fn overlay_keyword(&self) -> bool {
        self.is_kw(K::Overlay) && self.nth(1) == &T::LParen
    }
    pub(crate) fn call(
        &mut self,
        name: Name,
        position: std::num::NonZeroU32,
        overlay_syntax: bool,
    ) -> Result<Expr> {
        self.call_with_kind(name, false, position, overlay_syntax, true)
    }
    pub(crate) fn call_in_from(
        &mut self,
        name: Name,
        position: std::num::NonZeroU32,
        overlay_syntax: bool,
    ) -> Result<Expr> {
        self.call_with_kind(name, false, position, overlay_syntax, false)
    }
    fn call_with_kind(
        &mut self,
        name: Name,
        special: bool,
        position: std::num::NonZeroU32,
        overlay_syntax: bool,
        allow_suffix: bool,
    ) -> Result<Expr> {
        let mut arg_names = Vec::new();
        let mut variadic = false;
        let (distinct, args, order, overlay) = self.parens(|p| {
            let distinct = p.kw(K::Distinct);
            let all = !distinct && p.kw(K::All);
            let mut args = if !distinct && !all && p.at(&T::RParen) {
                Vec::new()
            } else {
                p.list(|p| {
                    if variadic {
                        return Err(p.expected("VARIADIC argument must be last"));
                    }
                    variadic = p.kw(K::Variadic);
                    if variadic && (special || distinct || all) {
                        return Err(p.expected("ordinary function arguments before VARIADIC"));
                    }
                    let position = p.position();
                    let invalid = |message| {
                        sylphx_pg_error::PgError::error(
                            sylphx_pg_error::SqlState::SYNTAX_ERROR,
                            message,
                        )
                        .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                            position: Some(position),
                            ..Default::default()
                        })
                    };
                    if !special && p.can_ident() && matches!(p.nth(1), T::FatArrow | T::ColonEq) {
                        let arg = p.ident()?;
                        if arg_names.contains(&arg) {
                            return Err(invalid(format!(
                                r#"argument name "{arg}" used more than once"#
                            )));
                        }
                        p.skip();
                        arg_names.push(arg);
                    } else if !arg_names.is_empty() {
                        return Err(invalid(
                            "positional argument cannot follow named argument".into(),
                        ));
                    }
                    let value = p.expr()?;
                    if variadic {
                        if matches!(value, Expr::Star(_)) {
                            return Err(p.expected("array expression for VARIADIC"));
                        }
                        Ok(Expr::Variadic(crate::ast_expr::VariadicArg {
                            expr: Box::new(value),
                            position,
                        }))
                    } else {
                        Ok(value)
                    }
                })?
            };
            // Only the unqualified keyword form with PLACING bypasses search_path.
            let overlay = overlay_syntax
                && !distinct
                && !all
                && !variadic
                && arg_names.is_empty()
                && args.len() == 1
                && p.kw(K::Placing);
            if overlay {
                args.push(p.expr()?);
                p.need(K::From)?;
                args.push(p.expr()?);
                if p.kw(K::For) {
                    args.push(p.expr()?);
                }
                return Ok((false, args, vec![], true));
            }
            if name.len() == 1
                && name[0].eq_ignore_ascii_case("xmlexists")
                && !distinct
                && !all
                && !variadic
                && arg_names.is_empty()
                && args.len() == 1
                && p.word("passing")
            {
                if p.word("by") {
                    let _ = p.word("ref") || p.word("value");
                }
                args.push(p.expr()?);
                if p.word("by") {
                    let _ = p.word("ref") || p.word("value");
                }
                return Ok((false, args, vec![], false));
            }
            let order = p.order_by()?;
            Ok((distinct, args, order, false))
        })?;
        if overlay {
            return Ok(Call::sql_syntax("overlay", args, position));
        }
        // In FROM, FILTER, WITHIN and OVER can be table aliases, not
        // aggregate/window suffixes. Nested arguments still use full exprs.
        if !allow_suffix {
            let mut call = Call::simple(name, args, position, special);
            call.distinct = distinct;
            call.arg_names = arg_names;
            call.order = order;
            return Ok(Expr::Call(call));
        }
        let within_pos = self.position();
        let (order, within_group) = if self.kw(K::Within) {
            if !order.is_empty() {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    "cannot use multiple ORDER BY clauses with WITHIN GROUP",
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(within_pos),
                    ..Default::default()
                }));
            }
            self.need(K::Group)?;
            let within_order = self.parens(|p| {
                let within_order = p.order_by()?;
                if within_order.is_empty() {
                    return Err(p.expected("ORDER BY"));
                }
                Ok(within_order)
            })?;
            (within_order, true)
        } else {
            (order, false)
        };
        let filter = self.filter_clause()?;
        // IGNORE and RESPECT can also be bare aliases.
        let null_treatment = if self.nth(1) == &T::Keyword(K::Nulls) {
            let treatment = if self.kw(K::Ignore) {
                Some(NullTreatment::Ignore)
            } else if self.kw(K::Respect) {
                Some(NullTreatment::Respect)
            } else {
                None
            };
            if treatment.is_some() {
                self.skip();
            }
            treatment
        } else {
            None
        };
        let over = self.over_clause()?;
        Ok(Expr::Call(Box::new(Call {
            name,
            position,
            special,
            distinct,
            args,
            arg_names,
            order,
            within_group,
            filter,
            null_treatment,
            over,
        })))
    }

    fn filter_clause(&mut self) -> Result<Option<Expr>> {
        if !self.kw(K::Filter) {
            return Ok(None);
        }
        self.parens(|p| {
            p.need(K::Where)?;
            p.expr()
        })
        .map(Some)
    }

    fn over_clause(&mut self) -> Result<Option<Over>> {
        if !self.kw(K::Over) {
            return Ok(None);
        }
        Ok(Some(if self.at(&T::LParen) {
            let position = self.position();
            let mut window = self.parens(Self::window)?;
            window.position = Some(position);
            Over::Spec(window)
        } else {
            Over::Named(self.ident()?)
        }))
    }

    fn maybe_expr_list(&mut self, close: &T) -> Result<Vec<Expr>> {
        if self.at(close) {
            Ok(vec![])
        } else {
            self.list(Self::expr)
        }
    }
    fn array(&mut self) -> Result<Expr> {
        self.nested(Self::array_inner)
    }
    fn array_inner(&mut self) -> Result<Expr> {
        self.require(&T::LBracket, "'['")?;
        let items = if self.at(&T::RBracket) {
            vec![]
        } else if self.at(&T::LBracket) {
            self.list(Self::array)?
        } else {
            self.list(Self::expr)?
        };
        self.require(&T::RBracket, "']'")?;
        Ok(Expr::Array(items))
    }
    fn case(&mut self) -> Result<Expr> {
        let operand = if self.is_kw(K::When) {
            None
        } else {
            Some(self.expr()?)
        };
        self.need(K::When)?;
        let mut branches = Vec::new();
        loop {
            let cond = self.expr()?;
            self.need(K::Then)?;
            branches.push((cond, self.expr()?));
            if !self.kw(K::When) {
                break;
            }
        }
        let fallback = self.predicate(K::Else)?;
        self.need(K::End)?;
        Ok(Expr::Case(Box::new(Case {
            operand,
            branches,
            fallback,
        })))
    }

    pub(crate) fn json_passing(&mut self) -> Result<Vec<(Expr, String)>> {
        if !self.kw(K::Passing) {
            return Ok(Vec::new());
        }
        self.list(|p| {
            let expr = p.expr()?;
            p.need(K::As)?;
            Ok((expr, p.ident()?))
        })
    }

    pub(crate) fn json_wrapper(&mut self) -> Result<JsonWrapper> {
        let wrapper = if self.kw(K::Without) {
            self.word("array");
            self.need(K::Wrapper)?;
            JsonWrapper::Without
        } else if self.kw(K::With) {
            let kind = if self.kw(K::Conditional) {
                JsonWrapper::Conditional
            } else {
                self.kw(K::Unconditional);
                JsonWrapper::Unconditional
            };
            self.word("array");
            self.need(K::Wrapper)?;
            kind
        } else {
            JsonWrapper::Without
        };
        Ok(wrapper)
    }

    pub(crate) fn json_quotes(&mut self) -> Result<JsonQuotes> {
        let quotes = if self.kw(K::Keep) {
            self.need(K::Quotes)?;
            JsonQuotes::Keep
        } else if self.kw(K::Omit) {
            self.need(K::Quotes)?;
            JsonQuotes::Omit
        } else {
            return Ok(JsonQuotes::Keep);
        };
        if self.kw(K::On) {
            self.need_word("scalar")?;
            self.need_word("string")?;
        }
        Ok(quotes)
    }

    pub(crate) fn json_behavior_clauses_spanned(
        &mut self,
        allow_empty: bool,
    ) -> Result<BehaviorClauses> {
        let mut on_empty = JsonBehavior::DefaultBehavior;
        let mut on_error = JsonBehavior::DefaultBehavior;
        let mut on_empty_pos = None;
        let mut on_empty_expr_pos = None;
        let mut on_error_pos = None;
        let mut on_error_expr_pos = None;
        loop {
            let b_pos = self.position();
            let mut expr_pos = None;
            let behavior = if self.word("error") {
                JsonBehavior::Error
            } else if self.kw(K::Null) {
                JsonBehavior::Null
            } else if self.kw(K::True) {
                JsonBehavior::True
            } else if self.kw(K::False) {
                JsonBehavior::False
            } else if self.word("unknown") {
                JsonBehavior::Unknown
            } else if self.kw(K::Empty) {
                if self.word("object") {
                    JsonBehavior::EmptyObject
                } else {
                    self.word("array");
                    JsonBehavior::EmptyArray
                }
            } else if self.kw(K::Default) {
                expr_pos = Some(self.position());
                JsonBehavior::Default(Box::new(self.expr()?))
            } else {
                break;
            };
            self.need(K::On)?;
            if allow_empty && self.kw(K::Empty) {
                on_empty = behavior;
                on_empty_pos = Some(b_pos);
                on_empty_expr_pos = expr_pos;
            } else {
                self.need_word("error")?;
                on_error = behavior;
                on_error_pos = Some(b_pos);
                on_error_expr_pos = expr_pos;
                break;
            }
        }
        Ok(BehaviorClauses {
            on_empty,
            on_error,
            on_empty_pos,
            on_empty_expr_pos,
            on_error_pos,
            on_error_expr_pos,
        })
    }

    fn json_sql(&mut self, kind: JsonSqlKind, keyword: std::num::NonZeroU32) -> Result<Expr> {
        self.parens(|p| {
            let context_item = p.expr()?;
            p.json_path_format()?;
            p.require(&T::Comma, "','")?;
            let path_pos = p.direct_column_start().unwrap_or_else(|| p.position());
            let path = p.expr()?;
            let path_name = if p.kw(K::As) { Some(p.ident()?) } else { None };
            let passing = p.json_passing()?;
            let (returning, returning_format_pos) = if p.kw(K::Returning) {
                (Some(Box::new(p.type_name()?)), p.json_path_format()?)
            } else {
                (None, None)
            };
            let (wrapper, quotes) = if kind == JsonSqlKind::Query {
                (p.json_wrapper()?, p.json_quotes()?)
            } else {
                (JsonWrapper::Without, JsonQuotes::Keep)
            };
            let clauses = p.json_behavior_clauses_spanned(kind != JsonSqlKind::Exists)?;
            Ok(Expr::JsonSql(Box::new(JsonSqlExpr {
                kind,
                context_item,
                path,
                path_name,
                passing,
                returning,
                returning_format_json: returning_format_pos.is_some(),
                wrapper,
                quotes,
                on_empty: clauses.on_empty,
                on_error: clauses.on_error,
                spans: JsonSqlSpans {
                    keyword,
                    path: path_pos,
                    returning_format: returning_format_pos,
                    on_empty: clauses.on_empty_pos,
                    on_empty_expr: clauses.on_empty_expr_pos,
                    on_error: clauses.on_error_pos,
                    on_error_expr: clauses.on_error_expr_pos,
                },
            })))
        })
    }

    // Path functions and JSON_TABLE require the UTF8 keyword; constructors
    // parse an encoding identifier and report encoding-specific errors.
    pub(crate) fn json_path_format(&mut self) -> Result<Option<std::num::NonZeroU32>> {
        let position = self.position();
        if !self.word("format") {
            return Ok(None);
        }
        self.need_word("json")?;
        if self.word("encoding") {
            self.need_word("utf8")?;
        }
        Ok(Some(position))
    }

    fn json_format_clause(&mut self) -> Result<(u32, bool)> {
        let fmt_pos = self.position();
        if !self.word("format") {
            return Ok((0, false));
        }
        self.need_word("json")?;
        let mut has_enc = false;
        if self.word("encoding") {
            let enc_pos = self.position();
            let enc = self.ident()?.to_ascii_lowercase();
            match enc.as_str() {
                "utf8" => has_enc = true,
                "utf16" | "utf32" => {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                        "unsupported JSON encoding",
                    )
                    .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                        position: Some(fmt_pos),
                        hint: Some("Only UTF8 JSON encoding is supported.".into()),
                        ..Default::default()
                    }));
                }
                _ => {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::INVALID_PARAMETER_VALUE,
                        format!("unrecognized JSON encoding: {enc}"),
                    )
                    .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                        position: Some(enc_pos),
                        ..Default::default()
                    }));
                }
            }
        }
        Ok((fmt_pos.get(), has_enc))
    }

    fn json_returning_clause(&mut self) -> Result<(Option<Box<crate::ast::TypeName>>, u32, bool)> {
        if !self.kw(K::Returning) {
            return Ok((None, 0, false));
        }
        let ty = Box::new(self.type_name()?);
        let (rfmt, renc) = self.json_format_clause()?;
        Ok((Some(ty), rfmt, renc))
    }

    fn starts_json_unique_keys(&self) -> bool {
        (self.is_word("with") || self.is_word("without")) && self.nth_word(1, "unique")
    }

    // Shared by IS JSON and the constructor metadata: omitted / WITH / WITHOUT.
    pub(crate) fn json_unique_keys(&mut self) -> u8 {
        if !self.starts_json_unique_keys() {
            return 0;
        }
        let mode = if self.is_word("with") { 1 } else { 2 };
        self.skip();
        self.skip();
        self.word("keys");
        mode
    }

    fn starts_json_on_null(&self) -> bool {
        (self.is_word("null") || self.is_word("absent")) && self.nth_word(1, "on")
    }

    fn json_absent_on_null(&mut self, default: bool) -> Result<bool> {
        if !self.starts_json_on_null() {
            return Ok(default);
        }
        let absent = self.is_word("absent");
        self.skip();
        self.skip();
        self.need(K::Null)?;
        Ok(absent)
    }

    fn json_ctor(&mut self, position: std::num::NonZeroU32) -> Result<Expr> {
        self.parens(|p| {
            let expr = p.expr()?;
            let (fmt, enc) = p.json_format_clause()?;
            let uniq = p.json_unique_keys();
            let meta = format!("fmt={fmt};enc={};uniq={uniq}", u8::from(enc));
            Ok(Call::sql_syntax(
                "json",
                vec![Expr::Literal(Literal::Text(meta.into())), expr],
                position,
            ))
        })
    }

    fn json_scalar(&mut self, position: std::num::NonZeroU32) -> Result<Expr> {
        self.parens(|p| {
            let expr = p.expr()?;
            Ok(Call::sql_syntax(
                "json_scalar",
                vec![Expr::Literal(Literal::Text("".into())), expr],
                position,
            ))
        })
    }

    fn json_serialize(&mut self, position: std::num::NonZeroU32) -> Result<Expr> {
        self.parens(|p| {
            let expr = p.expr()?;
            let (fmt, enc) = p.json_format_clause()?;
            let (returning, rfmt, renc) = p.json_returning_clause()?;
            let meta = format!(
                "fmt={fmt};enc={};ret={};rfmt={rfmt};renc={}",
                u8::from(enc),
                u8::from(returning.is_some()),
                u8::from(renc),
            );
            let args = json_args(meta, [expr], returning);
            Ok(Call::sql_syntax("json_serialize", args, position))
        })
    }

    fn starts_json_constructor_clause(&self) -> bool {
        self.at(&T::RParen) || self.is_kw(K::Returning) || self.starts_json_on_null()
    }

    fn json_value_format(&mut self) -> Result<String> {
        let (fmt, enc) = self.json_format_clause()?;
        Ok(format!("{fmt}:{}", u8::from(enc)))
    }

    fn json_object(&mut self, position: std::num::NonZeroU32) -> Result<Expr> {
        self.parens(|p| {
            let mut pair_args = Vec::new();
            let mut vf = Vec::new();
            if !p.starts_json_constructor_clause() && !p.starts_json_unique_keys() {
                pair_args.push(p.expr()?);
                if !p.at(&T::Colon) && !p.is_word("value") {
                    while p.eat(&T::Comma) {
                        pair_args.push(p.expr()?);
                    }
                    return Ok(Expr::Call(Call::simple(
                        vec!["json_object".into()],
                        pair_args,
                        position,
                        false,
                    )));
                }
                loop {
                    if !p.eat(&T::Colon) {
                        p.need_word("value")?;
                    }
                    pair_args.push(p.expr()?);
                    vf.push(p.json_value_format()?);
                    if !p.eat(&T::Comma) {
                        break;
                    }
                    pair_args.push(p.expr()?);
                }
            }
            let absent = p.json_absent_on_null(false)?;
            let uniq = p.json_unique_keys();
            let (returning, rfmt, renc) = p.json_returning_clause()?;
            let meta = format!(
                "absent={};uniq={uniq};ret={};rfmt={rfmt};renc={};vf={}",
                u8::from(absent),
                u8::from(returning.is_some()),
                u8::from(renc),
                vf.join(","),
            );
            let args = json_args(meta, pair_args, returning);
            Ok(Call::sql_syntax("json_object", args, position))
        })
    }

    fn json_array(&mut self, position: std::num::NonZeroU32) -> Result<Expr> {
        self.parens(|p| {
            let mut elems = Vec::new();
            let mut vf = Vec::new();
            let subq = p.query_starts_at(0);
            if subq {
                let qpos = p.position();
                elems.push(Expr::ArraySubquery(Box::new(p.query()?), qpos));
                vf.push(p.json_value_format()?);
            } else if !p.starts_json_constructor_clause() {
                elems = p.list(|p| {
                    let elem = p.expr()?;
                    vf.push(p.json_value_format()?);
                    Ok(elem)
                })?;
            }
            let absent = subq || p.json_absent_on_null(true)?;
            let (returning, rfmt, renc) = p.json_returning_clause()?;
            let meta = format!(
                "subq={};absent={};ret={};rfmt={rfmt};renc={};vf={}",
                u8::from(subq),
                u8::from(absent),
                u8::from(returning.is_some()),
                u8::from(renc),
                vf.join(","),
            );
            let args = json_args(meta, elems, returning);
            Ok(Call::sql_syntax("json_array", args, position))
        })
    }

    fn json_agg_suffix(
        &mut self,
        name: &str,
        args: Vec<Expr>,
        order: Vec<crate::ast_query::Order>,
        position: std::num::NonZeroU32,
    ) -> Result<Expr> {
        let mut call = Call::simple(vec![name.into()], args, position, true);
        call.order = order;
        call.filter = self.filter_clause()?;
        call.over = self.over_clause()?;
        Ok(Expr::Call(call))
    }

    fn json_arrayagg(&mut self, position: std::num::NonZeroU32) -> Result<Expr> {
        let (args, order) = self.parens(|p| {
            let expr = p.expr()?;
            let (fmt, enc) = p.json_format_clause()?;
            let order = p.order_by()?;
            let absent = p.json_absent_on_null(true)?;
            let (returning, rfmt, renc) = p.json_returning_clause()?;
            let meta = format!(
                "fmt={fmt};enc={};absent={};ret={};rfmt={rfmt};renc={}",
                u8::from(enc),
                u8::from(absent),
                u8::from(returning.is_some()),
                u8::from(renc),
            );
            let args = json_args(meta, [expr], returning);
            Ok((args, order))
        })?;
        self.json_agg_suffix("json_arrayagg", args, order, position)
    }

    fn json_objectagg(&mut self, position: std::num::NonZeroU32) -> Result<Expr> {
        let args = self.parens(|p| {
            let key = p.expr()?;
            if !p.eat(&T::Colon) {
                p.need_word("value")?;
            }
            let val = p.expr()?;
            let (fmt, enc) = p.json_format_clause()?;
            let absent = p.json_absent_on_null(false)?;
            let uniq = p.json_unique_keys();
            let (returning, rfmt, renc) = p.json_returning_clause()?;
            let meta = format!(
                "fmt={fmt};enc={};absent={};uniq={uniq};ret={};rfmt={rfmt};renc={}",
                u8::from(enc),
                u8::from(absent),
                u8::from(returning.is_some()),
                u8::from(renc),
            );
            let args = json_args(meta, [key, val], returning);
            Ok(args)
        })?;
        self.json_agg_suffix("json_objectagg", args, Vec::new(), position)
    }
}

// SQL/JSON calls carry metadata first and an optional RETURNING type last.
fn json_args(
    meta: String,
    values: impl IntoIterator<Item = Expr>,
    returning: Option<Box<crate::ast::TypeName>>,
) -> Vec<Expr> {
    let values = values.into_iter();
    let mut args = Vec::with_capacity(1 + values.size_hint().0 + usize::from(returning.is_some()));
    args.push(Expr::Literal(Literal::Text(meta.into())));
    args.extend(values);
    if let Some(ty) = returning {
        args.push(Expr::Cast(Box::new(Expr::Literal(Literal::Null)), ty));
    }
    args
}

pub(crate) struct BehaviorClauses {
    pub(crate) on_empty: JsonBehavior,
    pub(crate) on_error: JsonBehavior,
    pub(crate) on_empty_pos: Option<std::num::NonZeroU32>,
    pub(crate) on_empty_expr_pos: Option<std::num::NonZeroU32>,
    pub(crate) on_error_pos: Option<std::num::NonZeroU32>,
    pub(crate) on_error_expr_pos: Option<std::num::NonZeroU32>,
}
