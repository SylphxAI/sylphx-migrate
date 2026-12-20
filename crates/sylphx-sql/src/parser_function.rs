//! CREATE FUNCTION productions.

use crate::{
    ast_ddl::*,
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn function(&mut self, replace: bool, is_procedure: bool) -> Result<Ddl> {
        let name = self.name()?;
        let args = self.parens(|p| {
            if p.at(&T::RParen) {
                Ok(vec![])
            } else {
                p.list(Self::function_arg)
            }
        })?;
        let mut table_returns = Vec::new();
        let returns = if !is_procedure && self.kw(K::Returns) {
            if self.kw(K::Table) {
                table_returns = self.parens(|p| p.list(|p| Ok((p.ident()?, p.type_name()?))))?;
                None
            } else {
                let set = self.kw(K::Setof);
                Some((self.type_name()?, set))
            }
        } else {
            None
        };
        let mut language = None;
        let mut body = Vec::new();
        let mut body_position = None;
        let mut attributes = Vec::new();
        let mut attribute_positions = Vec::new();
        let mut options = Vec::new();
        let mut settings = Vec::new();
        loop {
            let pos = self.position();
            if language.is_none() && self.kw(K::Language) {
                language = Some(if matches!(self.peek(), T::StringLit(_)) {
                    self.string()?
                } else {
                    self.label()?
                });
            } else if body.is_empty() && self.kw(K::As) {
                body_position = self.string_content_position();
                body.push(self.string()?);
                if self.eat(&T::Comma) {
                    body.push(self.string()?);
                }
            } else if self.kw(K::Set) {
                settings.push(self.function_setting_after_set()?);
            } else if let Some(attr) = self.function_attribute()? {
                attributes.push(attr);
                attribute_positions.push(Some(pos));
            } else if let Some(option) = self.function_option()? {
                options.push(option);
            } else if self.word("transform") {
                self.need(K::For)?;
                let _ = self.list(|p| {
                    p.need(K::Type)?;
                    let _ = p.type_name()?;
                    Ok(())
                })?;
            } else {
                break;
            }
        }
        // A SQL-standard body follows every option and implies LANGUAGE sql.
        let mut sql_body = None;
        let mut sql_atomic = None;
        if !is_procedure && self.kw(K::Return) {
            sql_body = Some(self.expr()?);
        } else if self.kw(K::Begin) {
            self.need_word("atomic")?;
            let mut stmts = Vec::new();
            while !self.kw(K::End) {
                if self.eat(&T::Semi) {
                    continue;
                }
                if self.kw(K::Return) {
                    let expr = self.expr()?;
                    self.require(&T::Semi, "';'")?;
                    stmts.push(AtomicStatement::Return(expr));
                } else {
                    stmts.push(AtomicStatement::Statement(self.statement()?));
                    self.require(&T::Semi, "';'")?;
                }
            }
            sql_atomic = Some(stmts);
        }
        let language = match (language, sql_body.is_some() || sql_atomic.is_some()) {
            (Some(language), _) => language,
            (None, true) => "sql".into(),
            (None, false) => return Err(self.expected("LANGUAGE clause")),
        };
        if body.is_empty() && sql_body.is_none() && sql_atomic.is_none() {
            return Err(self.expected("AS function body"));
        }
        Ok(Ddl::Function(Box::new(Function {
            replace,
            is_procedure,
            name,
            args,
            returns,
            table_returns,
            language,
            body,
            body_position,
            sql_body,
            sql_atomic,
            attributes,
            attribute_positions,
            options,
            settings,
        })))
    }
    fn function_arg(&mut self) -> Result<FunctionArg> {
        let position = Some(self.position());
        let mut mode = self.words(&[
            ("in", "IN"),
            ("out", "OUT"),
            ("inout", "INOUT"),
            ("variadic", "VARIADIC"),
        ]);
        let (name, ty) = if mode.is_none() {
            let saved = self.pos;
            if let Ok(ident) = self.ident()
                && let Some(m) = self.words(&[
                    ("in", "IN"),
                    ("out", "OUT"),
                    ("inout", "INOUT"),
                    ("variadic", "VARIADIC"),
                ])
            {
                mode = Some(m);
                (Some(ident), self.type_name()?)
            } else {
                self.pos = saved;
                self.argument_type()?
            }
        } else {
            self.argument_type()?
        };
        let default = if self.kw(K::Default) || self.eat(&T::Eq) {
            Some(self.expr()?)
        } else {
            None
        };
        Ok(FunctionArg {
            mode,
            name,
            ty,
            default,
            position,
        })
    }
    pub(crate) fn function_setting_after_set(&mut self) -> Result<FunctionSetting> {
        let name = self.name()?;
        Ok(if self.kw(K::From) {
            self.need(K::Current)?;
            FunctionSetting::FromCurrent(name)
        } else {
            if !self.kw(K::To) {
                self.require(&T::Eq, "'='")?;
            }
            FunctionSetting::Set(name, self.setting_values()?)
        })
    }
    pub(crate) fn function_reset_after_reset(&mut self) -> Result<FunctionSettingChange> {
        Ok(FunctionSettingChange::Reset(if self.kw(K::All) {
            None
        } else {
            Some(self.name()?)
        }))
    }
    pub(crate) fn more_function_settings(
        &mut self,
        changes: &mut Vec<FunctionSettingChange>,
    ) -> Result<()> {
        loop {
            if self.kw(K::Set) {
                changes.push(FunctionSettingChange::Set(
                    self.function_setting_after_set()?,
                ));
            } else if self.kw(K::Reset) {
                changes.push(self.function_reset_after_reset()?);
            } else {
                return Ok(());
            }
        }
    }
    pub(crate) fn function_attribute(&mut self) -> Result<Option<&'static str>> {
        let attr = if self.kw(K::Security) {
            if self.kw(K::Definer) {
                "SECURITY DEFINER"
            } else {
                self.need(K::Invoker)?;
                "SECURITY INVOKER"
            }
        } else if self.kw(K::Returns) {
            self.need(K::Null)?;
            self.need(K::On)?;
            self.need(K::Null)?;
            self.need_word("input")?;
            "RETURNS NULL ON NULL INPUT"
        } else if self.kw(K::Not) {
            self.need_word("leakproof")?;
            "NOT LEAKPROOF"
        } else if self.word("called") {
            self.need(K::On)?;
            self.need(K::Null)?;
            self.need_word("input")?;
            "CALLED ON NULL INPUT"
        } else {
            return Ok(self.words(&[
                ("immutable", "IMMUTABLE"),
                ("stable", "STABLE"),
                ("volatile", "VOLATILE"),
                ("strict", "STRICT"),
                ("leakproof", "LEAKPROOF"),
                ("window", "WINDOW"),
            ]));
        };
        Ok(Some(attr))
    }
    pub(crate) fn function_option(&mut self) -> Result<Option<FunctionOption>> {
        let option = if self.word("parallel") {
            let mode = self
                .words(&[
                    ("unsafe", "UNSAFE"),
                    ("restricted", "RESTRICTED"),
                    ("safe", "SAFE"),
                ])
                .ok_or_else(|| self.expected("UNSAFE, RESTRICTED or SAFE"))?;
            FunctionOption::Parallel(mode)
        } else if self.word("cost") {
            FunctionOption::Cost(self.function_number()?)
        } else if self.word("rows") {
            FunctionOption::Rows(self.function_number()?)
        } else if self.word("support") {
            FunctionOption::Support(self.name()?)
        } else {
            return Ok(None);
        };
        Ok(Some(option))
    }
    fn function_number(&mut self) -> Result<String> {
        let neg = self.eat(&T::Minus);
        if !neg {
            self.eat(&T::Plus);
        }
        if let T::IntLit(n) | T::FloatLit(n) = self.peek() {
            let value = if neg { format!("-{n}") } else { n.clone() };
            self.bump();
            Ok(value)
        } else {
            Err(self.expected("numeric function option"))
        }
    }
}
