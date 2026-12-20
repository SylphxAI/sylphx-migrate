use super::*;

impl Parser<'_> {
    pub(crate) fn trigger(&mut self, replace: bool, constraint: bool) -> Result<Ddl> {
        let name = self.ident()?;
        let timing = if self.kw(K::Before) {
            "BEFORE"
        } else if self.kw(K::After) {
            "AFTER"
        } else {
            self.need(K::Instead)?;
            self.need(K::Of)?;
            "INSTEAD OF"
        };
        let mut events = Vec::new();
        loop {
            let event = self
                .words(&[
                    ("insert", "INSERT"),
                    ("update", "UPDATE"),
                    ("delete", "DELETE"),
                    ("truncate", "TRUNCATE"),
                ])
                .ok_or_else(|| self.expected("trigger event"))?;
            let columns = if event == "UPDATE" && self.kw(K::Of) {
                self.list(Self::ident)?
            } else {
                vec![]
            };
            events.push((event, columns));
            if !self.kw(K::Or) {
                break;
            }
        }
        let on_pos = self.position();
        self.need(K::On)?;
        for (i, (ev, _)) in events.iter().enumerate() {
            if events[..i].iter().any(|(prev, _)| prev == ev) {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    r#"duplicate trigger events specified at or near "ON""#,
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(on_pos),
                    ..Default::default()
                }));
            }
        }
        let table = self.ddl_target()?;
        let referenced_table = if self.kw(K::From) {
            Some(self.ddl_target()?)
        } else {
            None
        };
        let mut deferrable = None;
        let mut initially_deferred = None;
        let syntax = |msg: &str| {
            sylphx_pg_error::PgError::error(sylphx_pg_error::SqlState::SYNTAX_ERROR, msg)
        };
        let unsupported_attr = |msg: &str, pos| {
            sylphx_pg_error::PgError::error(sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED, msg)
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(pos),
                    ..Default::default()
                })
        };
        loop {
            let pos = self.position();
            if self.kw(K::Not) {
                if self.word("valid") {
                    return Err(unsupported_attr(
                        "constraint triggers cannot be marked NOT VALID",
                        pos,
                    ));
                }
                if self.word("enforced") {
                    return Err(unsupported_attr(
                        "constraint triggers cannot be marked NOT ENFORCED",
                        pos,
                    ));
                }
                self.need(K::Deferrable)?;
                if deferrable.replace(false).is_some() {
                    return Err(syntax("multiple DEFERRABLE/NOT DEFERRABLE specifications"));
                }
            } else if self.kw(K::No) {
                if self.word("inherit") {
                    return Err(unsupported_attr(
                        "constraint triggers cannot be marked NO INHERIT",
                        pos,
                    ));
                }
                return Err(self.expected("INHERIT"));
            } else if self.word("enforced") {
                // ENFORCED is the default and is accepted on constraint triggers.
            } else if self.kw(K::Deferrable) {
                if deferrable.replace(true).is_some() {
                    return Err(syntax("multiple DEFERRABLE/NOT DEFERRABLE specifications"));
                }
            } else if self.kw(K::Initially) {
                let deferred = if self.kw(K::Deferred) {
                    true
                } else {
                    self.need(K::Immediate)?;
                    false
                };
                if initially_deferred.replace(deferred).is_some() {
                    return Err(syntax(
                        "multiple INITIALLY IMMEDIATE/DEFERRED specifications",
                    ));
                }
            } else {
                break;
            }
        }
        if initially_deferred == Some(true) && deferrable == Some(false) {
            return Err(syntax(
                "constraint declared INITIALLY DEFERRED must be DEFERRABLE",
            ));
        }
        let mut referencing_old = None;
        let mut referencing_new = None;
        if self.word("referencing") {
            let mut count = 0usize;
            while let Some(kind) = self.words(&[("old", "OLD"), ("new", "NEW")]) {
                self.need(K::Table)?;
                self.kw(K::As);
                let rel = self.ident()?;
                let slot = if kind == "OLD" {
                    &mut referencing_old
                } else {
                    &mut referencing_new
                };
                if slot.replace(rel).is_some() {
                    return Err(syntax(&format!(
                        "multiple REFERENCING {kind} TABLE specifications"
                    )));
                }
                count += 1;
            }
            if count == 0 {
                return Err(self.expected("OLD TABLE or NEW TABLE"));
            }
        }
        let row = if self.kw(K::For) {
            self.kw(K::Each);
            Some(if self.kw(K::Row) {
                true
            } else {
                self.need(K::Statement)?;
                false
            })
        } else {
            None
        };
        let (when, when_position) = if self.kw(K::When) {
            let (expr, pos) = self.parens(|p| {
                let pos = p.position();
                Ok((p.expr()?, pos))
            })?;
            (Some(expr), SourcePos(Some(pos)))
        } else {
            (None, SourcePos(None))
        };
        self.need(K::Execute)?;
        if !self.kw(K::Function) {
            self.need(K::Procedure)?;
        }
        let function = self.name()?;
        let args = self.parens(|p| {
            if p.at(&T::RParen) {
                Ok(vec![])
            } else {
                p.list(Self::trigger_arg)
            }
        })?;
        Ok(Ddl::Trigger(Box::new(Trigger {
            replace,
            constraint,
            name,
            timing,
            events,
            table,
            referenced_table,
            deferrable,
            initially_deferred,
            referencing_old,
            referencing_new,
            row,
            when,
            when_position,
            function,
            args,
        })))
    }

    fn trigger_arg(&mut self) -> Result<String> {
        Ok(match self.peek() {
            T::StringLit(_) => self.string()?,
            T::IntLit(_) | T::FloatLit(_) => match self.bump() {
                T::IntLit(text) => text.parse::<i32>().map_or(text, |n| n.to_string()),
                T::FloatLit(text) => text,
                _ => unreachable!(),
            },
            T::Ident { .. } | T::Keyword(_) => self.label()?,
            _ => return Err(self.expected("trigger argument")),
        })
    }
}
