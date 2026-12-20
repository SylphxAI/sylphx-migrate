//! Column definitions, constraints and references.

use crate::{
    ast_ddl::*,
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn table_constraint_start(&self) -> bool {
        matches!(
            self.peek(),
            T::Keyword(
                K::Constraint
                    | K::Primary
                    | K::Unique
                    | K::Check
                    | K::Foreign
                    | K::Exclude
                    | K::Not
            )
        )
    }
    pub(crate) fn column(&mut self) -> Result<Column> {
        Ok(self.column_with_options()?.0)
    }

    pub(crate) fn column_with_options(
        &mut self,
    ) -> Result<(Column, Vec<crate::ast_ddl::GenericOption>)> {
        let name = self.ident()?;
        let ty = self.type_name()?;
        let mut constraints = Vec::new();
        let mut storage = None;
        let mut compression = None;
        let mut collation = None;
        let mut options = Vec::new();
        loop {
            if self.word("storage") {
                if storage.is_some() {
                    return Err(self.expected("only one column storage mode"));
                }
                let mode = if self.kw(K::Default) {
                    "default".into()
                } else {
                    self.ident()?
                };
                storage = Some(mode);
            } else if self.word("compression") {
                if compression.is_some() {
                    return Err(self.expected("only one column compression method"));
                }
                let method = if self.kw(K::Default) {
                    "default".into()
                } else {
                    self.ident()?
                };
                compression = Some(method);
            } else if self.is_kw(K::Collate) {
                let pos = self.position();
                self.skip();
                if collation.is_some() {
                    return Err(self.expected("only one column collation"));
                }
                collation = Some(crate::ast_expr::ColumnName::located(self.name()?, pos));
            } else if self.word("options") {
                options.extend(self.parse_generic_options(false)?);
            } else if self.table_constraint_start()
                || matches!(
                    self.peek(),
                    T::Keyword(K::Null | K::Not | K::Default | K::References | K::Generated)
                )
            {
                constraints.push(self.constraint(true)?);
            } else {
                break;
            }
        }
        Ok((
            Column {
                name,
                ty,
                storage,
                compression,
                collation,
                constraints,
                fdw_options: options.clone(),
            },
            options,
        ))
    }
    pub(crate) fn partition_column(&mut self) -> Result<TableElement> {
        let name = self.ident()?;
        if self.kw(K::With) {
            self.need_word("options")?;
        }
        let mut constraints = Vec::new();
        while !matches!(self.peek(), T::Comma | T::RParen) {
            if self.kw(K::Collate) {
                let _ = self.name()?;
                continue;
            }
            constraints.push(self.constraint(true)?);
        }
        Ok(TableElement::PartitionColumn(name, constraints))
    }
    pub(crate) fn constraint(&mut self, column: bool) -> Result<Constraint> {
        // A table CHECK with NOT VALID is validated on the empty new relation.
        self.constraint_with_validation(column)
            .map(|(spec, _)| spec)
    }
    pub(crate) fn constraint_with_validation(
        &mut self,
        column: bool,
    ) -> Result<(Constraint, bool)> {
        use K::*;
        use std::option::Option::{None, Some};
        let pos = self.position();
        let name = if self.kw(Constraint) {
            Some(self.ident()?)
        } else {
            None
        };
        let (mut without_overlaps, mut nulls_not_distinct, mut not_valid) = (false, false, false);
        let kind = if self.kw(Primary) {
            self.need(Key)?;
            let (columns, temporal) = self.key_columns(column, false)?;
            without_overlaps = temporal;
            ConstraintKind::Primary(columns)
        } else if self.kw(Unique) {
            if self.kw(Nulls) {
                let not_distinct = self.kw(Not);
                self.need(Distinct)?;
                nulls_not_distinct = not_distinct;
            }
            let (columns, temporal) = self.key_columns(column, false)?;
            without_overlaps = temporal;
            ConstraintKind::Unique(columns)
        } else if !column && self.kw(Exclude) {
            let method = if self.kw(Using) {
                self.ident()?
            } else {
                "btree".into()
            };
            ConstraintKind::Exclude(method, self.parens(|p| p.list(Self::exclusion_key))?, None)
        } else if self.kw(Check) {
            let expr = self.parens(Self::expr)?;
            let mut attrs = CheckAttributes::default();
            loop {
                if self.is_kw(No) && self.nth_word(1, "inherit") {
                    self.skip();
                    self.skip();
                    attrs.no_inherit = true;
                } else if !column && self.is_kw(Not) && self.nth(1) == &T::Keyword(Valid) {
                    self.skip();
                    self.skip();
                    not_valid = true;
                } else {
                    let enforced = self.is_word("enforced");
                    if !enforced && !(self.is_kw(Not) && self.nth_word(1, "enforced")) {
                        break;
                    }
                    let epos = self.position();
                    if !enforced {
                        self.skip();
                    }
                    if attrs.enforcement.replace(enforced).is_some() {
                        return Err(self
                            .invalid_syntax("multiple ENFORCED/NOT ENFORCED clauses not allowed"));
                    }
                    attrs.enforcement_position = SourcePos(Some(epos));
                    self.skip();
                }
            }
            ConstraintKind::Check(expr, attrs)
        } else if !column && self.kw(Foreign) {
            self.need(Key)?;
            let (columns, period) = self.key_columns(false, true)?;
            self.need(References)?;
            let (reference, skip_validation) = self.reference(period, false)?;
            not_valid = skip_validation;
            ConstraintKind::Foreign(columns, reference)
        } else if column && self.kw(References) {
            ConstraintKind::Foreign(vec![], self.reference(false, true)?.0)
        } else if column && self.kw(Default) {
            ConstraintKind::Default(self.restricted_expr()?)
        } else if column && self.is_kw(Generated) {
            self.skip();
            if self.is_kw(Always) && self.nth(1) == &T::Keyword(As) && self.nth(2) == &T::LParen {
                self.skip();
                self.skip();
                let expr = self.parens(Self::expr)?;
                if self.word("stored") {
                    ConstraintKind::GeneratedStored(expr)
                } else {
                    let _ = self.word("virtual");
                    ConstraintKind::GeneratedVirtual(expr)
                }
            } else if self.is_kw(By)
                && self.nth(1) == &T::Keyword(Default)
                && self.nth(2) == &T::Keyword(As)
                && self.nth(3) == &T::LParen
            {
                let by_pos = self.position();
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    "for a generated column, GENERATED ALWAYS must be specified",
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(by_pos),
                    ..sylphx_pg_error::PgErrorDetail::default()
                }));
            } else {
                ConstraintKind::Identity(self.identity()?)
            }
        } else if column
            && self.is_kw(Not)
            && !matches!(
                self.nth(1),
                T::Keyword(In | Between | Like | Ilike | Similar)
            )
        {
            self.skip();
            self.need(Null)?;
            if self
                .checkpoint(|p| {
                    p.need(No)?;
                    p.need_word("inherit")
                })
                .is_some()
            {
                ConstraintKind::NullNoInherit
            } else {
                ConstraintKind::Null(true)
            }
        } else if !column && self.kw(Not) {
            self.need(Null)?;
            let col = self.ident()?;
            let mut no_inherit = false;
            loop {
                if self.is_kw(Not) && self.nth(1) == &T::Keyword(Valid) {
                    self.skip();
                    self.skip();
                    not_valid = true;
                } else if self.is_kw(No) && self.nth_word(1, "inherit") {
                    self.skip();
                    self.skip();
                    no_inherit = true;
                } else {
                    break;
                }
            }
            ConstraintKind::TableNotNull(col, no_inherit)
        } else if column && self.kw(Null) {
            ConstraintKind::Null(false)
        } else {
            return Err(self.expected("column or table constraint"));
        };
        let mut kind = kind;
        let include = if matches!(
            kind,
            ConstraintKind::Primary(_) | ConstraintKind::Unique(_) | ConstraintKind::Exclude(..)
        ) && self.kw(Include)
        {
            self.parens(|p| p.list(Self::ident))?
        } else {
            Vec::new()
        };
        let mut tablespace = None;
        if matches!(
            kind,
            ConstraintKind::Primary(_) | ConstraintKind::Unique(_) | ConstraintKind::Exclude(..)
        ) && self.kw(Using)
        {
            self.need(Index)?;
            self.need(Tablespace)?;
            tablespace = Some(self.ident()?);
        }
        if let ConstraintKind::Exclude(_, _, filter) = &mut kind
            && self.kw(Where)
        {
            *filter = Some(self.parens(Self::expr)?);
        }
        let (deferrable, initially_deferred) = if matches!(
            kind,
            ConstraintKind::Primary(_) | ConstraintKind::Unique(_) | ConstraintKind::Exclude(..)
        ) {
            let props = self.constraint_properties_with_pos(column, false)?;
            if let Some((enforced_val, enforced_pos)) = props.enforced {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    if enforced_val {
                        "misplaced ENFORCED clause"
                    } else {
                        "misplaced NOT ENFORCED clause"
                    },
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(enforced_pos),
                    ..sylphx_pg_error::PgErrorDetail::default()
                }));
            }
            if props.not_valid {
                return Err(self.expected("constraint timing"));
            }
            (
                props
                    .timing
                    .is_some_and(|t| t != ConstraintTiming::NotDeferrable),
                props.timing == Some(ConstraintTiming::InitiallyDeferred),
            )
        } else {
            (false, false)
        };
        if let ConstraintKind::Exclude(_, _, filter) = &mut kind
            && filter.is_none()
            && self.kw(Where)
        {
            *filter = Some(self.parens(Self::expr)?);
        }
        if tablespace.is_none()
            && matches!(
                kind,
                ConstraintKind::Primary(_)
                    | ConstraintKind::Unique(_)
                    | ConstraintKind::Exclude(..)
            )
            && self.kw(Using)
        {
            self.need(Index)?;
            self.need(Tablespace)?;
            tablespace = Some(self.ident()?);
        }
        Ok((
            crate::ast_ddl::Constraint {
                name,
                kind,
                include,
                without_overlaps,
                nulls_not_distinct,
                deferrable,
                initially_deferred,
                tablespace,
                position: Some(pos),
            },
            not_valid,
        ))
    }
    fn exclusion_key(&mut self) -> Result<crate::ast_ddl::ExcludeElement> {
        let expr = if self.at(&T::LParen) {
            self.parens(Self::expr)?
        } else {
            crate::ast_expr::Expr::Name(vec![self.ident()?].into())
        };
        self.need(K::With)?;
        let operator = crate::parser_expr::symbolic_operator(self.peek())
            .ok_or_else(|| self.expected("exclusion operator"))?
            .to_owned();
        self.skip();
        Ok(crate::ast_ddl::ExcludeElement { expr, operator })
    }
    fn key_columns(&mut self, column: bool, foreign: bool) -> Result<(Vec<String>, bool)> {
        if column {
            return Ok((vec![], false));
        }
        let mut temporal = false;
        let columns = self.parens(|p| {
            p.list(|p| {
                if temporal {
                    return Err(p.expected("period column to be last"));
                }
                // PERIOD is contextual: an ordinary column may still be named period.
                let period =
                    foreign && p.is_word("period") && !matches!(p.nth(1), T::RParen | T::Comma);
                if period {
                    p.skip();
                }
                let column = p.ident()?;
                temporal = period || !foreign && p.kw(K::Without);
                if temporal && !foreign {
                    p.need(K::Overlaps)?;
                }
                Ok(column)
            })
        })?;
        Ok((columns, temporal))
    }
    fn reference(&mut self, period: bool, column: bool) -> Result<(Reference, bool)> {
        let table = self.name()?;
        let (columns, referenced_period) = self.key_columns(!self.at(&T::LParen), true)?;
        let match_kind = if self.kw(K::Match) {
            Some(if self.kw(K::Full) {
                "FULL"
            } else if self.word("partial") {
                "PARTIAL"
            } else {
                self.need_word("simple")?;
                "SIMPLE"
            })
        } else {
            None
        };
        let (mut delete, mut delete_columns, mut update) = (None, Vec::new(), None);
        loop {
            let on_pos = self.position();
            if !self.kw(K::On) {
                break;
            }
            let is_delete = self.kw(K::Delete);
            let slot = if is_delete {
                &mut delete
            } else {
                self.need(K::Update)?;
                &mut update
            };
            if slot.is_some() {
                return Err(self.expected("non-duplicate referential action"));
            }
            let action = if self.kw(K::Cascade) {
                "CASCADE"
            } else if self.kw(K::Restrict) {
                "RESTRICT"
            } else if self.kw(K::No) {
                self.need(K::Action)?;
                "NO ACTION"
            } else {
                self.need(K::Set)?;
                if self.kw(K::Null) {
                    "SET NULL"
                } else {
                    self.need(K::Default)?;
                    "SET DEFAULT"
                }
            };
            if matches!(action, "SET NULL" | "SET DEFAULT") && self.at(&T::LParen) {
                if !is_delete {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                        format!(
                            "a column list with {action} is only supported for ON DELETE actions"
                        ),
                    )
                    .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                        position: Some(on_pos),
                        ..sylphx_pg_error::PgErrorDetail::default()
                    }));
                }
                delete_columns = self.parens(|p| p.list(Self::ident))?;
            }
            *slot = Some(action);
        }
        let (timing, enforced, not_valid) = self.constraint_properties(column, false)?;
        Ok((
            Reference {
                table,
                columns,
                period,
                referenced_period,
                delete,
                delete_columns,
                update,
                match_kind,
                deferrable: timing.is_some_and(|t| t != ConstraintTiming::NotDeferrable),
                initially_deferred: timing == Some(ConstraintTiming::InitiallyDeferred),
                enforced: enforced.unwrap_or(true),
            },
            not_valid,
        ))
    }

    // REFERENCES and ALTER CONSTRAINT use the same timing/enforcement grammar.
    // Do not consume a following inline NOT NULL as an attribute.
    pub(crate) fn constraint_properties(
        &mut self,
        column: bool,
        altering: bool,
    ) -> Result<(Option<ConstraintTiming>, Option<bool>, bool)> {
        let props = self.constraint_properties_with_pos(column, altering)?;
        Ok((
            props.timing,
            props.enforced.map(|(v, _)| v),
            props.not_valid,
        ))
    }

    fn constraint_properties_with_pos(
        &mut self,
        column: bool,
        altering: bool,
    ) -> Result<ConstraintProperties> {
        use sylphx_pg_error::{PgError, PgErrorDetail, SqlState};
        let (mut deferrable, mut initially_deferred, mut enforced) = (None, None, None);
        let mut enforced_pos = None;
        let mut not_valid = false;
        let properties_start = self.position();
        loop {
            let position = self.position();
            let at = |code, message| {
                PgError::error(code, message).with_diagnostics(PgErrorDetail {
                    position: Some(position),
                    ..PgErrorDetail::default()
                })
            };
            let (slot, value, is_enforced) = if self.kw(K::Deferrable) {
                (&mut deferrable, true, false)
            } else if self.is_kw(K::Not) && self.nth(1) == &T::Keyword(K::Deferrable) {
                self.skip();
                self.skip();
                (&mut deferrable, false, false)
            } else if self.word("enforced") {
                enforced_pos.get_or_insert(position);
                (&mut enforced, true, true)
            } else if self.is_kw(K::Not) && self.nth_word(1, "enforced") {
                enforced_pos.get_or_insert(position);
                self.skip();
                self.skip();
                (&mut enforced, false, true)
            } else if self.kw(K::Initially) {
                let deferred = self.kw(K::Deferred);
                if !deferred {
                    self.need(K::Immediate)?;
                }
                (&mut initially_deferred, deferred, false)
            } else if !column && self.is_kw(K::Not) && self.nth(1) == &T::Keyword(K::Valid) {
                self.skip();
                self.skip();
                not_valid = true;
                continue;
            } else {
                break;
            };
            if slot
                .replace(value)
                .is_some_and(|old| old != value || (!altering && is_enforced))
            {
                return Err(at(
                    SqlState::SYNTAX_ERROR,
                    if !altering && is_enforced {
                        "multiple ENFORCED/NOT ENFORCED clauses not allowed"
                    } else {
                        "conflicting constraint properties"
                    },
                ));
            }
            if initially_deferred == Some(true) && deferrable == Some(false) {
                return Err(at(
                    SqlState::SYNTAX_ERROR,
                    "constraint declared INITIALLY DEFERRED must be DEFERRABLE",
                ));
            }
        }
        if altering && not_valid {
            return Err(PgError::error(
                SqlState::FEATURE_NOT_SUPPORTED,
                "constraints cannot be altered to be NOT VALID",
            )
            .with_diagnostics(PgErrorDetail {
                position: Some(properties_start),
                ..PgErrorDetail::default()
            }));
        }
        let timing = match (deferrable, initially_deferred) {
            (None, None) => None,
            (_, Some(true)) => Some(ConstraintTiming::InitiallyDeferred),
            (Some(true), _) => Some(ConstraintTiming::InitiallyImmediate),
            _ => Some(ConstraintTiming::NotDeferrable),
        };
        Ok(ConstraintProperties {
            timing,
            enforced: enforced.map(|v| (v, enforced_pos.unwrap_or(properties_start))),
            not_valid,
        })
    }
}

struct ConstraintProperties {
    timing: Option<ConstraintTiming>,
    enforced: Option<(bool, std::num::NonZeroU32)>,
    not_valid: bool,
}
