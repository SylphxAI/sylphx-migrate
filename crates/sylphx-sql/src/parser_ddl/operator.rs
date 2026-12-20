use super::*;
use crate::{ast_expr::OperatorName, parser_expr::symbolic_operator};

impl Parser<'_> {
    pub(crate) fn ddl_operator_name(&mut self, allow_wrapper: bool) -> Result<OperatorName> {
        if allow_wrapper && self.is_kw(K::Operator) {
            return self.explicit_operator();
        }
        let schema = if self.can_ident() && symbolic_operator(self.peek()).is_none() {
            let schema = self.ident()?;
            self.require(&T::Dot, ".")?;
            Some(schema)
        } else {
            None
        };
        let symbol = symbolic_operator(self.peek())
            .ok_or_else(|| self.expected("operator symbol"))?
            .to_owned();
        let mut name = self.bare_operator(symbol);
        name.schema = schema;
        Ok(name)
    }

    pub(super) fn create_operator(&mut self) -> Result<Ddl> {
        let name = self.ddl_operator_name(false)?;
        let mut function = Vec::new();
        let mut commutator = None;
        let mut negator = None;
        let mut hashes = false;
        let mut merges = false;
        let mut restrict = None;
        let mut join = None;
        let mut left = None;
        let mut right = None;
        let mut unrecognized = Vec::new();
        self.parens(|p| {
            loop {
                let attr = if p.kw(K::Function) {
                    "function".into()
                } else if p.kw(K::Join) {
                    "join".into()
                } else {
                    p.ident()?
                };
                match attr.as_str() {
                    "leftarg" if left.is_none() => {
                        p.require(&T::Eq, "=")?;
                        if p.word("setof") {
                            let _ = p.type_name()?;
                            return Err(sylphx_pg_error::PgError::error(
                                sylphx_pg_error::SqlState::INVALID_FUNCTION_DEFINITION,
                                "SETOF type not allowed for operator argument",
                            ));
                        }
                        left = Some(p.type_name()?);
                    }
                    "rightarg" if right.is_none() => {
                        p.require(&T::Eq, "=")?;
                        if p.word("setof") {
                            let _ = p.type_name()?;
                            return Err(sylphx_pg_error::PgError::error(
                                sylphx_pg_error::SqlState::INVALID_FUNCTION_DEFINITION,
                                "SETOF type not allowed for operator argument",
                            ));
                        }
                        right = Some(p.type_name()?);
                    }
                    "procedure" | "function" if function.is_empty() => {
                        p.require(&T::Eq, "=")?;
                        function = p.name()?;
                    }
                    "commutator" if commutator.is_none() => {
                        p.require(&T::Eq, "=")?;
                        commutator = Some(p.ddl_operator_name(true)?);
                    }
                    "negator" if negator.is_none() => {
                        p.require(&T::Eq, "=")?;
                        negator = Some(p.ddl_operator_name(true)?);
                    }
                    "restrict" if restrict.is_none() => {
                        p.require(&T::Eq, "=")?;
                        restrict = Some(p.name()?);
                    }
                    "join" if join.is_none() => {
                        p.require(&T::Eq, "=")?;
                        join = Some(p.name()?);
                    }
                    "sort1" | "sort2" | "ltcmp" | "gtcmp" => {
                        if p.eat(&T::Eq) {
                            let _ = p.ddl_operator_name(true)?;
                        }
                    }
                    "hashes" if !hashes => hashes = true,
                    "merges" if !merges => merges = true,
                    other => {
                        unrecognized.push(other.to_owned());
                        if p.eat(&T::Eq) {
                            if p.is_kw(K::Operator) {
                                let _ = p.explicit_operator()?;
                            } else if matches!(p.peek(), T::StringLit(_)) {
                                let _ = p.string()?;
                            } else if crate::parser_expr::symbolic_operator(p.peek()).is_some() {
                                p.skip();
                            } else {
                                let _ = p.type_name()?;
                            }
                        }
                    }
                }
                if !p.eat(&T::Comma) {
                    return Ok(());
                }
            }
        })?;
        let args = (left, right);
        Ok(Ddl::CreateOperator(Box::new(CreateOperator {
            name,
            args,
            function,
            commutator,
            negator,
            hashes,
            merges,
            restrict,
            join,
            unrecognized,
        })))
    }

    pub(super) fn alter_operator(&mut self) -> Result<Ddl> {
        if self.word("class") {
            let name = self.name()?;
            self.need(K::Using)?;
            let method = self.ident()?;
            let action = self.alter_object_action()?;
            return Ok(Ddl::AlterOperatorClass {
                name,
                method,
                action,
            });
        }
        if self.word("family") {
            let name = self.name()?;
            self.need(K::Using)?;
            let method = self.ident()?;
            let action = if self.kw(K::Add) {
                let entries = self.list(|p| {
                    if p.kw(K::Operator) {
                        let strategy = p.sequence_integer()?;
                        let operator = p.ddl_operator_name(true)?;
                        let args = if p.at(&T::LParen) {
                            Some(p.parens(|p| {
                                let left = p.type_name()?;
                                p.require(&T::Comma, ",")?;
                                Ok((left, p.type_name()?))
                            })?)
                        } else {
                            None
                        };
                        let order_by = if p.kw(K::For) {
                            if p.kw(K::Order) {
                                p.need(K::By)?;
                                Some(p.name()?)
                            } else {
                                p.need_word("search")?;
                                None
                            }
                        } else {
                            None
                        };
                        return Ok(OpFamilyAddEntry::Operator {
                            strategy,
                            operator,
                            args,
                            order_by,
                        });
                    }
                    if p.word("storage") {
                        return Ok(OpFamilyAddEntry::Storage(p.type_name()?));
                    }
                    p.need(K::Function)?;
                    let strategy = p.sequence_integer()?;
                    let types = if p.at(&T::LParen) {
                        Some(p.parens(|p| p.list(Self::type_name))?)
                    } else {
                        None
                    };
                    let fn_name = p.name()?;
                    let signature = p.parens(|p| {
                        if p.at(&T::RParen) {
                            Ok(Vec::new())
                        } else {
                            p.list(Self::type_name)
                        }
                    })?;
                    Ok(OpFamilyAddEntry::Function {
                        strategy,
                        types,
                        function: Object {
                            name: fn_name,
                            signature: Some(signature),
                            arg_modes: Vec::new(),
                        },
                    })
                })?;
                AlterOpFamilyAction::Add(entries)
            } else if self.kw(K::Drop) {
                let entries = self.list(|p| {
                    if p.kw(K::Operator) {
                        let strategy = p.sequence_integer()?;
                        let types = p.parens(|p| p.list(Self::type_name))?;
                        return Ok(OpFamilyDropEntry::Operator(strategy, types));
                    }
                    p.need(K::Function)?;
                    let strategy = p.sequence_integer()?;
                    let types = p.parens(|p| p.list(Self::type_name))?;
                    Ok(OpFamilyDropEntry::Function(strategy, types))
                })?;
                AlterOpFamilyAction::Drop(entries)
            } else {
                AlterOpFamilyAction::Meta(self.alter_object_action()?)
            };
            return Ok(Ddl::AlterOperatorFamily {
                name,
                method,
                action,
            });
        }
        let name = self.ddl_operator_name(false)?;
        let args = self.parens(|p| {
            let left = if p.kw(K::None) {
                None
            } else {
                Some(p.type_name()?)
            };
            p.require(&T::Comma, ",")?;
            Ok((left, p.type_name()?))
        })?;
        if self.is_kw(K::Owner) || (self.is_kw(K::Set) && self.nth(1) == &T::Keyword(K::Schema)) {
            let action = self.alter_object_action()?;
            return Ok(Ddl::AlterOperatorMeta { name, args, action });
        }
        self.need(K::Set)?;
        let options = self.parens(|p| {
            p.list(|p| {
                let attr = if p.kw(K::Join) {
                    "join".into()
                } else if p.kw(K::Restrict) {
                    "restrict".into()
                } else {
                    p.ident()?
                };
                let value = if !p.eat(&T::Eq) {
                    AlterOperatorValue::Bool(true)
                } else if p.kw(K::None) {
                    AlterOperatorValue::None
                } else if p.kw(K::True) {
                    AlterOperatorValue::Bool(true)
                } else if p.kw(K::False) {
                    AlterOperatorValue::Bool(false)
                } else if matches!(attr.as_str(), "commutator" | "negator")
                    || p.is_kw(K::Operator)
                    || crate::parser_expr::symbolic_operator(p.peek()).is_some()
                {
                    AlterOperatorValue::Operator(p.ddl_operator_name(true)?)
                } else {
                    AlterOperatorValue::Name(p.name()?)
                };
                Ok((attr, value))
            })
        })?;
        Ok(Ddl::AlterOperator(Box::new(AlterOperator {
            name,
            args,
            options,
        })))
    }

    pub(super) fn create_operator_class(&mut self) -> Result<Ddl> {
        let name = self.name()?;
        let default = self.kw(K::Default);
        self.need(K::For)?;
        self.need(K::Type)?;
        let input = self.type_name()?;
        self.need(K::Using)?;
        let method = self.ident()?;
        let family = if self.word("family") {
            Some(self.name()?)
        } else {
            None
        };
        self.need(K::As)?;
        let entries = self.list(|p| {
            if p.kw(K::Operator) {
                let n = p.sequence_integer()?;
                let operator = p.ddl_operator_name(true)?;
                let args = if p.at(&T::LParen) {
                    Some(p.parens(|p| {
                        let left = p.type_name()?;
                        p.require(&T::Comma, ",")?;
                        Ok((left, p.type_name()?))
                    })?)
                } else {
                    None
                };
                return Ok(OperatorClassEntry::Operator(n, operator, args));
            }
            if p.word("storage") {
                return Ok(OperatorClassEntry::Storage(p.type_name()?));
            }
            p.need(K::Function)?;
            let n = p.sequence_integer()?;
            let name = p.name()?;
            let signature = p.parens(|p| p.list(Self::type_name))?;
            Ok(OperatorClassEntry::Function(
                n,
                Object {
                    name,
                    signature: Some(signature),
                    arg_modes: Vec::new(),
                },
            ))
        })?;
        Ok(Ddl::CreateOperatorClass(Box::new(CreateOperatorClass {
            name,
            default,
            input,
            method,
            family,
            entries,
        })))
    }

    pub(super) fn drop_operator(&mut self) -> Result<Ddl> {
        let if_exists = self.if_exists()?;
        let objects = self.list(|p| {
            let name = p.ddl_operator_name(false)?;
            let args = p.parens(|p| {
                let left = if p.kw(K::None) {
                    None
                } else {
                    Some(p.type_name()?)
                };
                if p.at(&T::RParen) {
                    return Err(p.invalid_syntax("missing argument").with_hint(
                        "Use NONE to denote the missing argument of a unary operator.",
                    ));
                }
                p.require(&T::Comma, ",")?;
                if p.kw(K::None) {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                        "postfix operators are not supported",
                    ));
                }
                Ok((left, p.type_name()?))
            })?;
            Ok((name, args))
        })?;
        Ok(Ddl::DropOperator(Box::new(DropOperator {
            if_exists,
            objects,
            cascade: self.cascade(),
        })))
    }
}
