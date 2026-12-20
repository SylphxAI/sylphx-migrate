//! SQL-standard scalar string forms normalized to pg_catalog argument order.
use crate::{
    ast::TypeName,
    ast_expr::{Call, Expr, Literal},
    parser::{Parser, Result},
    parser_expr::{IS, PREDICATE},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn string_function(&mut self, keyword: K) -> Result<Expr> {
        let position = self.position();
        self.skip();
        let (name, args, special) = self.parens(|p| match keyword {
            K::Position => {
                // IN separates operands here, not an IN predicate.
                let needle = p.bp(PREDICATE, true)?;
                p.need(K::In)?;
                let haystack = p.bp(IS, true)?;
                Ok(("position", vec![haystack, needle], true))
            }
            K::Trim => p.trim_args().map(|(name, args)| (name, args, true)),
            K::Substring => {
                let (args, special) = p.substring_args()?;
                Ok(("substring", args, special))
            }
            _ => unreachable!(),
        })?;
        Ok(Expr::Call(Call::simple(
            vec![name.into()],
            args,
            position,
            special,
        )))
    }

    pub(crate) fn normalize_call(&mut self) -> Result<Expr> {
        let position = self.position();
        self.skip();
        self.parens(|p| {
            let input = p.expr()?;
            let form = if p.eat(&T::Comma) {
                p.take_normalization_form()?
            } else {
                "NFC"
            };
            Ok(normalization_call("normalize", input, form, position))
        })
    }

    pub(crate) fn normalized_predicate(&mut self, input: Expr, negated: bool) -> Result<Expr> {
        let position = self.position();
        let form = if self.normalization_form().is_some() {
            self.take_normalization_form()?
        } else {
            "NFC"
        };
        if !self.word("normalized") {
            return Err(self.expected("NORMALIZED"));
        }
        let check = normalization_call("is_normalized", input, form, position);
        Ok(if negated {
            Expr::Unary("NOT", Box::new(check))
        } else {
            check
        })
    }

    pub(crate) fn normalization_form(&self) -> Option<&'static str> {
        [
            ("nfc", "NFC"),
            ("nfd", "NFD"),
            ("nfkc", "NFKC"),
            ("nfkd", "NFKD"),
        ]
        .into_iter()
        .find_map(|(token, form)| self.is_word(token).then_some(form))
    }

    fn take_normalization_form(&mut self) -> Result<&'static str> {
        let form = self
            .normalization_form()
            .ok_or_else(|| self.expected("normalization form"))?;
        self.skip();
        Ok(form)
    }

    fn substring_args(&mut self) -> Result<(Vec<Expr>, bool)> {
        if self.at(&T::RParen) {
            return Ok((vec![], false));
        }
        let mut args = vec![self.expr()?];
        let mut sql = false;
        if self.eat(&T::Comma) {
            args.extend(self.list(Self::expr)?);
        } else if self.kw(K::Similar) {
            sql = true;
            args.push(self.expr()?);
            self.need(K::Escape)?;
            args.push(self.expr()?);
        } else if self.kw(K::From) {
            sql = true;
            args.push(self.expr()?);
            if self.kw(K::For) {
                args.push(self.expr()?);
            }
        } else if self.kw(K::For) {
            sql = true;
            let count = self.expr()?;
            if self.kw(K::From) {
                args.extend([self.expr()?, count]);
            } else {
                // PG's FOR-only form always denotes a length, never a regex.
                // Explicitly coerce it before substring overload resolution.
                let int4 = TypeName {
                    position: None,
                    cast_position: None,
                    name: vec!["pg_catalog".into(), "int4".into()],
                    builtin: false,
                    modifiers: Vec::new(),
                    array: Vec::new(),
                    suffix: None,
                };
                args.push(Expr::Literal(Literal::Integer("1".into())));
                args.push(Expr::Cast(Box::new(count), Box::new(int4)));
            }
        }
        Ok((args, sql))
    }

    fn trim_args(&mut self) -> Result<(&'static str, Vec<Expr>)> {
        let name = if self.kw(K::Leading) {
            "ltrim"
        } else if self.kw(K::Trailing) {
            "rtrim"
        } else {
            self.kw(K::Both);
            "btrim"
        };
        if self.kw(K::From) {
            return Ok((name, self.list(Self::expr)?));
        }
        let first = self.expr()?;
        if self.kw(K::From) {
            let mut args = vec![self.expr()?, first];
            while self.eat(&T::Comma) {
                args.push(self.expr()?);
            }
            Ok((name, args))
        } else if self.eat(&T::Comma) {
            let mut args = vec![first];
            args.extend(self.list(Self::expr)?);
            Ok((name, args))
        } else {
            Ok((name, vec![first]))
        }
    }
}

// Lower to a qualified catalog call. This also survives deparsing to stored
// SQL and rebinding under a different search_path, without changing the AST.
fn normalization_call(name: &str, input: Expr, form: &str, position: std::num::NonZeroU32) -> Expr {
    let args = vec![input, Expr::Literal(Literal::Text(form.into()))];
    Expr::Call(Call::simple(
        vec!["pg_catalog".into(), name.into()],
        args,
        position,
        false,
    ))
}
