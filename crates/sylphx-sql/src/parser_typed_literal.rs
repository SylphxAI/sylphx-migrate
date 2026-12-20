//! PostgreSQL's prefix type-name constants, sharing type heads with casts.

use crate::{
    ast_expr::{Expr, Literal},
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn typed_literal(&mut self) -> Result<Option<Expr>> {
        let Some(first) = self.typed_literal_start() else {
            return Ok(None);
        };
        let mut ty = self.type_head()?;
        // SQL spellings with no precision production cannot accept modifiers
        // the way generic catalog names (and their quoted forms) can.
        if !ty.modifiers.is_empty() {
            match first {
                "bigint" | "boolean" | "double" | "int" | "integer" | "real" | "smallint"
                | "json" => return Err(self.expected("a type name without modifiers")),
                "char" | "character" | "varchar" | "float" | "interval" | "time" | "timestamp"
                    if !matches!(&ty.modifiers[..], [Expr::Literal(Literal::Integer(_))]) =>
                {
                    return Err(self.expected("a single integer type modifier"));
                }
                _ => {}
            }
        }
        if first == "float" {
            ty.name[0] = match ty.modifiers.as_slice() {
                [] => "float8",
                [Expr::Literal(Literal::Integer(bits))] => match parse_precision(bits) {
                    Some(1..=24) => "float4",
                    Some(25..=53) => "float8",
                    _ => return Err(self.expected("float precision from 1 to 53")),
                },
                _ => unreachable!("validated integer modifier"),
            }
            .into();
            ty.builtin = ty.name[0] == "float8";
            ty.modifiers.clear();
        }
        if first == "interval" && ty.suffix.is_some() {
            return Err(self.expected("an interval literal followed by its field range"));
        }
        let text = self.text_literal()?;
        if first == "interval" && ty.modifiers.is_empty() {
            ty.suffix = self.interval_suffix(&mut ty.modifiers)?;
        }
        Ok(Some(Expr::TypedLiteral(text, Box::new(ty))))
    }

    // The shared prefix with a column reference or a function call cannot be
    // disambiguated until the following string token. Inspect tokens rather
    // than parsing and rewinding: that would reparse nested function arguments
    // and spend their shared expression budget twice.
    fn typed_literal_start(&self) -> Option<&'static str> {
        if !self.can_ident() {
            return None;
        }
        let mut n = 1;
        let first = match self.peek() {
            T::Keyword(k) => k.as_str(),
            _ => "",
        };
        let simple = self.nth(n) != &T::Dot;
        while self.nth(n) == &T::Dot {
            if !matches!(self.nth(n + 1), T::Ident { .. } | T::Keyword(_)) {
                return None;
            }
            n += 2;
        }
        let first = if simple { first } else { "" };
        if matches!(
            (first, self.nth(n)),
            ("double", T::Keyword(K::Precision))
                | ("char" | "character" | "bit", T::Keyword(K::Varying))
        ) {
            n += 1;
        }
        if self.nth(n) == &T::LParen {
            n = self.after_parens(n)?;
        }
        if matches!(first, "time" | "timestamp")
            && matches!(self.nth(n), T::Keyword(K::With | K::Without))
            && self.nth(n + 1) == &T::Keyword(K::Time)
            && self.nth(n + 2) == &T::Keyword(K::Zone)
        {
            n += 3;
        }
        matches!(self.nth(n), T::StringLit(_)).then_some(first)
    }
}

pub(crate) fn parse_precision(text: &str) -> Option<u32> {
    let (digits, radix) = match text.get(..2) {
        Some("0b" | "0B") => (&text[2..], 2),
        Some("0o" | "0O") => (&text[2..], 8),
        Some("0x" | "0X") => (&text[2..], 16),
        _ => (text, 10),
    };
    u32::from_str_radix(digits, radix).ok()
}
