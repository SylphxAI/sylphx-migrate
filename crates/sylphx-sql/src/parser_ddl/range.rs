//! CREATE TYPE ... AS RANGE options.

use crate::{
    ast::{Name, TypeName},
    ast_ddl::{CreateRange, Ddl, RangeOption},
    parser::{Parser, Result},
    token::TokenKind as T,
};

impl Parser<'_> {
    pub(super) fn create_range(&mut self, name: Name) -> Result<Ddl> {
        let options = self.parens(|p| p.list(Self::range_option))?;
        if !options.iter().any(|o| matches!(o, RangeOption::Subtype(_))) {
            return Err(self.expected("SUBTYPE in range definition"));
        }
        Ok(Ddl::CreateRange(Box::new(CreateRange { name, options })))
    }

    fn range_option(&mut self) -> Result<RangeOption> {
        let key = self.label()?;
        self.require(&T::Eq, "'='")?;
        let option = match key.as_str() {
            "subtype" => {
                let ty = if matches!(self.peek(), T::StringLit(_)) {
                    TypeName {
                        position: Some(self.position()),
                        cast_position: None,
                        name: vec![self.string()?],
                        builtin: false,
                        modifiers: vec![],
                        array: vec![],
                        suffix: None,
                    }
                } else {
                    self.type_name()?
                };
                return Ok(RangeOption::Subtype(ty));
            }
            "subtype_opclass" => RangeOption::SubtypeOpclass,
            "collation" => RangeOption::Collation,
            "canonical" => RangeOption::Canonical,
            "subtype_diff" => RangeOption::SubtypeDiff,
            "multirange_type_name" => RangeOption::MultirangeTypeName,
            _ => return Err(self.expected("range type option")),
        };
        // PostgreSQL also accepts a string literal as a single name component.
        let name = if matches!(self.peek(), T::StringLit(_)) {
            vec![self.string()?]
        } else {
            self.name()?
        };
        Ok(option(name))
    }
}
