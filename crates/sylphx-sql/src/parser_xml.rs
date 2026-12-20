//! SQL/XML scalar expression grammar.
use crate::{
    ast_expr::{Expr, XmlElement, XmlOption, XmlWhitespace},
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    // Check before consuming the identifier: quoted and schema-qualified
    // spellings remain ordinary function calls.
    pub(crate) fn xml_constructor(&mut self) -> Result<Option<Expr>> {
        if self.nth(1) != &T::LParen {
            return Ok(None);
        }
        if self.is_word("xmlattributes") {
            return Err(self.expected("XMLATTRIBUTES inside XMLELEMENT"));
        }
        if self.word("xmlparse") {
            return self.parens(|p| {
                let form = if p.word("document") {
                    XmlOption::Document
                } else if p.word("content") {
                    XmlOption::Content
                } else {
                    return Err(p.expected("DOCUMENT or CONTENT"));
                };
                let value = Box::new(p.xml_value()?);
                let whitespace = if p.word("preserve") {
                    Some(XmlWhitespace::Preserve)
                } else if p.word("strip") {
                    Some(XmlWhitespace::Strip)
                } else {
                    None
                };
                if whitespace.is_some() {
                    p.need_word("whitespace")?;
                }
                Ok(Some(Expr::XmlParse {
                    form,
                    value,
                    whitespace,
                }))
            });
        }
        if self.word("xmlforest") {
            return self
                .parens(Self::xml_named_values)
                .map(Expr::XmlForest)
                .map(Some);
        }
        if !self.word("xmlelement") {
            return Ok(None);
        }
        self.parens(|p| {
            p.need_word("name")?;
            let name = p.label()?;
            let mut attributes = Vec::new();
            let mut content = Vec::new();
            if p.eat(&T::Comma) {
                if p.word("xmlattributes") {
                    attributes = p.parens(Self::xml_named_values)?;
                    if p.eat(&T::Comma) {
                        content = p.list(Self::xml_value)?;
                    }
                } else {
                    content = p.list(Self::xml_value)?;
                }
            }
            Ok(Some(Expr::XmlElement(Box::new(XmlElement {
                name,
                attributes,
                content,
            }))))
        })
    }

    fn xml_value(&mut self) -> Result<Expr> {
        if self.at(&T::Star) {
            return Err(self.expected("XML value expression"));
        }
        self.expr()
    }

    fn xml_named_values(&mut self) -> Result<Vec<crate::ast::Item>> {
        self.list(|p| {
            let expr = p.xml_value()?;
            let alias = if p.kw(K::As) { Some(p.label()?) } else { None };
            Ok(crate::ast::Item { expr, alias })
        })
    }
}
