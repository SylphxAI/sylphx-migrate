//! SQL/XML table expressions.
use crate::{
    ast_query::{XmlPassing, XmlTable, XmlTableColumn},
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn xml_table(&mut self) -> Result<XmlTable> {
        let namespaces = if self.word("xmlnamespaces") {
            let entries = self.parens(|p| {
                p.list(|p| {
                    if p.kw(K::Default) {
                        return Ok((p.restricted_expr()?, None));
                    }
                    let uri = p.restricted_expr()?;
                    p.need(K::As)?;
                    Ok((uri, Some(p.label()?)))
                })
            })?;
            self.require(&T::Comma, "','")?;
            entries
        } else {
            Vec::new()
        };
        let row = self.xml_operand()?;
        self.need_word("passing")?;
        let before = self.xml_passing()?;
        let document = self.xml_operand()?;
        let after = self.xml_passing()?;
        self.need(K::Columns)?;
        let columns = self.list(Self::xml_column)?;
        Ok(XmlTable {
            namespaces,
            row,
            before,
            document,
            after,
            columns,
        })
    }

    fn xml_passing(&mut self) -> Result<Option<XmlPassing>> {
        if !self.kw(K::By) {
            Ok(None)
        } else if self.word("ref") {
            Ok(Some(XmlPassing::Ref))
        } else {
            self.need(K::Value)?;
            Ok(Some(XmlPassing::Value))
        }
    }

    fn xml_column(&mut self) -> Result<XmlTableColumn> {
        let name = self.ident()?;
        if self.kw(K::For) {
            self.need(K::Ordinality)?;
            return Ok(XmlTableColumn::Ordinality(name));
        }
        let ty = Box::new(self.type_name()?);
        let (mut path, mut default, mut nullable) = (None, None, None);
        loop {
            if path.is_none() && self.kw(K::Path) {
                path = Some(Box::new(self.restricted_expr()?));
            } else if default.is_none() && self.kw(K::Default) {
                default = Some(Box::new(self.restricted_expr()?));
            } else if nullable.is_none() && (self.is_kw(K::Not) || self.is_kw(K::Null)) {
                nullable = Some(!self.kw(K::Not));
                self.need(K::Null)?;
            } else {
                break;
            }
        }
        Ok(XmlTableColumn::Value {
            name,
            ty,
            path,
            default,
            nullable,
        })
    }
}
