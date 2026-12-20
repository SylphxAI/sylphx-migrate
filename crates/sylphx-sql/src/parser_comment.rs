//! Scoped COMMENT ON object addresses.

use crate::{
    ast_comment::{Comment, CommentKind},
    ast_ddl::{Ddl, Object, ObjectKind},
    parser::{Parser, Result},
    token::Keyword as K,
};

impl Parser<'_> {
    pub(crate) fn security_label(&mut self) -> Result<Ddl> {
        use crate::ast_ddl::{SecurityLabel, SecurityLabelTarget};
        self.need(K::Security)?;
        self.need_word("label")?;
        let provider = if self.kw(K::For) {
            Some(
                if matches!(self.peek(), crate::token::TokenKind::StringLit(_)) {
                    self.string()?
                } else {
                    self.ident()?
                },
            )
        } else {
            None
        };
        self.need(K::On)?;
        let target = if self.kw(K::Table) {
            SecurityLabelTarget::Table(self.name()?)
        } else if self.kw(K::Role) {
            SecurityLabelTarget::Role(self.ident()?)
        } else {
            return Err(self.expected("TABLE or ROLE"));
        };
        self.need(K::Is)?;
        let label = if self.kw(K::Null) {
            None
        } else {
            Some(self.string()?)
        };
        Ok(Ddl::SecurityLabel(Box::new(SecurityLabel {
            provider,
            target,
            label,
        })))
    }

    pub(crate) fn comment(&mut self) -> Result<Ddl> {
        self.need(K::Comment)?;
        self.need(K::On)?;
        let mut on = None;
        let mut ty = None;
        let (kind, object) = if self.kw(K::Column) {
            let name = self.name()?;
            if !(2..=3).contains(&name.len()) {
                return Err(self.expected("qualified column name"));
            }
            (
                CommentKind::Column,
                Object {
                    name,
                    signature: None,
                    arg_modes: Vec::new(),
                },
            )
        } else if self.kw(K::Constraint) {
            let name = vec![self.ident()?];
            self.need(K::On)?;
            let kind = if self.word("domain") {
                CommentKind::DomainConstraint
            } else {
                CommentKind::Constraint
            };
            on = Some(self.name()?);
            (
                kind,
                Object {
                    name,
                    signature: None,
                    arg_modes: Vec::new(),
                },
            )
        } else if self.kw(K::Trigger) {
            let name = vec![self.ident()?];
            self.need(K::On)?;
            on = Some(self.name()?);
            (
                CommentKind::Trigger,
                Object {
                    name,
                    signature: None,
                    arg_modes: Vec::new(),
                },
            )
        } else if self.kw(K::Rule) {
            let name = vec![self.ident()?];
            self.need(K::On)?;
            on = Some(self.name()?);
            (
                CommentKind::Rule,
                Object {
                    name,
                    signature: None,
                    arg_modes: Vec::new(),
                },
            )
        } else if self.kw(K::Type) {
            ty = Some(self.type_name()?);
            (
                CommentKind::Type,
                Object {
                    name: vec![],
                    signature: None,
                    arg_modes: Vec::new(),
                },
            )
        } else if self.word("aggregate") {
            let object = self.object(ObjectKind::Aggregate)?;
            (CommentKind::Object(ObjectKind::Aggregate), object)
        } else if self.kw(K::Operator) {
            let op = self.ddl_operator_name(false)?;
            let mut sig = Vec::new();
            self.parens(|p| {
                let left = if p.kw(K::None) {
                    None
                } else {
                    Some(p.type_name()?)
                };
                if p.at(&crate::token::TokenKind::RParen) {
                    return Err(p.invalid_syntax("missing argument").with_hint(
                        "Use NONE to denote the missing argument of a unary operator.",
                    ));
                }
                p.require(&crate::token::TokenKind::Comma, ",")?;
                if p.kw(K::None) {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                        "postfix operators are not supported",
                    ));
                }
                let right = p.type_name()?;
                if let Some(l) = left {
                    sig.push(l);
                }
                sig.push(right);
                Ok(())
            })?;
            let mut name = Vec::new();
            if let Some(schema) = op.schema {
                name.push(schema);
            }
            name.push(op.symbol);
            (
                CommentKind::Object(ObjectKind::Operator),
                Object {
                    name,
                    signature: Some(sig),
                    arg_modes: Vec::new(),
                },
            )
        } else if self.word("conversion") {
            let object = self.object(ObjectKind::Conversion)?;
            (CommentKind::Object(ObjectKind::Conversion), object)
        } else if self.word("statistics") {
            let object = self.object(ObjectKind::Statistics)?;
            (CommentKind::Object(ObjectKind::Statistics), object)
        } else if self.word("large") {
            self.need_word("object")?;
            let object = self.object(ObjectKind::LargeObject)?;
            (CommentKind::Object(ObjectKind::LargeObject), object)
        } else if self.word("event") {
            self.need(K::Trigger)?;
            let name = vec![self.ident()?];
            (
                CommentKind::EventTrigger,
                Object {
                    name,
                    signature: None,
                    arg_modes: Vec::new(),
                },
            )
        } else if self.word("subscription") {
            let name = vec![self.ident()?];
            (
                CommentKind::Subscription,
                Object {
                    name,
                    signature: None,
                    arg_modes: Vec::new(),
                },
            )
        } else if self.word("publication") {
            let name = vec![self.ident()?];
            (
                CommentKind::Publication,
                Object {
                    name,
                    signature: None,
                    arg_modes: Vec::new(),
                },
            )
        } else if self.word("database") {
            let name = vec![self.ident()?];
            (
                CommentKind::Database,
                Object {
                    name,
                    signature: None,
                    arg_modes: Vec::new(),
                },
            )
        } else if self.kw(K::Foreign) {
            let kind = if self.kw(K::Table) {
                ObjectKind::ForeignTable
            } else {
                self.foreign_data_wrapper()?;
                ObjectKind::ForeignDataWrapper
            };
            let object = self.object(kind)?;
            (CommentKind::Object(kind), object)
        } else if self.word("server") {
            let object = self.object(ObjectKind::ForeignServer)?;
            (CommentKind::Object(ObjectKind::ForeignServer), object)
        } else {
            let kind = [
                (K::Table, ObjectKind::Table),
                (K::View, ObjectKind::View),
                (K::Index, ObjectKind::Index),
                (K::Sequence, ObjectKind::Sequence),
                (K::Function, ObjectKind::Function),
                (K::Procedure, ObjectKind::Procedure),
                (K::Schema, ObjectKind::Schema),
                (K::Role, ObjectKind::Role),
                (K::Domain, ObjectKind::Domain),
            ]
            .into_iter()
            .find_map(|(word, kind)| self.kw(word).then_some(kind))
            .ok_or_else(|| self.expected("COMMENT object type"))?;
            let object = self.object(kind)?;
            (CommentKind::Object(kind), object)
        };
        self.need(K::Is)?;
        let text = if self.kw(K::Null) {
            None
        } else {
            Some(self.string()?)
        };
        Ok(Ddl::Comment(Box::new(Comment {
            kind,
            object,
            on,
            ty,
            text,
        })))
    }
}
