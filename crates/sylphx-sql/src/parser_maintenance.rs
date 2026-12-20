use crate::{
    ast_maintenance::{Maintenance, MaintenanceOption, MaintenanceRelation, MaintenanceValue},
    deparse::Writer,
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn maintenance(&mut self) -> Result<Maintenance> {
        let vacuum = self.kw(K::Vacuum);
        if !vacuum {
            self.need(K::Analyze)?;
        }
        let options = if self.at(&T::LParen) {
            self.parens(|p| p.list(Self::maintenance_option))?
        } else {
            (if vacuum {
                &(["full", "freeze", "verbose", "analyze"])[..]
            } else {
                &["verbose"]
            })
            .iter()
            .filter(|word| self.word(word))
            .map(|name| MaintenanceOption {
                position: None,
                name: (*name).into(),
                value: None,
            })
            .collect()
        };
        let relations = if self.at(&T::Semi) || self.at(&T::Eof) {
            Vec::new()
        } else {
            self.list(|p| {
                let (name, only) = p.relation_name()?;
                Ok(MaintenanceRelation {
                    name,
                    only,
                    columns: p.columns()?,
                })
            })?
        };
        Ok(Maintenance {
            vacuum,
            options,
            relations,
        })
    }

    fn maintenance_option(&mut self) -> Result<MaintenanceOption> {
        let position = Some(self.position());
        let name = if self.kw(K::Analyze) {
            "analyze".into()
        } else {
            self.ident()?
        };
        let value = if self.at(&T::Comma) || self.at(&T::RParen) {
            None
        } else {
            let sign = if self.eat(&T::Minus) {
                "-"
            } else if self.eat(&T::Plus) {
                "+"
            } else {
                ""
            };
            let value = match self.peek() {
                T::IntLit(_) | T::FloatLit(_) => {
                    let (T::IntLit(s) | T::FloatLit(s)) = self.bump() else {
                        unreachable!()
                    };
                    MaintenanceValue::Number(format!("{sign}{s}"))
                }
                T::StringLit(_) if sign.is_empty() => MaintenanceValue::Text(self.string()?),
                T::Keyword(K::True | K::False | K::On) if sign.is_empty() => {
                    MaintenanceValue::Text(self.label()?)
                }
                _ if sign.is_empty() => MaintenanceValue::Text(self.ident()?),
                _ => return Err(self.expected("numeric option value")),
            };
            Some(value)
        };
        Ok(MaintenanceOption {
            position,
            name,
            value,
        })
    }
}

impl Writer<'_> {
    pub(crate) fn maintenance(&mut self, spec: &Maintenance) {
        self.push(if spec.vacuum { "VACUUM" } else { "ANALYZE" });
        if !spec.options.is_empty() {
            self.push(" (");
            self.list(&spec.options, |w, opt| {
                w.ident(&opt.name);
                if let Some(value) = &opt.value {
                    w.push(" ");
                    match value {
                        MaintenanceValue::Text(s) => w.text(s),
                        MaintenanceValue::Number(s) => w.push(s),
                    }
                }
            });
            self.push(")");
        }
        if !spec.relations.is_empty() {
            self.push(" ");
            self.list(&spec.relations, |w, rel| {
                if rel.only {
                    w.push("ONLY ");
                }
                w.name(&rel.name);
                w.columns(&rel.columns);
            });
        }
    }
}
