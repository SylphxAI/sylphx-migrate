use super::*;

impl Parser<'_> {
    pub(super) fn create_table(
        &mut self,
        persistence: Option<&'static str>,
    ) -> Result<CreateTable> {
        let if_not_exists = self.if_absent()?;
        let name_position = Some(self.position());
        let name = self.ddl_target()?;
        let (parent, of_type) = if self.kw(K::Partition) {
            self.need_word("of")?;
            (Some(self.name()?), None)
        } else if self.word("of") {
            let pos = self.position();
            let name = self.name()?;
            (
                None,
                Some(TypeName {
                    position: Some(pos),
                    cast_position: None,
                    name,
                    builtin: false,
                    modifiers: Vec::new(),
                    array: Vec::new(),
                    suffix: None,
                }),
            )
        } else {
            (None, None)
        };
        let elements = if (parent.is_some() || of_type.is_some()) && !self.at(&T::LParen) {
            Vec::new()
        } else {
            self.parens(|p| {
                if p.at(&T::RParen) {
                    return Ok(vec![]);
                }
                p.list(|p| {
                    if p.table_constraint_start() {
                        p.constraint(false).map(TableElement::Constraint)
                    } else if parent.is_some() || of_type.is_some() {
                        p.partition_column()
                    } else if p.kw(K::Like) {
                        p.table_like()
                    } else {
                        p.column().map(TableElement::Column)
                    }
                })
            })?
        };
        let partition_of = parent
            .map(|parent| {
                let (bound, bound_position, list_positions) = self.partition_bound_located()?;
                Ok(PartitionOf {
                    parent,
                    bound,
                    bound_position,
                    list_positions,
                })
            })
            .transpose()?;
        let inherits = if partition_of.is_none() && self.kw(K::Inherits) {
            self.parens(|p| p.list(Self::name))?
        } else {
            vec![]
        };
        let mut invalid_partition_strategy = None;
        let partition = if self.kw(K::Partition) {
            self.need(K::By)?;
            let strat_pos = self.position();
            let method = if self.word("range") {
                "RANGE"
            } else if self.word("hash") {
                "HASH"
            } else if self.word("list") {
                "LIST"
            } else {
                let bad = self.ident()?;
                invalid_partition_strategy = Some((bad, Some(strat_pos)));
                "RANGE"
            };
            let keys = self.parens(|p| {
                p.list(|p| {
                    let position = Some(p.position());
                    let expr = p.expr()?;
                    let class = p.can_ident().then(|| p.name()).transpose()?;
                    Ok(PartitionKey {
                        expr,
                        class,
                        position,
                    })
                })
            })?;
            Some((method, keys))
        } else {
            None
        };
        let method = if self.kw(K::Using) {
            Some(self.ident()?)
        } else {
            None
        };
        let options = if self.kw(K::With) {
            self.parens(|p| p.list(Self::reloption))?
        } else {
            if self.kw(K::Without) {
                self.need(K::Oids)?;
            }
            vec![]
        };
        let (on_commit_explicit, on_commit_delete_rows, on_commit_drop) = self.on_commit()?;
        Ok(CreateTable {
            if_not_exists,
            persistence,
            name,
            name_position,
            elements,
            method,
            inherits,
            partition,
            invalid_partition_strategy,
            partition_of,
            of_type,
            on_commit_explicit,
            on_commit_delete_rows,
            on_commit_drop,
            options,
            tablespace: self.kw(K::Tablespace).then(|| self.ident()).transpose()?,
        })
    }

    pub(crate) fn on_commit(&mut self) -> Result<(bool, bool, bool)> {
        if !self.kw(K::On) {
            return Ok((false, false, false));
        }
        self.need(K::Commit)?;
        if self.word("preserve") {
            self.need(K::Rows)?;
            Ok((true, false, false))
        } else if self.kw(K::Drop) {
            Ok((true, false, true))
        } else {
            self.need(K::Delete)?;
            self.need(K::Rows)?;
            Ok((true, true, false))
        }
    }
    pub(super) fn partition_bound_located(
        &mut self,
    ) -> Result<(
        PartitionBound,
        Option<std::num::NonZeroU32>,
        Vec<std::num::NonZeroU32>,
    )> {
        let def_pos = self.position();
        if self.kw(K::Default) {
            return Ok((PartitionBound::Default, Some(def_pos), Vec::new()));
        }
        self.need(K::For)?;
        self.need(K::Values)?;
        let kind_pos = self.position();
        if self.kw(K::From) {
            let (min, min_pos): (Vec<_>, Vec<_>) = self
                .parens(|p| {
                    p.list(|p| {
                        let pos = p.position();
                        Ok((p.expr()?, pos))
                    })
                })?
                .into_iter()
                .unzip();
            self.need(K::To)?;
            let (max, max_pos): (Vec<_>, Vec<_>) = self
                .parens(|p| {
                    p.list(|p| {
                        let pos = p.position();
                        Ok((p.expr()?, pos))
                    })
                })?
                .into_iter()
                .unzip();
            return Ok((
                PartitionBound::Range(min, max, min_pos, max_pos),
                Some(kind_pos),
                Vec::new(),
            ));
        }
        if self.kw(K::In) {
            let (values, positions): (Vec<_>, Vec<_>) = self
                .parens(|p| {
                    p.list(|p| {
                        let start_idx = p.pos;
                        let pos = p.position();
                        let expr = p.expr()?;
                        let pos = if matches!(expr, crate::ast_expr::Expr::Collate(..)) {
                            p.find_keyword_position(start_idx, p.pos, K::Collate)
                                .unwrap_or(pos)
                        } else {
                            pos
                        };
                        Ok((expr, pos))
                    })
                })?
                .into_iter()
                .unzip();
            return Ok((PartitionBound::List(values), Some(kind_pos), positions));
        }
        self.need(K::With)?;
        let bound = self.parens(|p| {
            let mut modulus = None;
            let mut remainder = None;
            for i in 0..2 {
                if i != 0 && !p.eat(&T::Comma) {
                    return Err(p.expected("comma"));
                }
                let slot = if p.word("modulus") {
                    &mut modulus
                } else {
                    p.need_word("remainder")?;
                    &mut remainder
                };
                if slot.is_some() {
                    return Err(p.expected("MODULUS and REMAINDER"));
                }
                let negative = p.eat(&T::Minus);
                let T::IntLit(text) = p.peek() else {
                    return Err(p.expected("integer"));
                };
                let text = if negative {
                    format!("-{text}")
                } else {
                    text.clone()
                };
                *slot = Some(text.parse().map_err(|_| p.expected("32-bit integer"))?);
                p.skip();
            }
            Ok(PartitionBound::Hash(modulus.unwrap(), remainder.unwrap()))
        })?;
        Ok((bound, Some(kind_pos), Vec::new()))
    }

    pub(super) fn table_like(&mut self) -> Result<TableElement> {
        let position = self.position();
        let name = crate::ast_query::TableName::located(self.name()?, position);
        let mut options = Vec::new();
        while self.is_kw(K::Including) || self.is_kw(K::Excluding) {
            let include = self.kw(K::Including);
            if !include {
                self.need(K::Excluding)?;
            }
            let option = TABLE_LIKE_OPTIONS
                .iter()
                .copied()
                .chain(["all"])
                .find(|option| self.word(option))
                .ok_or_else(|| self.expected("LIKE option"))?;
            options.push((include, option));
        }
        Ok(TableElement::Like(name, options))
    }

    pub(crate) fn reloption(&mut self) -> Result<RelOption> {
        let mut name = self.label()?;
        let namespace = if self.eat(&T::Dot) {
            Some(std::mem::replace(&mut name, self.label()?))
        } else {
            None
        };
        let value = if self.eat(&T::Eq) {
            Some(self.def_arg()?)
        } else {
            None
        };
        Ok(RelOption {
            namespace,
            name,
            value,
        })
    }
    /// A `def_arg` rendered as stock `defGetString` text.
    fn def_arg(&mut self) -> Result<String> {
        let signed = if self.eat(&T::Minus) {
            Some("-")
        } else {
            self.eat(&T::Plus).then_some("")
        };
        let sign = signed.unwrap_or_default();
        let system = |k| {
            Some(match k {
                K::Int | K::Integer => "int4",
                K::Smallint => "int2",
                K::Bigint => "int8",
                K::Real => "float4",
                K::Float => "float8",
                K::Decimal | K::Numeric => "numeric",
                K::Boolean => "bool",
                _ => return None,
            })
        };
        Ok(match self.peek().clone() {
            // The lexer already renders non-decimal integers in decimal.
            T::IntLit(text) => {
                self.skip();
                match text.parse::<i64>().map(|v| format!("{sign}{v}")) {
                    Ok(v) if v.parse::<i32>().is_ok() => v,
                    _ => format!("{sign}{text}"),
                }
            }
            T::FloatLit(text) => {
                self.skip();
                format!("{sign}{text}")
            }
            _ if signed.is_some() => return Err(self.expected("number")),
            T::StringLit(_) => self.string()?,
            T::Keyword(k) if system(k).is_some() => {
                self.skip();
                format!("pg_catalog.{}", system(k).unwrap_or_default())
            }
            T::Keyword(k) if k.is_reserved() => {
                self.skip();
                k.as_str().into()
            }
            T::Ident { .. } | T::Keyword(_) => self.name()?.join("."),
            _ => return Err(self.expected("storage parameter value")),
        })
    }
    pub(super) fn alter_table(&mut self) -> Result<AlterTable> {
        let if_exists = self.if_exists()?;
        let (name, only) = self.only_relation()?;
        if !only {
            self.eat(&T::Star);
        }
        let actions = if self.kw(K::Rename) {
            vec![self.alter_rename_action()?]
        } else {
            self.list(Self::alter_action)?
        };
        Ok(AlterTable {
            if_exists,
            only,
            materialized: false,
            foreign: false,
            name,
            actions,
        })
    }
    fn alter_rename_action(&mut self) -> Result<AlterAction> {
        use K::*;
        if self.kw(To) {
            return self.ident().map(AlterAction::Rename);
        }
        if self.kw(Constraint) {
            let from = self.ident()?;
            self.need(To)?;
            return Ok(AlterAction::RenameConstraint(from, self.ident()?));
        }
        self.kw(Column);
        let from = self.ident()?;
        self.need(To)?;
        Ok(AlterAction::RenameColumn(from, self.ident()?))
    }
    pub(super) fn only_relation(&mut self) -> Result<(crate::ast::Name, bool)> {
        let only = self.kw(K::Only);
        let name = if only && self.at(&T::LParen) {
            self.parens(Self::ddl_target)?
        } else {
            self.ddl_target()?
        };
        Ok((name, only))
    }
    pub(super) fn truncate_target(&mut self) -> Result<TruncateTarget> {
        let (name, only) = self.only_relation()?;
        if !only {
            self.eat(&T::Star);
        }
        Ok(TruncateTarget { name, only })
    }
    pub(super) fn alter_action(&mut self) -> Result<AlterAction> {
        use K::*;
        use std::option::Option::{None, Some};
        if self.word("options") {
            return self
                .parse_generic_options(true)
                .map(AlterAction::GenericOptions);
        }
        if self.kw(Attach) {
            self.need(Partition)?;
            let name = self.name()?;
            let (bound, pos, val_pos) = self.partition_bound_located()?;
            return Ok(AlterAction::AttachPartition(
                name,
                bound,
                crate::ast_ddl::SourcePos(pos),
                crate::ast_ddl::SourcePos(val_pos.first().copied()),
            ));
        }
        if self.kw(Detach) {
            self.need(Partition)?;
            let name = self.name()?;
            return Ok(AlterAction::DetachPartition(
                name,
                if self.kw(Concurrently) {
                    DetachMode::Concurrently
                } else if self.word("finalize") {
                    DetachMode::Finalize
                } else {
                    DetachMode::Immediate
                },
            ));
        }
        if self.word("inherit") {
            return Ok(AlterAction::Inherit(self.name()?, true));
        }
        if self.kw(Of) {
            return Ok(AlterAction::OfType(self.type_name()?));
        }
        if self.kw(Not) {
            self.need(Of)?;
            return Ok(AlterAction::NotOf);
        }
        if self.word("owner") {
            self.need(To)?;
            return self.principal().map(AlterAction::Owner);
        }
        if self.kw(Add) {
            if self.table_constraint_start() {
                if let Some((pos, name, primary)) = self.checkpoint(|p| {
                    let pos = p.position();
                    let name = p.kw(Constraint).then(|| p.ident()).transpose()?;
                    let primary = p.kw(Primary);
                    p.need(if primary { Key } else { Unique })?;
                    p.need(Using)?;
                    p.need(Index)?;
                    Ok((pos, name, primary))
                }) {
                    return Ok(AlterAction::AddConstraintUsingIndex {
                        name,
                        index: self.ident()?,
                        primary,
                        position: crate::ast_ddl::SourcePos(Some(pos)),
                    });
                }
                let (constraint, not_valid) = self.constraint_with_validation(false)?;
                return Ok(AlterAction::AddConstraint {
                    constraint,
                    not_valid,
                });
            }
            self.kw(Column);
            return Ok(AlterAction::AddColumn(self.if_absent()?, self.column()?));
        }
        if self.kw(Validate) {
            self.need(Constraint)?;
            return self.ident().map(AlterAction::ValidateConstraint);
        }
        if self.kw(Drop) {
            if self.kw(Constraint) {
                return Ok(AlterAction::DropConstraint(
                    self.if_exists()?,
                    self.ident()?,
                    self.cascade(),
                ));
            }
            self.kw(Column);
            return Ok(AlterAction::DropColumn(
                self.if_exists()?,
                self.ident()?,
                self.cascade(),
            ));
        }
        if self.kw(Cluster) {
            self.need(On)?;
            return self
                .ident()
                .map(|name| AlterAction::ClusterIndex(Some(name)));
        }
        if self.word("replica") {
            self.need_word("identity")?;
            let mode = if self.kw(Default) {
                ReplicaIdentity::Default
            } else if self.kw(Full) {
                ReplicaIdentity::Full
            } else if self.word("nothing") {
                ReplicaIdentity::Nothing
            } else {
                self.need(Using)?;
                self.need(Index)?;
                ReplicaIdentity::UsingIndex(self.ident()?)
            };
            return Ok(AlterAction::ReplicaIdentity(mode));
        }
        if self.kw(Set) {
            if self.kw(Without) {
                if self.word("oids") {
                    return Ok(AlterAction::SetWithoutOids);
                }
                self.need(Cluster)?;
                return Ok(AlterAction::ClusterIndex(None));
            }
            if self.at(&T::LParen) {
                return self.parens(|p| p.list(Self::reloption)).map(|options| {
                    AlterAction::StorageOptions {
                        reset: false,
                        options,
                    }
                });
            }
            if self.kw(Tablespace) {
                return self.ident().map(AlterAction::SetTablespace);
            }
            if self.word("access") {
                self.need_word("method")?;
                return Ok(AlterAction::SetAccessMethod(if self.kw(Default) {
                    None
                } else {
                    Some(self.ident()?)
                }));
            }
            if self.kw(Unlogged) {
                return Ok(AlterAction::SetLogged(false));
            }
            if self.word("logged") {
                return Ok(AlterAction::SetLogged(true));
            }
            self.need(Schema)?;
            return self.ident().map(AlterAction::Schema);
        }
        if self.kw(Reset) {
            return self.parens(|p| p.list(Self::reloption)).map(|options| {
                AlterAction::StorageOptions {
                    reset: true,
                    options,
                }
            });
        }
        if self.kw(Alter) {
            if !self.kw(Column) && self.kw(Constraint) {
                let name = self.ident()?;
                let mut inherit = if self.is_kw(No) && self.nth_word(1, "inherit") {
                    self.skip();
                    self.skip();
                    Some(false)
                } else if self.word("inherit") {
                    Some(true)
                } else {
                    None
                };
                let (timing, enforced, _) = self.constraint_properties(false, true)?;
                if inherit.is_none() {
                    if self.is_kw(No) && self.nth_word(1, "inherit") {
                        self.skip();
                        self.skip();
                        inherit = Some(false);
                    } else if self.word("inherit") {
                        inherit = Some(true);
                    }
                }
                return Ok(AlterAction::AlterConstraint {
                    name,
                    enforced,
                    timing,
                    inherit,
                });
            }
            let col_pos = self.position();
            let name = self.ident()?;
            if self.word("options") {
                return self
                    .parse_generic_options(true)
                    .map(|opts| AlterAction::ColumnGenericOptions(name, opts));
            }
            if self.kw(Add) {
                self.need(Generated)?;
                return Ok(AlterAction::AddIdentity(name, self.identity()?));
            }
            let set = self.kw(Set);
            if (set && self.starts_identity_option(0)) || (!set && self.is_kw(Restart)) {
                return Ok(AlterAction::SetIdentity(name, self.identity_options(set)?));
            }
            if set || self.kw(Drop) {
                if !set && self.kw(Identity) {
                    return Ok(AlterAction::DropIdentity(name, self.if_exists()?));
                }
                if !set && self.word("expression") {
                    return Ok(AlterAction::DropExpression(name, self.if_exists()?));
                }
                if set && self.word("expression") {
                    self.need(As)?;
                    let expr = self.parens(Self::expr)?;
                    return Ok(AlterAction::SetExpression(name, expr));
                }
                if self.kw(Not) {
                    self.need(Null)?;
                    return Ok(AlterAction::Null(name, set));
                }
                if self.kw(Default) {
                    return Ok(AlterAction::Default(
                        name,
                        if set { Some(self.expr()?) } else { None },
                    ));
                }
                if set && self.word("storage") {
                    let mode = if self.kw(Default) {
                        "default".into()
                    } else {
                        self.ident()?
                    };
                    return Ok(AlterAction::SetStorage(name, mode));
                }
                if set && self.word("compression") {
                    let method = if self.kw(Default) {
                        "default".into()
                    } else {
                        self.ident()?
                    };
                    return Ok(AlterAction::SetCompression(name, method));
                }
                if set && self.word("statistics") {
                    let target = if self.kw(Default) {
                        -1
                    } else {
                        let n = self.sequence_integer()?;
                        i32::try_from(n).map_err(|_| self.expected("integer"))?
                    };
                    return Ok(AlterAction::SetStatistics(name, target));
                }
                if set && self.at(&T::LParen) {
                    let opts = self.parens(|p| p.list(Self::reloption))?;
                    return Ok(AlterAction::ColumnOptions(name, opts));
                }
                if !set {
                    return Err(self.expected("DEFAULT or NOT NULL"));
                }
                self.need(Data)?;
            }
            if self.word("reset") {
                let opts = self.parens(|p| p.list(Self::ident))?;
                return Ok(AlterAction::ResetColumnOptions(name, opts));
            }
            self.need(Type)?;
            let ty = self.type_name()?;
            let collate_pos = self.position();
            let collation = if self.kw(Collate) {
                Some(crate::ast_expr::ColumnName::located(
                    self.name()?,
                    collate_pos,
                ))
            } else {
                None
            };
            return Ok(AlterAction::Type(
                crate::ast_expr::ColumnName::located(vec![name], col_pos),
                ty,
                collation,
                self.predicate(Using)?,
            ));
        }
        let action = if self.kw(Enable) {
            "ENABLE"
        } else if self.kw(Disable) {
            "DISABLE"
        } else if self.kw(Force) {
            "FORCE"
        } else if self.kw(No) {
            if self.word("inherit") {
                return Ok(AlterAction::Inherit(self.name()?, false));
            }
            self.need(Force)?;
            "NO FORCE"
        } else {
            return Err(self.expected("ALTER TABLE action"));
        };
        if action == "ENABLE" {
            let mode = if self.word("always") {
                Some(crate::ast_ddl::TriggerEnableMode::Always)
            } else if self.word("replica") {
                Some(crate::ast_ddl::TriggerEnableMode::Replica)
            } else {
                None
            };
            if self.kw(Trigger) {
                let target = if self.kw(All) {
                    crate::ast_ddl::TriggerTarget::All
                } else if self.kw(User) {
                    crate::ast_ddl::TriggerTarget::User
                } else {
                    crate::ast_ddl::TriggerTarget::Named(self.ident()?)
                };
                return Ok(AlterAction::Trigger(
                    target,
                    mode.unwrap_or(crate::ast_ddl::TriggerEnableMode::Origin),
                ));
            }
            if self.kw(Rule) {
                let name = self.ident()?;
                return Ok(AlterAction::Rule(
                    name,
                    mode.unwrap_or(crate::ast_ddl::TriggerEnableMode::Origin),
                ));
            }
            if mode.is_some() {
                return Err(self.expected("TRIGGER or RULE"));
            }
        } else if action == "DISABLE" && self.kw(Trigger) {
            let target = if self.kw(All) {
                crate::ast_ddl::TriggerTarget::All
            } else if self.kw(User) {
                crate::ast_ddl::TriggerTarget::User
            } else {
                crate::ast_ddl::TriggerTarget::Named(self.ident()?)
            };
            return Ok(AlterAction::Trigger(
                target,
                crate::ast_ddl::TriggerEnableMode::Disabled,
            ));
        } else if action == "DISABLE" && self.kw(Rule) {
            let name = self.ident()?;
            return Ok(AlterAction::Rule(
                name,
                crate::ast_ddl::TriggerEnableMode::Disabled,
            ));
        }
        self.need(Row)?;
        self.need(Level)?;
        self.need(Security)?;
        Ok(AlterAction::RowSecurity(action))
    }
}
