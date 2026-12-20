//! Schema, relation and index definitions and migration commands.

mod operator;
mod range;
mod schema;
mod table;

use crate::{
    ast::TypeName,
    ast_ddl::*,
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

#[derive(Default)]
struct WrapperOptions {
    // Absent, explicitly disabled (NO), or a named function.
    handler: Option<Option<crate::ast::Name>>,
    validator: Option<Option<crate::ast::Name>>,
    options: Vec<GenericOption>,
}

impl Parser<'_> {
    pub(crate) fn ddl(&mut self) -> Result<Ddl> {
        use K::*;
        use std::option::Option::{None, Some};
        if self.word("reassign") {
            self.need_word("owned")?;
            self.need(By)?;
            let roles = self.list(Self::principal)?;
            self.need(To)?;
            return Ok(Ddl::ReassignOwned(roles, self.principal()?));
        }
        if self.kw(Create) {
            return self.create();
        }
        if self.kw(Alter) {
            if self.kw(Default) {
                self.need(Privileges)?;
                return self.alter_default_privileges();
            }
            if self.kw(Event) {
                self.need(Trigger)?;
                let name = self.ident()?;
                let action = if self.kw(Owner) {
                    self.need(To)?;
                    EventTriggerAction::Owner(self.principal()?)
                } else if self.kw(Rename) {
                    self.need(To)?;
                    EventTriggerAction::Rename(self.ident()?)
                } else if self.word("disable") {
                    EventTriggerAction::Mode(EventTriggerMode::Disabled)
                } else {
                    self.need_word("enable")?;
                    if self.word("always") {
                        EventTriggerAction::Mode(EventTriggerMode::Always)
                    } else if self.word("replica") {
                        EventTriggerAction::Mode(EventTriggerMode::Replica)
                    } else {
                        EventTriggerAction::Mode(EventTriggerMode::Origin)
                    }
                };
                return Ok(Ddl::AlterEventTrigger(name, action));
            }
            if self.word("text") {
                self.need_word("search")?;
                return self.alter_text_search();
            }
            if self.kw(Policy) {
                return self.alter_policy();
            }
            if self.kw(Trigger) {
                let name = self.ident()?;
                self.need(On)?;
                let table = self.name()?;
                self.need(Rename)?;
                self.need(To)?;
                let new_name = self.ident()?;
                return Ok(Ddl::RenameTrigger {
                    name,
                    table,
                    new_name,
                });
            }
            if self.kw(Rule) {
                let name = self.ident()?;
                self.need(On)?;
                let table = self.name()?;
                self.need(Rename)?;
                self.need(To)?;
                let new_name = self.ident()?;
                return Ok(Ddl::RenameRule {
                    name,
                    table,
                    new_name,
                });
            }
            if self.is_kw(Function) || self.is_kw(Procedure) || self.is_word("routine") {
                let kind = if self.kw(Procedure) {
                    ObjectKind::Procedure
                } else if self.word("routine") {
                    ObjectKind::Routine
                } else {
                    self.need(Function)?;
                    ObjectKind::Function
                };
                let object = Box::new(self.object(kind)?);
                let action = if self.kw(Rename) {
                    self.need(To)?;
                    FunctionAction::Rename(self.ident()?)
                } else if self.word("owner") {
                    self.need(To)?;
                    FunctionAction::Owner(self.principal()?)
                } else if self.kw(Set) {
                    if self.kw(Schema) {
                        FunctionAction::Schema(self.ident()?)
                    } else {
                        let mut changes = vec![FunctionSettingChange::Set(
                            self.function_setting_after_set()?,
                        )];
                        self.more_function_settings(&mut changes)?;
                        FunctionAction::Settings(changes)
                    }
                } else if self.kw(Reset) {
                    let mut changes = vec![self.function_reset_after_reset()?];
                    self.more_function_settings(&mut changes)?;
                    FunctionAction::Settings(changes)
                } else {
                    let mut attrs = Vec::new();
                    let mut opts = Vec::new();
                    loop {
                        let pos = self.position();
                        if let Some(attr) = self.function_attribute()? {
                            attrs.push((attr, Some(pos)));
                        } else if let Some(option) = self.function_option()? {
                            opts.push(option);
                        } else {
                            break;
                        }
                    }
                    if attrs.is_empty() && opts.is_empty() {
                        return Err(
                            self.expected("OWNER, RENAME, SET, RESET or function attribute")
                        );
                    }
                    self.kw(Restrict);
                    FunctionAction::Attributes(attrs, opts)
                };
                return Ok(match kind {
                    ObjectKind::Procedure => Ddl::AlterProcedure(object, action),
                    ObjectKind::Routine => Ddl::AlterRoutine(object, action),
                    _ => Ddl::AlterFunction(object, action),
                });
            }
            if self.kw(Schema) {
                let name = self.ident()?;
                let action = if self.kw(Rename) {
                    self.need(To)?;
                    SchemaAction::Rename(self.ident()?)
                } else {
                    self.need_word("owner")?;
                    self.need(To)?;
                    SchemaAction::Owner(self.principal()?)
                };
                return Ok(Ddl::AlterSchema(name, action));
            }
            if self.kw(Database) {
                let name = self.ident()?;
                let action = if self.kw(Rename) {
                    self.need(To)?;
                    DatabaseAction::Rename(self.ident()?)
                } else if self.kw(Owner) {
                    self.need(To)?;
                    DatabaseAction::Owner(self.principal()?)
                } else if self.kw(Set) {
                    self.need(Tablespace)?;
                    DatabaseAction::SetTablespace(self.ident()?)
                } else {
                    self.kw(With);
                    if self.word("connection_limit") {
                        // PG accepts CONNECTION_LIMIT as a single option token.
                    } else {
                        self.need_word("connection")?;
                        self.need(Limit)?;
                    }
                    self.eat(&T::Eq);
                    let limit = if self.kw(Default) {
                        -1
                    } else {
                        self.signed_i32()?
                    };
                    DatabaseAction::ConnectionLimit(limit)
                };
                return Ok(Ddl::AlterDatabase(name, action));
            }
            if self.kw(Tablespace) {
                let name = self.ident()?;
                let action = if self.kw(Rename) {
                    self.need(To)?;
                    TablespaceAction::Rename(self.ident()?)
                } else if self.kw(Owner) {
                    self.need(To)?;
                    TablespaceAction::Owner(self.principal()?)
                } else if self.kw(Set) {
                    TablespaceAction::Set(self.parens(|p| p.list(Self::reloption))?)
                } else {
                    self.need(Reset)?;
                    TablespaceAction::Reset(self.parens(|p| {
                        p.list(|p| {
                            let name = p.ident()?;
                            if p.eat(&T::Eq) {
                                return Err(sylphx_pg_error::PgError::error(
                                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                                    "RESET must not include values for parameters",
                                ));
                            }
                            Ok(name)
                        })
                    })?)
                };
                return Ok(Ddl::AlterTablespace(name, action));
            }
            if self.kw(Index) {
                if self.kw(All) {
                    return self.alter_all_in_tablespace(ObjectKind::Index);
                }
                let guard = self.if_exists()?;
                let name = self.name()?;
                if self.kw(Rename) {
                    self.need(To)?;
                    return Ok(Ddl::RenameIndex(name, self.ident()?, guard));
                }
                if guard {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                        "ALTER INDEX IF EXISTS action is not supported",
                    ));
                }
                if self.kw(Attach) {
                    self.need(Partition)?;
                    return Ok(Ddl::AttachIndexPartition(name, self.name()?));
                }
                if self.kw(Alter) {
                    self.kw(Column);
                    if matches!(self.peek(), T::IntLit(_) | T::Minus) {
                        let col_pos = self.position();
                        let column = self.sequence_integer()?;
                        self.need(Set)?;
                        self.need_word("statistics")?;
                        return Ok(Ddl::IndexStatistics(
                            name,
                            column,
                            self.sequence_integer()?,
                            crate::ast_ddl::SourcePos(Some(col_pos)),
                        ));
                    }
                    let _col = self.ident()?;
                    self.need(Set)?;
                    let _opts = self.parens(|p| p.list(Self::reloption))?;
                    return Ok(Ddl::AlterIndexColumnSet(name));
                }
                self.need(Set)?;
                if self.kw(Tablespace) {
                    return Ok(Ddl::AlterIndexTablespace(name, self.ident()?));
                }
                let options = self.parens(|p| p.list(Self::reloption))?;
                return Ok(Ddl::AlterIndex(name, options));
            }
            if self.kw(Foreign) {
                if self.is_word("data") {
                    self.foreign_data_wrapper()?;
                    let name = self.ident()?;
                    if self.word("connection") {
                        let function = Some(self.name()?);
                        return Ok(Ddl::AlterForeignDataWrapperConnection { name, function });
                    }
                    if self.is_kw(No) && self.nth_word(1, "connection") {
                        self.skip();
                        self.skip();
                        return Ok(Ddl::AlterForeignDataWrapperConnection {
                            name,
                            function: None,
                        });
                    }
                    if self.is_kw(Rename) || self.is_kw(Owner) || self.is_kw(Set) {
                        let action = self.alter_object_action()?;
                        return Ok(Ddl::AlterGeneric {
                            kind: ObjectKind::ForeignDataWrapper,
                            name: vec![name],
                            action,
                        });
                    }
                    let WrapperOptions {
                        handler,
                        validator,
                        options,
                    } = self.wrapper_options(true)?;
                    if handler.is_none() && validator.is_none() && options.is_empty() {
                        return Err(self.expected("HANDLER, VALIDATOR, OPTIONS, OWNER, or RENAME"));
                    }
                    return Ok(Ddl::AlterForeignDataWrapper {
                        name,
                        handler,
                        validator,
                        options,
                    });
                }
                self.need(Table)?;
                let mut spec = self.alter_table()?;
                spec.foreign = true;
                return Ok(Ddl::AlterTable(Box::new(spec)));
            }
            if self.word("subscription") {
                let name = self.ident()?;
                let action = if self.word("connection") {
                    AlterSubscriptionAction::Connection(self.string()?)
                } else if self.word("server") {
                    AlterSubscriptionAction::Server(self.ident()?)
                } else if self.kw(Enable) {
                    AlterSubscriptionAction::Enable
                } else if self.kw(Disable) {
                    AlterSubscriptionAction::Disable
                } else if self.word("refresh") {
                    self.need_word("publication")?;
                    let options = if self.kw(With) {
                        self.parens(|p| p.list(Self::reloption))?
                    } else {
                        Vec::new()
                    };
                    AlterSubscriptionAction::RefreshPublication(options)
                } else if self.kw(Add) {
                    self.need_word("publication")?;
                    let pubs = self.list(Self::ident)?;
                    let options = if self.kw(With) {
                        self.parens(|p| p.list(Self::reloption))?
                    } else {
                        Vec::new()
                    };
                    AlterSubscriptionAction::AddPublication(pubs, options)
                } else if self.kw(Drop) {
                    self.need_word("publication")?;
                    let pubs = self.list(Self::ident)?;
                    let options = if self.kw(With) {
                        self.parens(|p| p.list(Self::reloption))?
                    } else {
                        Vec::new()
                    };
                    AlterSubscriptionAction::DropPublication(pubs, options)
                } else if self.kw(Set) {
                    if self.word("publication") {
                        let pubs = self.list(Self::ident)?;
                        let options = if self.kw(With) {
                            self.parens(|p| p.list(Self::reloption))?
                        } else {
                            Vec::new()
                        };
                        AlterSubscriptionAction::SetPublication(pubs, options)
                    } else {
                        let options = self.parens(|p| p.list(Self::reloption))?;
                        AlterSubscriptionAction::Set(options)
                    }
                } else if self.word("skip") {
                    let options = self.parens(|p| p.list(Self::reloption))?;
                    AlterSubscriptionAction::Skip(options)
                } else if self.kw(Rename) {
                    self.need(To)?;
                    AlterSubscriptionAction::Rename(self.ident()?)
                } else if self.kw(Owner) {
                    self.need(To)?;
                    AlterSubscriptionAction::Owner(self.principal()?)
                } else {
                    return Err(self.expected("ALTER SUBSCRIPTION action"));
                };
                return Ok(Ddl::AlterSubscription(Box::new(AlterSubscription {
                    name,
                    action,
                })));
            }
            if self.word("publication") {
                let name = self.ident()?;
                let action = if self.kw(Set) {
                    if self.at(&T::LParen) {
                        AlterPublicationAction::SetOptions(self.parse_publication_options()?)
                    } else if self.kw(All) {
                        AlterPublicationAction::Set(self.parse_publication_all_scope()?)
                    } else {
                        AlterPublicationAction::Set(self.parse_publication_objects()?)
                    }
                } else if self.kw(Add) {
                    if self.kw(All) {
                        AlterPublicationAction::Add(self.parse_publication_all_scope()?)
                    } else {
                        AlterPublicationAction::Add(self.parse_publication_objects()?)
                    }
                } else if self.kw(Drop) {
                    if self.kw(All) {
                        AlterPublicationAction::Drop(self.parse_publication_all_scope()?)
                    } else {
                        AlterPublicationAction::Drop(self.parse_publication_objects()?)
                    }
                } else if self.kw(Rename) {
                    self.need(To)?;
                    AlterPublicationAction::Rename(self.ident()?)
                } else if self.kw(Owner) {
                    self.need(To)?;
                    AlterPublicationAction::Owner(self.principal()?)
                } else if self.kw(Reset) {
                    AlterPublicationAction::Reset
                } else {
                    return Err(self.expected("ALTER PUBLICATION action"));
                };
                return Ok(Ddl::AlterPublication(Box::new(AlterPublication {
                    name,
                    action,
                })));
            }
            if self.kw(Table) {
                if self.kw(All) {
                    return self.alter_all_in_tablespace(ObjectKind::Table);
                }
                return self.alter_table().map(|x| Ddl::AlterTable(Box::new(x)));
            }
            let materialized = self.kw(Materialized);
            if materialized {
                self.need(View)?;
                if self.kw(All) {
                    return self.alter_all_in_tablespace(ObjectKind::MaterializedView);
                }
            }
            if materialized || self.kw(View) {
                let if_exists = self.if_exists()?;
                let name = self.name()?;
                if materialized && !self.is_kw(Owner) {
                    let actions = self.list(Self::alter_action)?;
                    return Ok(Ddl::AlterTable(Box::new(AlterTable {
                        if_exists,
                        only: false,
                        materialized: true,
                        foreign: false,
                        name,
                        actions,
                    })));
                }
                if !materialized && self.kw(Rename) {
                    if self.kw(To) {
                        return Ok(Ddl::AlterTable(Box::new(AlterTable {
                            name,
                            if_exists,
                            only: false,
                            materialized,
                            foreign: false,
                            actions: vec![AlterAction::Rename(self.ident()?)],
                        })));
                    }
                    self.kw(Column);
                    let from = self.ident()?;
                    self.need(To)?;
                    let to = self.ident()?;
                    return Ok(Ddl::AlterViewRenameColumn {
                        if_exists,
                        name,
                        from,
                        to,
                    });
                }
                if !materialized && self.kw(Alter) {
                    self.kw(Column);
                    let column = self.ident()?;
                    let default = if self.kw(Set) {
                        self.need(Default)?;
                        Some(self.expr()?)
                    } else {
                        self.need(Drop)?;
                        self.need(Default)?;
                        None
                    };
                    return Ok(Ddl::AlterViewColumnDefault {
                        if_exists,
                        name,
                        column,
                        default,
                    });
                }
                if !materialized && self.kw(Set) {
                    let set = self.parens(|p| p.list(Self::reloption))?;
                    return Ok(Ddl::AlterViewOptions {
                        if_exists,
                        name,
                        set,
                        reset: Vec::new(),
                    });
                }
                if !materialized && self.word("reset") {
                    let reset = self.parens(|p| p.list(Self::name))?;
                    return Ok(Ddl::AlterViewOptions {
                        if_exists,
                        name,
                        set: Vec::new(),
                        reset,
                    });
                }
                self.need(Owner)?;
                self.need(To)?;
                return Ok(Ddl::AlterViewOwner {
                    materialized,
                    if_exists,
                    name,
                    owner: self.principal()?,
                });
            }
            if self.word("large") {
                self.need_word("object")?;
                let oid = match self.peek() {
                    T::IntLit(_) => {
                        let T::IntLit(v) = self.bump() else {
                            unreachable!()
                        };
                        v
                    }
                    _ => return Err(self.expected("large object OID")),
                };
                self.need(Owner)?;
                self.need(To)?;
                return Ok(Ddl::AlterLargeObjectOwner {
                    oid,
                    owner: self.principal()?,
                });
            }
            if self.kw(Operator) {
                return self.alter_operator();
            }
            if self.word("aggregate") {
                let name = self.name()?;
                let (args, direct_args, variadic_args) = self.aggregate_signature_full()?;
                let action = self.alter_object_action()?;
                return Ok(Ddl::AlterAggregate(Box::new(AlterAggregate {
                    name,
                    args,
                    direct_args,
                    variadic_args,
                    action,
                })));
            }
            if self.word("conversion") {
                let name = self.name()?;
                let action = self.alter_object_action()?;
                return Ok(Ddl::AlterGeneric {
                    kind: ObjectKind::Conversion,
                    name,
                    action,
                });
            }
            if self.word("server") {
                let name = self.ident()?;
                if self.is_kw(Rename) || self.is_kw(Owner) || self.is_kw(Set) {
                    let action = self.alter_object_action()?;
                    return Ok(Ddl::AlterGeneric {
                        kind: ObjectKind::ForeignServer,
                        name: vec![name],
                        action,
                    });
                }
                let version = if self.word("version") {
                    Some(self.string()?)
                } else {
                    None
                };
                let options = if self.word("options") {
                    self.parse_generic_options(true)?
                } else {
                    Vec::new()
                };
                if version.is_none() && options.is_empty() {
                    return Err(self.expected("VERSION, OPTIONS, OWNER, or RENAME"));
                }
                return Ok(Ddl::AlterForeignServer {
                    name,
                    version,
                    options,
                });
            }
            if self.word("procedural") || self.is_kw(Language) {
                self.need(Language)?;
                let name = vec![self.ident()?];
                let action = self.alter_object_action()?;
                return Ok(Ddl::AlterGeneric {
                    kind: ObjectKind::Language,
                    name,
                    action,
                });
            }
            if self.word("statistics") {
                let if_exists = self.if_exists()?;
                let name = self.name()?;
                if !if_exists && !(self.is_kw(Set) && self.nth_word(1, "statistics")) {
                    let action = self.alter_object_action()?;
                    return Ok(Ddl::AlterGeneric {
                        kind: ObjectKind::Statistics,
                        name,
                        action,
                    });
                }
                self.need(Set)?;
                self.need_word("statistics")?;
                let target = if self.kw(Default) {
                    -1
                } else {
                    let val = self.sequence_integer()?;
                    i32::try_from(val).map_err(|_| self.expected("integer"))?
                };
                return Ok(Ddl::AlterStatisticsTarget {
                    if_exists,
                    name,
                    target,
                });
            }
            if self.kw(Domain) {
                let name = self.name()?;
                let action = if self.kw(Add) {
                    let label = if self.kw(Constraint) {
                        Some(self.ident()?)
                    } else {
                        None
                    };
                    if self.kw(Not) {
                        self.need(Null)?;
                        DomainAction::AddNotNull(label)
                    } else {
                        self.need(Check)?;
                        let expr = self.parens(Self::expr)?;
                        let mut not_valid = false;
                        loop {
                            if self.is_kw(Not) && self.nth(1) == &T::Keyword(Valid) {
                                self.skip();
                                self.skip();
                                not_valid = true;
                            } else if self.is_word("enforced") {
                                let off = self.offset();
                                return Err(self.error_at_position_only(
                                    off,
                                    sylphx_pg_error::SqlState::INVALID_OBJECT_DEFINITION,
                                    "CHECK constraints cannot be marked ENFORCED",
                                ));
                            } else if self.is_kw(Not) && self.nth_word(1, "enforced") {
                                let off = self.offset();
                                return Err(self.error_at_position_only(
                                    off,
                                    sylphx_pg_error::SqlState::INVALID_OBJECT_DEFINITION,
                                    "CHECK constraints cannot be marked NOT ENFORCED",
                                ));
                            } else {
                                break;
                            }
                        }
                        DomainAction::AddCheck(label, expr, not_valid)
                    }
                } else if self.kw(Set) {
                    if self.kw(Not) {
                        self.need(Null)?;
                        DomainAction::SetNotNull
                    } else if self.kw(Default) {
                        DomainAction::SetDefault(self.restricted_expr()?)
                    } else if self.kw(Schema) {
                        DomainAction::Schema(self.ident()?)
                    } else {
                        return Err(sylphx_pg_error::PgError::error(
                            sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                            "ALTER DOMAIN action is not supported",
                        ));
                    }
                } else if self.kw(Drop) {
                    if self.kw(Not) {
                        self.need(Null)?;
                        DomainAction::DropNotNull
                    } else if self.kw(Default) {
                        DomainAction::DropDefault
                    } else if self.kw(Constraint) {
                        let if_exists = self.if_exists()?;
                        let cname = self.ident()?;
                        let cascade = if self.kw(Cascade) {
                            Some(true)
                        } else if self.kw(Restrict) {
                            Some(false)
                        } else {
                            None
                        };
                        DomainAction::DropConstraint {
                            name: cname,
                            if_exists,
                            cascade,
                        }
                    } else {
                        return Err(sylphx_pg_error::PgError::error(
                            sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                            "ALTER DOMAIN action is not supported",
                        ));
                    }
                } else if self.kw(Rename) {
                    if self.kw(To) {
                        DomainAction::Rename(self.ident()?)
                    } else if self.kw(Constraint) {
                        let old = self.ident()?;
                        self.need(To)?;
                        DomainAction::RenameConstraint(old, self.ident()?)
                    } else {
                        return Err(sylphx_pg_error::PgError::error(
                            sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                            "ALTER DOMAIN action is not supported",
                        ));
                    }
                } else if self.kw(Validate) {
                    self.need(Constraint)?;
                    DomainAction::Validate(self.ident()?)
                } else if self.kw(Owner) {
                    self.need(To)?;
                    DomainAction::Owner(self.principal()?)
                } else {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                        "ALTER DOMAIN action is not supported",
                    ));
                };
                return Ok(Ddl::AlterDomain(name, Box::new(action)));
            }
            if self.kw(Type) {
                let name = self.name()?;
                if self.kw(Owner) {
                    self.need(To)?;
                    return Ok(Ddl::AlterTypeOwner(name, self.principal()?));
                }
                if self.kw(Set) {
                    if self.kw(Schema) {
                        return Ok(Ddl::AlterTypeSchema(name, self.ident()?));
                    }
                    let options = self.base_type_options()?;
                    return Ok(Ddl::AlterTypeSet(name, options));
                }
                if self.kw(Rename) {
                    if self.kw(To) {
                        return Ok(Ddl::RenameType(name, self.ident()?));
                    }
                    if self.kw(Attribute) {
                        let old = self.ident()?;
                        self.need(To)?;
                        let new = self.ident()?;
                        let cascade = self.cascade() == Some(true);
                        return Ok(Ddl::AlterComposite(
                            name,
                            vec![CompositeAction::Rename { old, new, cascade }],
                        ));
                    }
                    self.need(Value)?;
                    let old = self.string()?;
                    self.need(To)?;
                    return Ok(Ddl::RenameEnumValue(name, old, self.string()?));
                }
                let parse_composite_action =
                    |p: &mut Self| -> Result<std::option::Option<CompositeAction>> {
                        if p.kw(Alter) {
                            p.need(Attribute)?;
                            let label = p.ident()?;
                            if p.kw(Set) {
                                let _ = p.word("data");
                            }
                            p.need(Type)?;
                            let ty = p.type_name()?;
                            let cascade = p.cascade() == Some(true);
                            return Ok(Some(CompositeAction::Type {
                                name: label,
                                ty,
                                cascade,
                            }));
                        }
                        if p.kw(Drop) {
                            p.need(Attribute)?;
                            let if_exists = p.if_exists()?;
                            let label = p.ident()?;
                            let cascade = p.cascade() == Some(true);
                            return Ok(Some(CompositeAction::Drop {
                                name: label,
                                if_exists,
                                cascade,
                            }));
                        }
                        Ok(None)
                    };
                let mut actions = Vec::new();
                if let Some(first) = parse_composite_action(self)? {
                    actions.push(first);
                } else {
                    self.need(Add)?;
                    if self.kw(Attribute) {
                        let col = self.column()?;
                        let cascade = self.cascade() == Some(true);
                        actions.push(CompositeAction::Add(col, cascade));
                    } else {
                        self.need(Value)?;
                        let guard = self.if_absent()?;
                        let label = self.string()?;
                        let before = self.kw(Before);
                        let neighbor = (before || self.kw(After))
                            .then(|| self.string().map(|label| (!before, label)))
                            .transpose()?;
                        return Ok(Ddl::AddEnumValue(name, guard, label, neighbor));
                    }
                }
                while self.eat(&T::Comma) {
                    if let Some(next) = parse_composite_action(self)? {
                        actions.push(next);
                    } else {
                        self.need(Add)?;
                        self.need(Attribute)?;
                        let col = self.column()?;
                        let cascade = self.cascade() == Some(true);
                        actions.push(CompositeAction::Add(col, cascade));
                    }
                }
                return Ok(Ddl::AlterComposite(name, actions));
            }
            if self.kw(Sequence) {
                return self.alter_sequence();
            }
            {
                let pos = self.pos;
                if self.kw(User) && self.word("mapping") {
                    self.need(For)?;
                    let user = if self.kw(User) {
                        Principal::Special("CURRENT_USER")
                    } else {
                        self.principal()?
                    };
                    self.need_word("server")?;
                    let server = self.ident()?;
                    self.need_word("options")?;
                    let options = self.parse_generic_options(true)?;
                    return Ok(Ddl::AlterUserMapping {
                        user,
                        server,
                        options,
                    });
                }
                self.pos = pos;
            }
            if self.kw(Group) {
                return self.alter_group();
            }
            if !self.kw(User) {
                self.need(Role)?;
            }
            return self.role(true);
        }
        if self.kw(Drop) {
            if self.word("large") {
                self.need_word("object")?;
                let oid = match self.peek() {
                    T::IntLit(_) => {
                        let T::IntLit(v) = self.bump() else {
                            unreachable!()
                        };
                        v
                    }
                    _ => return Err(self.expected("large object OID")),
                };
                self.need(Owner)?;
                self.need(To)?;
                return Ok(Ddl::AlterLargeObjectOwner {
                    oid,
                    owner: self.principal()?,
                });
            }
            if self.kw(Operator) {
                if self.word("class") {
                    let guard = self.if_exists()?;
                    let name = self.name()?;
                    self.need(Using)?;
                    return Ok(Ddl::DropOperatorClass(
                        guard,
                        name,
                        self.ident()?,
                        self.cascade(),
                    ));
                }
                if self.word("family") {
                    let guard = self.if_exists()?;
                    let name = self.name()?;
                    self.need(Using)?;
                    return Ok(Ddl::DropOperatorFamily(
                        guard,
                        name,
                        self.ident()?,
                        self.cascade(),
                    ));
                }
                return self.drop_operator();
            }
            if self.kw(Event) {
                self.need(Trigger)?;
                let guard = self.if_exists()?;
                let name = self.ident()?;
                self.cascade();
                return Ok(Ddl::DropEventTrigger(name, guard));
            }
            if self.kw(Cast) {
                let guard = self.if_exists()?;
                return Ok(Ddl::DropCast(Box::new(self.cast_pair()?), guard));
            }
            if self.word("owned") {
                self.need(By)?;
                return Ok(Ddl::DropOwned(self.list(Self::principal)?, self.cascade()));
            }
            if self.word("publication") {
                return Ok(Ddl::DropPublication(
                    self.if_exists()?,
                    self.list(Self::ident)?,
                    self.cascade(),
                ));
            }
            if self.word("subscription") {
                let if_exists = self.if_exists()?;
                let name = self.ident()?;
                let _ = self.cascade();
                return Ok(Ddl::DropSubscription { if_exists, name });
            }
            {
                let pos = self.pos;
                if self.kw(User) && self.word("mapping") {
                    let if_exists = self.if_exists()?;
                    self.need(For)?;
                    let user = if self.kw(User) {
                        Principal::Special("CURRENT_USER")
                    } else {
                        self.principal()?
                    };
                    self.need_word("server")?;
                    let server = self.ident()?;
                    return Ok(Ddl::DropUserMapping {
                        if_exists,
                        user,
                        server,
                    });
                }
                self.pos = pos;
            }
            if self.kw(Database) {
                return self.drop_database();
            }
            if self.kw(Tablespace) {
                return Ok(Ddl::DropTablespace(self.if_exists()?, self.ident()?));
            }
            if self.word("collation") {
                let guard = self.if_exists()?;
                return Ok(Ddl::DropCollation(
                    self.list(Self::name)?,
                    guard,
                    self.cascade(),
                ));
            }
            return self.drop_objects().map(|x| Ddl::Drop(Box::new(x)));
        }
        if self.kw(Grant) {
            return self.grant(false);
        }
        if self.kw(Revoke) {
            return self.grant(true);
        }
        self.need(Truncate)?;
        self.kw(Table);
        let names = self.list(Self::truncate_target)?;
        let identity = if self.kw(Restart) {
            self.need(Identity)?;
            Some(true)
        } else if self.kw(Continue) {
            self.need(Identity)?;
            Some(false)
        } else {
            None
        };
        Ok(Ddl::Truncate(names, identity, self.cascade()))
    }
    fn create(&mut self) -> Result<Ddl> {
        use K::*;
        use std::option::Option::{None, Some};
        let replace = if self.kw(Or) {
            self.need(Replace)?;
            true
        } else {
            false
        };
        if !replace && self.kw(Event) {
            self.need(Trigger)?;
            let name = self.ident()?;
            self.need(On)?;
            let event = self.ident()?;
            let mut filters = Vec::new();
            if self.kw(When) {
                loop {
                    let var = self.ident()?;
                    self.need(In)?;
                    let vals = self.parens(|p| p.list(Self::string))?;
                    filters.push((var, vals));
                    if !self.kw(And) {
                        break;
                    }
                }
            }
            self.need(Execute)?;
            if !self.kw(Function) {
                self.need(Procedure)?;
            }
            let function = self.name()?;
            self.require(&T::LParen, "'('")?;
            self.require(&T::RParen, "')'")?;
            return Ok(Ddl::CreateEventTrigger(Box::new(CreateEventTrigger {
                name,
                event,
                filters,
                function,
            })));
        }
        if !replace && self.word("publication") {
            let name = self.ident()?;
            let scope = if self.kw(For) {
                if self.kw(All) {
                    self.parse_publication_all_scope()?
                } else {
                    self.parse_publication_objects()?
                }
            } else {
                PublicationScope::Empty
            };
            let options = if self.kw(With) {
                self.parse_publication_options()?
            } else {
                Vec::new()
            };
            return Ok(Ddl::CreatePublication(name, scope, options));
        }
        if !replace {
            let pos = self.pos;
            if self.kw(User) && self.word("mapping") {
                let if_not_exists = self.if_absent()?;
                self.need(For)?;
                let user = if self.kw(User) {
                    Principal::Special("CURRENT_USER")
                } else {
                    self.principal()?
                };
                self.need_word("server")?;
                let server = self.ident()?;
                let options = if self.word("options") {
                    self.parse_generic_options(false)?
                } else {
                    Vec::new()
                };
                return Ok(Ddl::CreateUserMapping {
                    if_not_exists,
                    user,
                    server,
                    options,
                });
            }
            self.pos = pos;
        }
        if self.word("transform") {
            self.need(For)?;
            let ty = self.type_name()?;
            self.need_word("language")?;
            let language = self.ident()?;
            self.parens(|p| {
                p.list(|p| {
                    if p.kw(From) || p.kw(To) {
                        p.need_word("sql")?;
                        p.need(With)?;
                        p.need(Function)?;
                        let _ = p.name()?;
                        let _ = p.parens(|p| p.list(Self::type_name))?;
                        Ok(())
                    } else {
                        Err(p.expected("FROM SQL or TO SQL"))
                    }
                })
            })?;
            return Ok(Ddl::CreateTransform {
                replace,
                ty,
                language,
            });
        }
        if !replace && self.word("subscription") {
            let name = self.ident()?;
            let source = if self.word("connection") {
                SubscriptionSource::Connection(self.string()?)
            } else if self.word("server") {
                SubscriptionSource::Server(self.ident()?)
            } else {
                return Err(self.expected("CONNECTION or SERVER"));
            };
            self.need_word("publication")?;
            let publications = self.list(Self::ident)?;
            let options = if self.kw(With) {
                self.parse_publication_options()?
            } else {
                Vec::new()
            };
            return Ok(Ddl::CreateSubscription(Box::new(CreateSubscription {
                name,
                source,
                publications,
                options,
            })));
        }
        if !replace && self.word("access") {
            self.need_word("method")?;
            let name = self.ident()?;
            self.need(Type)?;
            let kind = if self.kw(Index) {
                AccessMethodKind::Index
            } else if self.kw(Table) {
                AccessMethodKind::Table
            } else {
                return Err(self.expected("INDEX or TABLE"));
            };
            self.need_word("handler")?;
            let handler = self.name()?;
            return Ok(Ddl::CreateAccessMethod(Box::new(CreateAccessMethod {
                name,
                kind,
                handler,
            })));
        }
        if !replace && self.word("materialized") {
            self.need(View)?;
            let if_not_exists = self.if_absent()?;
            let name = self.name()?;
            let columns = self.columns()?;
            let method = if self.kw(Using) {
                Some(self.ident()?)
            } else {
                None
            };
            let options = if self.kw(With) {
                self.parens(|p| p.list(Self::reloption))?
            } else {
                vec![]
            };
            self.need(As)?;
            let mut query = Box::new(self.query()?);
            crate::materialized_ivm::resolve_group_keys(&mut query);
            let no_data = self.table_as_no_data()?;
            return Ok(Ddl::MaterializedView(
                name,
                columns,
                query,
                no_data,
                if_not_exists,
                method,
                options,
            ));
        }
        let temporary_view = matches!(self.peek(), T::Keyword(Temp | Temporary))
            && (matches!(self.nth(1), T::Keyword(View))
                || (matches!(self.nth(1), T::Keyword(Recursive))
                    && matches!(self.nth(2), T::Keyword(View))));
        if temporary_view {
            let _ = self.kw(Temp) || self.kw(Temporary);
        }
        let recursive_view =
            matches!(self.peek(), T::Keyword(Recursive)) && matches!(self.nth(1), T::Keyword(View));
        if recursive_view {
            self.need(Recursive)?;
        }
        if temporary_view || recursive_view {
            self.need(View)?;
        }
        if temporary_view || recursive_view || self.kw(View) {
            let name = self.ddl_target()?;
            let columns = self.columns()?;
            if recursive_view && columns.is_empty() {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    "CREATE RECURSIVE VIEW requires column names",
                ));
            }
            let mut options = if self.kw(With) {
                self.parens(|p| p.list(Self::reloption))?
            } else {
                vec![]
            };
            self.need(As)?;
            let with = if self.kw(With) {
                Some(self.with_clause()?)
            } else {
                None
            };
            let mut query = match self.query_statement(with)? {
                crate::Statement::Query(query) => query,
                crate::Statement::CreateTableAs(spec) if spec.select_into => {
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                        "views must not contain SELECT INTO",
                    ));
                }
                _ => return Err(self.expected("SELECT")),
            };
            if recursive_view {
                use crate::ast_query::{
                    Cte, Factor, Query, Relation, Select, SetExpr, TableName, TableRef, With,
                };
                let view_name = name.last().cloned().unwrap_or_default();
                let items = columns
                    .iter()
                    .map(|col| crate::ast::Item {
                        expr: crate::ast_expr::Expr::Name(vec![col.clone()].into()),
                        alias: None,
                    })
                    .collect();
                query = Box::new(Query {
                    with: Some(With {
                        recursive: true,
                        ctes: vec![Cte {
                            name: view_name.clone(),
                            pos: None,
                            offset_pos: None,
                            columns: columns.clone(),
                            materialized: None,
                            statement: crate::Statement::Query(query),
                            search: None,
                            cycle: None,
                        }],
                    }),
                    body: SetExpr::Select(Box::new(Select {
                        distinct: None,
                        items,
                        from: vec![TableRef {
                            first: Factor {
                                source: Relation::Table(TableName::from(vec![view_name]), false),
                                lateral: false,
                                alias: None,
                                columns: Vec::new(),
                                tablesample: None,
                            },
                            joins: Vec::new(),
                        }],
                        filter: None,
                        group: std::default::Default::default(),
                        having: None,
                        windows: Vec::new(),
                    })),
                    order: Vec::new(),
                    limit: None,
                    offset: None,
                    locks: Vec::new(),
                });
            }
            if self.kw(With) {
                let mode = if self.word("local") {
                    "local"
                } else {
                    let _ = self.word("cascaded");
                    "cascaded"
                };
                self.need(Check)?;
                self.need_word("option")?;
                options.push(RelOption {
                    namespace: None,
                    name: "check_option".into(),
                    value: Some(mode.into()),
                });
            }
            return Ok(Ddl::View(
                replace,
                name,
                columns,
                options,
                query,
                temporary_view,
            ));
        }
        if self.kw(Function) {
            return self.function(replace, false);
        }
        if self.kw(Procedure) {
            return self.function(replace, true);
        }
        if self.word("aggregate") {
            return self.create_aggregate(replace);
        }
        if !replace
            && (self.is_word("conversion")
                || (self.is_kw(Default) && self.nth_word(1, "conversion")))
        {
            let default = self.kw(Default);
            self.need_word("conversion")?;
            let name = self.name()?;
            self.need(For)?;
            let source = self.string()?;
            self.need(To)?;
            let dest = self.string()?;
            self.need(From)?;
            let function = self.name()?;
            return Ok(Ddl::CreateConversion {
                default,
                name,
                source,
                dest,
                function,
            });
        }
        if !replace && self.word("text") {
            self.need_word("search")?;
            let kind = if self.word("parser") {
                ObjectKind::TextSearchParser
            } else if self.word("dictionary") {
                ObjectKind::TextSearchDictionary
            } else if self.word("template") {
                ObjectKind::TextSearchTemplate
            } else {
                self.need_word("configuration")?;
                ObjectKind::TextSearchConfiguration
            };
            let name = self.name()?;
            let options = self.ts_options()?;
            return Ok(Ddl::CreateTextSearch {
                kind,
                name,
                options,
            });
        }
        if self.kw(Trigger) {
            return self.trigger(replace, false);
        }
        if self.kw(Rule) {
            return self.rule(replace);
        }
        if self.is_word("trusted") || self.is_word("procedural") || self.is_kw(Language) {
            let trusted = self.word("trusted");
            let _ = self.word("procedural");
            self.need(Language)?;
            let name = self.ident()?;
            let mut handler = None;
            loop {
                if self.word("handler") {
                    handler = Some(self.name()?);
                } else if self.word("inline") || self.word("validator") {
                    let _ = self.name()?;
                } else if self.kw(No) {
                    let _ = self.word("validator");
                } else {
                    break;
                }
            }
            return Ok(Ddl::CreateLanguage {
                replace,
                trusted,
                name,
                handler,
            });
        }
        if replace {
            return Err(self.expected("VIEW, FUNCTION, PROCEDURE, TRIGGER or RULE"));
        }
        if self.kw(Constraint) {
            self.need(Trigger)?;
            return self.trigger(false, true);
        }
        if self.kw(Operator) {
            return if self.word("class") {
                self.create_operator_class()
            } else if self.word("family") {
                let name = self.name()?;
                self.need(Using)?;
                let method = self.ident()?;
                Ok(Ddl::CreateOperatorFamily { name, method })
            } else {
                self.create_operator()
            };
        }
        if self.word("statistics") {
            let if_not_exists = self.if_absent()?;
            let name = if !self.is_kw(On) && !self.at(&T::LParen) {
                Some(self.ddl_target()?)
            } else {
                None
            };
            let kinds = if self.at(&T::LParen) {
                self.parens(|p| p.list(Self::ident))?
            } else {
                Vec::new()
            };
            self.need(On)?;
            let exprs = self.list(Self::stats_param)?;
            self.need(From)?;
            if self.is_word("xmltable") {
                self.skip();
                if self.at(&T::LParen) {
                    let mut depth = 0usize;
                    loop {
                        if self.at(&T::LParen) {
                            depth += 1;
                            self.skip();
                        } else if self.at(&T::RParen) {
                            depth -= 1;
                            self.skip();
                            if depth == 0 {
                                break;
                            }
                        } else if self.at(&T::Eof) {
                            break;
                        } else {
                            self.skip();
                        }
                    }
                }
                return Ok(Ddl::CreateStatistics(Box::new(CreateStatistics {
                    if_not_exists,
                    name,
                    kinds,
                    exprs,
                    table: crate::ast_query::TableName::from(Vec::new()),
                    from_error: Some(CreateStatisticsFromError::NonRelation),
                })));
            }
            let from = self.list(Self::table_ref)?;
            let (table, from_error) = if from.len() > 1 {
                (
                    crate::ast_query::TableName::from(Vec::new()),
                    Some(CreateStatisticsFromError::MultipleRelations),
                )
            } else {
                match from.into_iter().next() {
                    Some(tr)
                        if tr.joins.is_empty()
                            && tr.first.tablesample.is_none()
                            && !tr.first.lateral =>
                    {
                        match tr.first.source {
                            crate::ast_query::Relation::Table(name, _) => (name, None),
                            _ => (
                                crate::ast_query::TableName::from(Vec::new()),
                                Some(CreateStatisticsFromError::NonRelation),
                            ),
                        }
                    }
                    _ => (
                        crate::ast_query::TableName::from(Vec::new()),
                        Some(CreateStatisticsFromError::NonRelation),
                    ),
                }
            };
            return Ok(Ddl::CreateStatistics(Box::new(CreateStatistics {
                if_not_exists,
                name,
                kinds,
                exprs,
                table,
                from_error,
            })));
        }
        if self.kw(Foreign) {
            if self.kw(Table) {
                let if_not_exists = self.if_absent()?;
                let name = self.ddl_target()?;
                let partition_parent = if self.kw(Partition) {
                    self.need_word("of")?;
                    Some(self.name()?)
                } else {
                    None
                };
                let mut columns = Vec::new();
                let mut column_options = Vec::new();
                let mut constraints = Vec::new();
                let mut likes = Vec::new();
                if partition_parent.is_none() || self.at(&T::LParen) {
                    self.parens(|p| {
                        if !p.at(&T::RParen) {
                            p.list(|p| {
                                if p.kw(Like) {
                                    if let TableElement::Like(src, opts) = p.table_like()? {
                                        likes.push((src, opts));
                                    }
                                } else if p.table_constraint_start() {
                                    constraints.push(p.constraint(false)?);
                                } else {
                                    let (col, mut copts) = p.column_with_options()?;
                                    if p.word("options") {
                                        copts.extend(p.parse_generic_options(false)?);
                                    }
                                    if !copts.is_empty() {
                                        column_options.push((col.name.clone(), copts));
                                    }
                                    columns.push(col);
                                }
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })?;
                }
                let mut inherits = Vec::new();
                if self.word("inherits") {
                    inherits = self.parens(|p| p.list(Self::name))?;
                }
                let partition_of = partition_parent
                    .map(|parent| {
                        let (bound, bound_position, list_positions) =
                            self.partition_bound_located()?;
                        Ok(PartitionOf {
                            parent,
                            bound,
                            bound_position,
                            list_positions,
                        })
                    })
                    .transpose()?;
                self.need_word("server")?;
                let server = self.ident()?;
                let options = if self.word("options") {
                    self.parse_generic_options(false)?
                } else {
                    Vec::new()
                };
                return Ok(Ddl::CreateForeignTable(Box::new(ForeignTable {
                    if_not_exists,
                    name,
                    partition_of,
                    columns,
                    column_options,
                    constraints,
                    likes,
                    inherits,
                    server,
                    options,
                })));
            }
            self.foreign_data_wrapper()?;
            let name = self.ident()?;
            let WrapperOptions {
                handler,
                validator,
                options,
            } = self.wrapper_options(false)?;
            return Ok(Ddl::CreateForeignDataWrapper {
                name,
                handler: handler.flatten(),
                validator: validator.flatten(),
                options,
            });
        }
        if self.word("server") {
            let if_not_exists = self.if_absent()?;
            let name = self.ident()?;
            let server_type = if self.kw(Type) {
                Some(self.string()?)
            } else {
                None
            };
            let version = if self.word("version") {
                Some(self.string()?)
            } else {
                None
            };
            self.need(Foreign)?;
            self.foreign_data_wrapper()?;
            let wrapper = self.ident()?;
            let options = if self.word("options") {
                self.parse_generic_options(false)?
            } else {
                Vec::new()
            };
            return Ok(Ddl::CreateForeignServer {
                if_not_exists,
                name,
                server_type,
                version,
                wrapper,
                options,
            });
        }
        if self.kw(Cast) {
            let pair = self.cast_pair()?;
            let parse_context = |p: &mut Self| -> Result<CastContext> {
                if !p.kw(As) {
                    return Ok(CastContext::Explicit);
                }
                if p.kw(Assignment) {
                    Ok(CastContext::Assignment)
                } else if p.word("implicit") {
                    Ok(CastContext::Implicit)
                } else {
                    Err(p.expected("ASSIGNMENT or IMPLICIT"))
                }
            };
            if self.kw(With) {
                if self.word("inout") {
                    let context = parse_context(self)?;
                    return Ok(Ddl::CreateInoutCast(Box::new(pair), context));
                }
                self.need(Function)?;
                let function = self.object(ObjectKind::Function)?;
                let context = parse_context(self)?;
                return Ok(Ddl::CreateFunctionCast(Box::new(pair), function, context));
            }
            self.need(Without)?;
            self.need(Function)?;
            let context = parse_context(self)?;
            return Ok(Ddl::CreateBinaryCast(Box::new(pair), context));
        }
        if self.kw(Database) {
            return self.create_database();
        }
        if self.kw(Tablespace) {
            return self.create_tablespace();
        }
        if self.word("collation") {
            let guard = self.if_absent()?;
            let name = self.name()?;
            if self.kw(From) {
                let source = self.name()?;
                return Ok(Ddl::CreateCollation(
                    name,
                    guard,
                    vec![(
                        crate::ast_expr::TextLiteral::from("from".to_owned()),
                        source.join("."),
                    )],
                ));
            }
            let options = self.parens(|p| {
                p.list(|p| {
                    let pos = p.position();
                    let key = if p.kw(From) {
                        "from".into()
                    } else {
                        p.label()?
                    };
                    p.require(&T::Eq, "'='")?;
                    let value = if matches!(p.peek(), T::StringLit(_)) {
                        p.string()?
                    } else if p.kw(True) {
                        "true".into()
                    } else if p.kw(False) {
                        "false".into()
                    } else {
                        p.label()?
                    };
                    Ok((crate::ast_expr::TextLiteral::located(key, pos), value))
                })
            })?;
            return Ok(Ddl::CreateCollation(name, guard, options));
        }
        if self.kw(Domain) {
            let name = self.name()?;
            self.kw(As);
            let base = self.type_name()?;
            let mut collation = None;
            let mut constraints = Vec::new();
            loop {
                if self.kw(Collate) {
                    if collation.is_some() {
                        return Err(self.invalid_syntax("multiple COLLATE clauses not allowed"));
                    }
                    collation = Some(self.name()?);
                } else if self.is_word("deferrable")
                    || (self.is_kw(Not) && self.nth_word(1, "deferrable"))
                    || self.is_word("initially")
                {
                    let off = self.offset();
                    return Err(self.error_at_position_only(
                        off,
                        sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                        "specifying constraint deferrability not supported for domains",
                    ));
                } else if matches!(
                    self.peek(),
                    T::Keyword(
                        Check
                            | Constraint
                            | Default
                            | Null
                            | Not
                            | Unique
                            | Primary
                            | References
                            | Generated
                    )
                ) {
                    constraints.push(self.constraint(true)?);
                } else {
                    break;
                }
            }
            if !matches!(self.peek(), T::Semi | T::Eof) {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::FEATURE_NOT_SUPPORTED,
                    "CREATE DOMAIN clauses are not supported",
                ));
            }
            return Ok(Ddl::CreateDomain(
                name,
                Box::new(base),
                collation,
                constraints,
            ));
        }
        if self.kw(Type) {
            let name = self.name()?;
            if self.at(&T::Semi) || self.at(&T::Eof) {
                return Ok(Ddl::CreateShellType(name));
            }
            if self.at(&T::LParen) {
                let options = self.base_type_options()?;
                return Ok(Ddl::DefineBaseType(name, options));
            }
            self.need(As)?;
            if self.eat(&T::LParen) {
                let columns = if self.eat(&T::RParen) {
                    vec![]
                } else {
                    let columns = self.list(Self::column)?;
                    self.require(&T::RParen, "')'")?;
                    columns
                };
                return Ok(Ddl::CreateComposite(name, columns));
            }
            if self.kw(Range) {
                return self.create_range(name);
            }
            self.need(Enum)?;
            self.require(&T::LParen, "'('")?;
            let labels = if self.eat(&T::RParen) {
                Vec::new()
            } else {
                let labels = self.list(Self::string)?;
                self.require(&T::RParen, "')'")?;
                labels
            };
            return Ok(Ddl::CreateEnum(name, labels));
        }
        if self.kw(Schema) {
            return self.create_schema();
        }
        let persistence = if self.kw(Temp) || self.kw(Temporary) {
            Some("TEMPORARY")
        } else if self.kw(Unlogged) {
            Some("UNLOGGED")
        } else {
            None
        };
        if self.kw(Table) {
            return self
                .create_table(persistence)
                .map(|x| Ddl::Table(Box::new(x)));
        }
        if self.kw(Sequence) {
            return Ok(Ddl::CreateSequence(Box::new(CreateSequence {
                if_not_exists: self.if_absent()?,
                temporary: persistence == Some("TEMPORARY"),
                unlogged: persistence == Some("UNLOGGED"),
                name: self.ddl_target()?,
                options: self.sequence_options(false)?,
            })));
        }
        if persistence.is_some() {
            return Err(self.expected("TABLE or SEQUENCE"));
        }
        let unique = self.kw(Unique);
        if self.kw(Index) {
            return self.create_index(unique).map(|x| Ddl::Index(Box::new(x)));
        }
        if unique {
            return Err(self.expected("INDEX"));
        }
        if self.kw(Role) || self.kw(Group) {
            return self.role(false);
        }
        if self.kw(User) {
            return self.user();
        }
        if self.kw(Policy) {
            return self.policy();
        }
        Err(self.expected("supported CREATE object category"))
    }
    fn cast_pair(&mut self) -> Result<(TypeName, TypeName)> {
        self.parens(|p| {
            let source = p.type_name()?;
            p.need(K::As)?;
            Ok((source, p.type_name()?))
        })
    }

    pub(crate) fn signed_i32(&mut self) -> Result<i32> {
        let negative = self.eat(&T::Minus);
        if !negative {
            self.eat(&T::Plus);
        }
        let T::IntLit(value) = self.peek() else {
            return Err(self.expected("integer"));
        };
        let value = value.clone();
        self.bump();
        let text = if negative { format!("-{value}") } else { value };
        text.parse::<i32>()
            .map_err(|_| self.expected("32-bit integer"))
    }

    fn create_database(&mut self) -> Result<Ddl> {
        let name = self.ident()?;
        self.kw(K::With);
        // Track option presence separately: DEFAULT is a supplied value.
        let mut owner = None;
        let mut template = None;
        let mut encoding = None;
        let mut lc_collate = None;
        let mut lc_ctype = None;
        let mut tablespace = None;
        let mut connection_limit = None;
        let mut strategy = None;
        loop {
            if self.word("connection_limit") {
                if connection_limit.is_some() {
                    return Err(self.expected("database option specified at most once"));
                }
                self.eat(&T::Eq);
                connection_limit = Some(if self.kw(K::Default) {
                    None
                } else {
                    Some(self.signed_i32()?)
                });
                continue;
            }
            if self.word("connection") {
                self.need(K::Limit)?;
                if connection_limit.is_some() {
                    return Err(self.expected("database option specified at most once"));
                }
                self.eat(&T::Eq);
                connection_limit = Some(if self.kw(K::Default) {
                    None
                } else {
                    Some(self.signed_i32()?)
                });
                continue;
            }
            let slot = if self.kw(K::Owner) {
                &mut owner
            } else if self.word("template") {
                &mut template
            } else if self.kw(K::Encoding) {
                &mut encoding
            } else if self.word("lc_collate") {
                &mut lc_collate
            } else if self.word("lc_ctype") {
                &mut lc_ctype
            } else if self.kw(K::Tablespace) {
                &mut tablespace
            } else if self.word("strategy") {
                &mut strategy
            } else {
                break;
            };
            if slot.is_some() {
                return Err(self.expected("database option specified at most once"));
            }
            self.eat(&T::Eq);
            *slot = Some(if self.kw(K::Default) {
                None
            } else if matches!(self.peek(), T::StringLit(_)) {
                Some(self.string()?)
            } else {
                Some(self.ident()?)
            });
        }
        Ok(Ddl::CreateDatabase(Box::new(CreateDatabase {
            name,
            owner: owner.flatten(),
            template: template.flatten(),
            encoding: encoding.flatten(),
            lc_collate: lc_collate.flatten(),
            lc_ctype: lc_ctype.flatten(),
            tablespace: tablespace.flatten(),
            connection_limit: connection_limit.flatten(),
            strategy: strategy.flatten(),
        })))
    }
    fn drop_database(&mut self) -> Result<Ddl> {
        let if_exists = self.if_exists()?;
        let name = self.ident()?;
        let with = self.kw(K::With);
        let force = if with || self.at(&T::LParen) {
            self.parens(|p| {
                p.need_word("force")?;
                while p.eat(&T::Comma) {
                    p.need_word("force")?;
                }
                Ok(true)
            })?
        } else {
            false
        };
        Ok(Ddl::DropDatabase(Box::new(DropDatabase {
            if_exists,
            name,
            force,
        })))
    }
    fn create_tablespace(&mut self) -> Result<Ddl> {
        let name = self.ident()?;
        let owner = if self.kw(K::Owner) {
            Some(self.ident()?)
        } else {
            None
        };
        self.need(K::Location)?;
        let location = self.string()?;
        let options = if self.kw(K::With) {
            self.parens(|p| p.list(Self::tablespace_option))?
        } else {
            Vec::new()
        };
        Ok(Ddl::CreateTablespace(Box::new(CreateTablespace {
            name,
            owner,
            location,
            options,
        })))
    }
    /// One reloption: `[namespace.]name [= value]`, with the value flattened like defGetString.
    fn tablespace_option(&mut self) -> Result<(Option<String>, String, Option<String>)> {
        let mut name = self.label()?;
        let mut namespace = None;
        if self.eat(&T::Dot) {
            namespace = Some(std::mem::replace(&mut name, self.label()?));
        }
        if !self.eat(&T::Eq) {
            return Ok((namespace, name, None));
        }
        let sign = if self.eat(&T::Minus) {
            "-"
        } else {
            self.eat(&T::Plus);
            ""
        };
        let value = match self.peek().clone() {
            T::IntLit(v) => v.parse::<i32>().map_or(v, |n| n.to_string()),
            T::FloatLit(v) => v,
            T::StringLit(v) if sign.is_empty() => v,
            T::Ident { .. } | T::Keyword(_) if sign.is_empty() => {
                return Ok((namespace, name, Some(self.label()?)));
            }
            _ => return Err(self.expected("option value")),
        };
        self.skip();
        Ok((namespace, name, Some(format!("{sign}{value}"))))
    }
    pub(crate) fn if_absent(&mut self) -> Result<bool> {
        if self.kw(K::If) {
            self.need(K::Not)?;
            self.need(K::Exists)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    pub(crate) fn if_exists(&mut self) -> Result<bool> {
        if self.kw(K::If) {
            self.need(K::Exists)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    pub(crate) fn cascade(&mut self) -> Option<bool> {
        if self.kw(K::Cascade) {
            Some(true)
        } else if self.kw(K::Restrict) {
            Some(false)
        } else {
            None
        }
    }
    fn stats_param(&mut self) -> Result<crate::ast_expr::Expr> {
        use crate::ast_expr::Expr;
        if self.at(&T::LParen) {
            self.parens(Self::expr)
        } else {
            let expr = self.bp(u8::MAX, false)?;
            match &expr {
                Expr::Name(parts) if parts.len() == 1 => Ok(expr),
                Expr::Call(call) if call.over.is_none() => Ok(expr),
                Expr::Cast(..) => Ok(expr),
                _ => Err(self.expected("column name or parenthesized expression")),
            }
        }
    }

    fn create_index(&mut self, unique: bool) -> Result<CreateIndex> {
        let concurrently = self.kw(K::Concurrently);
        let if_not_exists = self.if_absent()?;
        let name = if !if_not_exists && self.is_kw(K::On) {
            None
        } else {
            Some(self.ident()?)
        };
        self.need(K::On)?;
        let (table, only) = self.only_relation()?;
        let method = if self.kw(K::Using) {
            Some(self.ident()?)
        } else {
            None
        };
        let items = self.parens(|p| p.list(Self::index_key))?;
        let mut keys = Vec::with_capacity(items.len());
        let mut opclasses = Vec::with_capacity(items.len());
        let mut opclass_options = Vec::with_capacity(items.len());
        for (key, opclass, options) in items {
            keys.push(key);
            opclasses.push(opclass);
            opclass_options.push(options);
        }
        let include = if self.kw(K::Include) {
            self.parens(|p| p.list(Self::ident))?
        } else {
            vec![]
        };
        let nulls_not_distinct = if self.kw(K::Nulls) {
            let not_distinct = self.kw(K::Not);
            self.need(K::Distinct)?;
            not_distinct
        } else {
            false
        };
        let options = if self.kw(K::With) {
            self.parens(|p| p.list(Self::reloption))?
        } else {
            vec![]
        };
        let tablespace = if self.kw(K::Tablespace) {
            Some(self.ident()?)
        } else {
            None
        };
        let filter = self.predicate(K::Where)?;
        Ok(CreateIndex {
            unique,
            concurrently,
            if_not_exists,
            name,
            table,
            only,
            method,
            keys,
            opclasses,
            opclass_options,
            include,
            nulls_not_distinct,
            options,
            tablespace,
            filter,
        })
    }
    fn alter_all_in_tablespace(&mut self, kind: ObjectKind) -> Result<Ddl> {
        self.need(K::In)?;
        self.need(K::Tablespace)?;
        let tablespace = self.ident()?;
        let owned_by = if self.word("owned") {
            self.need(K::By)?;
            self.list(Self::principal)?
        } else {
            Vec::new()
        };
        self.need(K::Set)?;
        self.need(K::Tablespace)?;
        let target = self.ident()?;
        let nowait = self.kw(K::Nowait);
        Ok(Ddl::AlterAllInTablespace {
            kind,
            tablespace,
            owned_by,
            target,
            nowait,
        })
    }
    pub(crate) fn foreign_data_wrapper(&mut self) -> Result<()> {
        self.need_word("data")?;
        self.need_word("wrapper")
    }

    fn wrapper_options(&mut self, alter: bool) -> Result<WrapperOptions> {
        let mut out = WrapperOptions::default();
        loop {
            let pos = self.position();
            let disabled = self.kw(K::No);
            let slot = if self.word("handler") {
                &mut out.handler
            } else if disabled {
                self.need_word("validator")?;
                &mut out.validator
            } else if self.word("validator") {
                &mut out.validator
            } else if self.word("options") {
                out.options.extend(self.parse_generic_options(alter)?);
                continue;
            } else {
                return Ok(out);
            };
            if slot.is_some() {
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    "conflicting or redundant options",
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(pos),
                    ..Default::default()
                }));
            }
            *slot = Some(if disabled { None } else { Some(self.name()?) });
        }
    }

    fn drop_objects(&mut self) -> Result<DropObjects> {
        // DROP USER is DROP ROLE.
        let kind = if self.kw(K::Foreign) {
            if self.kw(K::Table) {
                Some(ObjectKind::ForeignTable)
            } else {
                self.foreign_data_wrapper()?;
                Some(ObjectKind::ForeignDataWrapper)
            }
        } else if self.word("server") {
            Some(ObjectKind::ForeignServer)
        } else if self.word("materialized") {
            self.need(K::View)?;
            Some(ObjectKind::MaterializedView)
        } else if self.word("aggregate") {
            Some(ObjectKind::Aggregate)
        } else if self.word("routine") {
            Some(ObjectKind::Routine)
        } else if self.word("conversion") {
            Some(ObjectKind::Conversion)
        } else if self.word("statistics") {
            Some(ObjectKind::Statistics)
        } else if self.word("extension") {
            Some(ObjectKind::Extension)
        } else if self.word("procedural") {
            self.need_word("language")?;
            Some(ObjectKind::Language)
        } else if self.word("language") {
            Some(ObjectKind::Language)
        } else if self.word("access") {
            self.need_word("method")?;
            Some(ObjectKind::AccessMethod)
        } else if self.word("text") {
            self.need_word("search")?;
            if self.word("parser") {
                Some(ObjectKind::TextSearchParser)
            } else if self.word("dictionary") {
                Some(ObjectKind::TextSearchDictionary)
            } else if self.word("template") {
                Some(ObjectKind::TextSearchTemplate)
            } else {
                self.need_word("configuration")?;
                Some(ObjectKind::TextSearchConfiguration)
            }
        } else {
            None
        };
        let kind = kind
            .or_else(|| (self.kw(K::User) || self.kw(K::Group)).then_some(ObjectKind::Role))
            .or_else(|| self.kw(K::Type).then_some(ObjectKind::Type))
            .or_else(|| self.kw(K::Domain).then_some(ObjectKind::Domain))
            .or_else(|| self.object_kind())
            .ok_or_else(|| self.expected("supported DROP object category"))?;
        let concurrently = kind == ObjectKind::Index && self.kw(K::Concurrently);
        let if_exists = self.if_exists()?;
        let hosted = matches!(
            kind,
            ObjectKind::Policy | ObjectKind::Rule | ObjectKind::Trigger
        );
        let objects = if hosted {
            vec![Object {
                name: vec![self.ident()?],
                signature: None,
                arg_modes: Vec::new(),
            }]
        } else {
            self.list(|p| p.object(kind))?
        };
        let on = if hosted {
            self.need(K::On)?;
            Some(self.name()?)
        } else {
            None
        };
        let cascade = if kind == ObjectKind::Role {
            None
        } else {
            self.cascade()
        };
        Ok(DropObjects {
            kind,
            concurrently,
            if_exists,
            objects,
            on,
            cascade,
        })
    }
    pub(crate) fn object_kind(&mut self) -> Option<ObjectKind> {
        [
            (K::Schema, ObjectKind::Schema),
            (K::Table, ObjectKind::Table),
            (K::Index, ObjectKind::Index),
            (K::Sequence, ObjectKind::Sequence),
            (K::View, ObjectKind::View),
            (K::Database, ObjectKind::Database),
            (K::Tablespace, ObjectKind::Tablespace),
            (K::Role, ObjectKind::Role),
            (K::Policy, ObjectKind::Policy),
            (K::Rule, ObjectKind::Rule),
            (K::Function, ObjectKind::Function),
            (K::Procedure, ObjectKind::Procedure),
            (K::Trigger, ObjectKind::Trigger),
        ]
        .into_iter()
        .find_map(|(k, kind)| self.kw(k).then_some(kind))
    }
    pub(crate) fn object(&mut self, kind: ObjectKind) -> Result<Object> {
        let name = if kind == ObjectKind::LargeObject {
            let T::IntLit(_) = self.peek() else {
                return Err(self.expected("large object OID"));
            };
            let T::IntLit(v) = self.bump() else {
                unreachable!()
            };
            vec![v]
        } else if matches!(
            kind,
            ObjectKind::Schema
                | ObjectKind::Database
                | ObjectKind::Tablespace
                | ObjectKind::Role
                | ObjectKind::ForeignDataWrapper
                | ObjectKind::ForeignServer
                | ObjectKind::Extension
                | ObjectKind::Language
                | ObjectKind::AccessMethod
        ) {
            vec![self.ident()?]
        } else {
            self.name()?
        };
        let mut arg_modes = Vec::new();
        let signature = if kind == ObjectKind::Aggregate {
            Some(self.aggregate_signature()?)
        } else if matches!(
            kind,
            ObjectKind::Function | ObjectKind::Procedure | ObjectKind::Routine
        ) && self.at(&T::LParen)
        {
            let keep_out = matches!(kind, ObjectKind::Procedure | ObjectKind::Routine);
            Some(self.parens(|p| {
                if p.at(&T::RParen) {
                    Ok(vec![])
                } else {
                    let args = p.list(|p| {
                        let mut mode = p.words(&[
                            ("in", "IN"),
                            ("out", "OUT"),
                            ("inout", "INOUT"),
                            ("variadic", "VARIADIC"),
                        ]);
                        let (_, ty) = if mode.is_none() {
                            let saved = p.pos;
                            if let Ok(ident) = p.ident()
                                && let Some(m) = p.words(&[
                                    ("in", "IN"),
                                    ("out", "OUT"),
                                    ("inout", "INOUT"),
                                    ("variadic", "VARIADIC"),
                                ])
                            {
                                mode = Some(m);
                                (Some(ident), p.type_name()?)
                            } else {
                                p.pos = saved;
                                p.argument_type()?
                            }
                        } else {
                            p.argument_type()?
                        };
                        Ok((mode, ty))
                    })?;
                    let mut types = Vec::new();
                    for (mode, ty) in args {
                        if keep_out {
                            arg_modes.push(mode);
                            types.push(ty);
                        } else if mode != Some("OUT") {
                            types.push(ty);
                        }
                    }
                    Ok(types)
                }
            })?)
        } else {
            None
        };
        Ok(Object {
            name,
            signature,
            arg_modes,
        })
    }

    pub(crate) fn aggregate_signature(&mut self) -> Result<Vec<TypeName>> {
        self.aggregate_signature_full().map(|(args, _, _)| args)
    }

    pub(crate) fn aggregate_signature_full(
        &mut self,
    ) -> Result<(Vec<TypeName>, Option<usize>, Vec<bool>)> {
        self.parens(|p| {
            if p.eat(&T::Star) {
                return Ok((vec![], None, vec![]));
            }
            if p.at(&T::RParen) {
                return Ok((vec![], None, vec![]));
            }
            let mut args = Vec::new();
            let mut variadic = Vec::new();
            if !p.is_kw(K::Order) {
                let direct = p.list(|p| {
                    let mode = p.words(&[("in", "IN"), ("variadic", "VARIADIC")]);
                    let (_, ty) = p.argument_type()?;
                    Ok((ty, mode == Some("VARIADIC")))
                })?;
                for (ty, is_var) in direct {
                    args.push(ty);
                    variadic.push(is_var);
                }
            }
            let direct_args = if p.kw(K::Order) {
                p.need(K::By)?;
                let split = args.len();
                let ordered = p.list(|p| {
                    let mode = p.words(&[("in", "IN"), ("variadic", "VARIADIC")]);
                    let (_, ty) = p.argument_type()?;
                    Ok((ty, mode == Some("VARIADIC")))
                })?;
                for (ty, is_var) in ordered {
                    args.push(ty);
                    variadic.push(is_var);
                }
                Some(split)
            } else {
                None
            };
            Ok((args, direct_args, variadic))
        })
    }

    fn create_aggregate(&mut self, replace: bool) -> Result<Ddl> {
        let name = self.name()?;
        let has_sig = self.at(&T::LParen)
            && self
                .after_parens(0)
                .is_some_and(|next| self.nth(next) == &T::LParen);
        let (args, direct_args, variadic_args) = if has_sig {
            let (a, d, v) = self.aggregate_signature_full()?;
            (Some(a), d, v)
        } else {
            (None, None, Vec::new())
        };
        let options = self.parens(|p| {
            p.list(|p| {
                let key = p.label()?;
                let val = if p.eat(&T::Eq) {
                    if matches!(p.peek(), T::StringLit(_)) {
                        p.string()?
                    } else if p.kw(K::True) {
                        "true".into()
                    } else if p.kw(K::False) {
                        "false".into()
                    } else if !(p.peek() == &T::Minus
                        && matches!(p.nth(1), T::IntLit(_) | T::FloatLit(_)))
                        && let Some(op) = crate::parser_expr::symbolic_operator(p.peek())
                    {
                        let s = op.to_owned();
                        p.skip();
                        s
                    } else if matches!(
                        key.as_str(),
                        "basetype" | "stype" | "stype1" | "mstype" | "sspace" | "msspace"
                    ) && !matches!(p.peek(), T::IntLit(_) | T::Minus | T::Plus)
                    {
                        let ty = p.type_name()?;
                        let mut out = ty.name.join(".");
                        for _ in &ty.array {
                            out.push_str("[]");
                        }
                        out
                    } else {
                        let neg = p.eat(&T::Minus);
                        match p.peek() {
                            T::IntLit(s) | T::FloatLit(s) => {
                                let s = s.clone();
                                p.skip();
                                if neg { format!("-{s}") } else { s }
                            }
                            T::Ident { .. } | T::Keyword(_) if !neg => {
                                let name = p.name()?.join(".");
                                if p.at(&T::LParen) {
                                    p.parens(|p| {
                                        if !p.at(&T::RParen) {
                                            p.type_name()?;
                                            while p.eat(&T::Comma) {
                                                p.type_name()?;
                                            }
                                        }
                                        Ok(())
                                    })?;
                                }
                                name
                            }
                            _ => return Err(p.expected("aggregate option value")),
                        }
                    }
                } else {
                    String::new()
                };
                Ok((key, val))
            })
        })?;
        Ok(Ddl::CreateAggregate(Box::new(CreateAggregate {
            replace,
            name,
            args,
            direct_args,
            variadic_args,
            options,
        })))
    }

    fn ts_options(&mut self) -> Result<Vec<TsOption>> {
        self.parens(|p| {
            p.list(|p| {
                let name = p.label()?;
                let (value, numeric) = if p.eat(&T::Eq) {
                    match p.peek() {
                        T::StringLit(_) => (Some(p.string()?), false),
                        T::IntLit(s) | T::FloatLit(s) => {
                            let s = s.clone();
                            p.skip();
                            (Some(s), true)
                        }
                        T::Ident { .. } | T::Keyword(_) => {
                            let mut parts = vec![p.label()?];
                            while p.eat(&T::Dot) {
                                parts.push(p.label()?);
                            }
                            (Some(parts.join(".")), false)
                        }
                        _ => return Err(p.expected("text search option value")),
                    }
                } else {
                    (None, false)
                };
                Ok(TsOption {
                    name,
                    value,
                    numeric,
                })
            })
        })
    }

    pub(crate) fn alter_object_action(&mut self) -> Result<AlterObjectAction> {
        use K::*;
        if self.kw(Rename) {
            self.need(To)?;
            Ok(AlterObjectAction::Rename(self.ident()?))
        } else if self.kw(Owner) {
            self.need(To)?;
            Ok(AlterObjectAction::Owner(self.principal()?))
        } else if self.kw(Set) {
            self.need(Schema)?;
            Ok(AlterObjectAction::Schema(self.ident()?))
        } else {
            Err(self.expected("RENAME TO, OWNER TO, or SET SCHEMA"))
        }
    }

    fn alter_text_search(&mut self) -> Result<Ddl> {
        use K::*;
        if self.word("dictionary") {
            let name = self.name()?;
            if self.is_kw(Rename) || self.is_kw(Owner) || self.is_kw(Set) {
                let action = self.alter_object_action()?;
                return Ok(Ddl::AlterGeneric {
                    kind: ObjectKind::TextSearchDictionary,
                    name,
                    action,
                });
            }
            let options = self.ts_options()?;
            return Ok(Ddl::AlterTextSearchDictionary { name, options });
        }
        if self.word("template") {
            let name = self.name()?;
            let action = self.alter_object_action()?;
            return Ok(Ddl::AlterGeneric {
                kind: ObjectKind::TextSearchTemplate,
                name,
                action,
            });
        }
        if self.word("parser") {
            let name = self.name()?;
            let action = self.alter_object_action()?;
            return Ok(Ddl::AlterGeneric {
                kind: ObjectKind::TextSearchParser,
                name,
                action,
            });
        }
        self.need_word("configuration")?;
        let name = self.name()?;
        if self.is_kw(Rename) || self.is_kw(Owner) || self.is_kw(Set) {
            let action = self.alter_object_action()?;
            return Ok(Ddl::AlterGeneric {
                kind: ObjectKind::TextSearchConfiguration,
                name,
                action,
            });
        }
        let action = if self.kw(Add) {
            self.need_word("mapping")?;
            self.need(For)?;
            let tokens = self.list(Self::label)?;
            self.need(With)?;
            let dicts = self.list(Self::name)?;
            AlterTsConfigAction::AddMapping { tokens, dicts }
        } else if self.kw(Alter) {
            self.need_word("mapping")?;
            let tokens = if self.kw(For) {
                self.list(Self::label)?
            } else {
                Vec::new()
            };
            if self.kw(Replace) {
                let old = self.name()?;
                self.need(With)?;
                let new = self.name()?;
                AlterTsConfigAction::ReplaceMapping { tokens, old, new }
            } else {
                self.need(With)?;
                let dicts = self.list(Self::name)?;
                AlterTsConfigAction::AlterMapping { tokens, dicts }
            }
        } else if self.kw(Drop) {
            self.need_word("mapping")?;
            let if_exists = self.if_exists()?;
            self.need(For)?;
            let tokens = self.list(Self::label)?;
            AlterTsConfigAction::DropMapping { if_exists, tokens }
        } else {
            return Err(self.expected("ADD, ALTER, or DROP MAPPING"));
        };
        Ok(Ddl::AlterTextSearchConfiguration { name, action })
    }

    fn base_type_options(&mut self) -> Result<Vec<(String, TypeName)>> {
        self.parens(|p| {
            p.list(|p| {
                let key_pos = p.position();
                let key = p.label()?;
                let make = |text: String, pos: std::num::NonZeroU32| TypeName {
                    name: vec![text],
                    array: Vec::new(),
                    modifiers: Vec::new(),
                    suffix: None,
                    builtin: false,
                    position: Some(pos),
                    cast_position: Some(key_pos),
                };
                let value = if p.eat(&T::Eq) {
                    let pos = p.position();
                    match p.peek().clone() {
                        T::StringLit(_) => make(p.string()?, pos),
                        T::IntLit(n) | T::FloatLit(n) => {
                            p.bump();
                            make(n, pos)
                        }
                        T::Minus => {
                            p.bump();
                            match p.peek().clone() {
                                T::IntLit(n) | T::FloatLit(n) => {
                                    p.bump();
                                    make(format!("-{n}"), pos)
                                }
                                _ => return Err(p.expected("numeric literal")),
                            }
                        }
                        T::Keyword(K::True) => {
                            p.bump();
                            make("true".into(), pos)
                        }
                        T::Keyword(K::False) => {
                            p.bump();
                            make("false".into(), pos)
                        }
                        _ => {
                            let mut tn = p.type_name()?;
                            tn.cast_position = Some(key_pos);
                            tn
                        }
                    }
                } else {
                    make("true".into(), key_pos)
                };
                Ok((key, value))
            })
        })
    }

    pub(crate) fn parse_generic_options(
        &mut self,
        allow_action: bool,
    ) -> Result<Vec<GenericOption>> {
        use K::*;
        use std::option::Option::{None, Some};
        self.parens(|p| {
            p.list(|p| {
                let action = if allow_action {
                    if p.kw(Add) {
                        GenericOptionAction::Add
                    } else if p.kw(Set) {
                        GenericOptionAction::Set
                    } else if p.kw(Drop) {
                        GenericOptionAction::Drop
                    } else {
                        GenericOptionAction::Add
                    }
                } else {
                    GenericOptionAction::Add
                };
                let name = p.label()?;
                let value = if action == GenericOptionAction::Drop {
                    None
                } else {
                    Some(p.string()?)
                };
                Ok(GenericOption {
                    action,
                    name,
                    value,
                })
            })
        })
    }

    fn parse_publication_options(&mut self) -> Result<Vec<RelOption>> {
        let mut seen = std::collections::BTreeSet::new();
        self.parens(|p| {
            p.list(|p| {
                let pos = p.position();
                let opt = p.reloption()?;
                if opt.namespace.is_none() {
                    let key = opt.name.to_ascii_lowercase();
                    if matches!(
                        key.as_str(),
                        "publish" | "publish_via_partition_root" | "publish_generated_columns"
                    ) && !seen.insert(key)
                    {
                        return Err(sylphx_pg_error::PgError::error(
                            sylphx_pg_error::SqlState::SYNTAX_ERROR,
                            "conflicting or redundant options",
                        )
                        .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                            position: Some(pos),
                            ..std::default::Default::default()
                        }));
                    }
                }
                Ok(opt)
            })
        })
    }

    fn parse_publication_objects(&mut self) -> Result<PublicationScope> {
        use K::*;
        use std::option::Option::{None, Some};
        let mut schemas = vec![];
        let mut tables = vec![];
        let mut mode = None; // true = TABLE, false = TABLES IN SCHEMA
        loop {
            if self.kw(Table) {
                mode = Some(true);
            } else if self.word("tables") {
                self.need(In)?;
                self.need(Schema)?;
                mode = Some(false);
            } else if mode.is_none() {
                if self.at(&T::Keyword(CurrentSchema)) || self.can_ident() {
                    let pos = self.position();
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::SYNTAX_ERROR,
                        "invalid publication object list",
                    )
                    .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                        detail: Some(
                            "One of TABLE or TABLES IN SCHEMA must be specified before a standalone table or schema name."
                                .into(),
                        ),
                        position: Some(pos),
                        ..std::default::Default::default()
                    }));
                }
                return Err(self.expected("TABLE or TABLES IN SCHEMA"));
            }
            if mode == Some(true) {
                if !tables.is_empty() && self.at(&T::Keyword(CurrentSchema)) {
                    let pos = self.position();
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::SYNTAX_ERROR,
                        "invalid table name",
                    )
                    .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                        position: Some(pos),
                        ..std::default::Default::default()
                    }));
                }
                let only = self.kw(Only);
                let rel = self.name()?;
                self.eat(&T::Star);
                let columns = if self.at(&T::LParen) {
                    self.parens(|p| p.list(Self::ident))?
                } else {
                    vec![]
                };
                let (filter, filter_pos) = if self.kw(Where) {
                    let (pos, expr) = self.parens(|p| {
                        let pos = p.position();
                        Ok((pos, p.expr()?))
                    })?;
                    (Some(expr), Some(pos))
                } else {
                    (None, None)
                };
                tables.push(PublicationTable {
                    name: rel,
                    only,
                    columns,
                    filter,
                    filter_pos,
                });
            } else {
                let schema_pos = self.position();
                let schema = if self.kw(CurrentSchema) {
                    None
                } else {
                    let ident = self.ident()?;
                    if !schemas.is_empty() && self.eat(&T::Dot) {
                        return Err(sylphx_pg_error::PgError::error(
                            sylphx_pg_error::SqlState::SYNTAX_ERROR,
                            "invalid schema name",
                        )
                        .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                            position: Some(schema_pos),
                            ..std::default::Default::default()
                        }));
                    }
                    Some(ident)
                };
                if !schemas.is_empty() && self.at(&T::LParen) {
                    let _ = self.parens(|p| p.list(Self::ident))?;
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::SYNTAX_ERROR,
                        "column specification not allowed for schema",
                    )
                    .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                        position: Some(schema_pos),
                        ..std::default::Default::default()
                    }));
                }
                if !schemas.is_empty() && self.kw(Where) {
                    let _ = self.parens(Self::expr)?;
                    return Err(sylphx_pg_error::PgError::error(
                        sylphx_pg_error::SqlState::SYNTAX_ERROR,
                        "WHERE clause not allowed for schema",
                    )
                    .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                        position: Some(schema_pos),
                        ..std::default::Default::default()
                    }));
                }
                schemas.push(schema);
            }
            if !self.eat(&T::Comma) {
                break;
            }
        }
        Ok(PublicationScope::Objects { schemas, tables })
    }

    fn parse_publication_all_scope(&mut self) -> Result<PublicationScope> {
        use K::*;
        use std::option::Option::{self, None, Some};
        let mut all_tables = false;
        let mut all_sequences = false;
        let mut excluded = vec![];
        let mut all_pos = self.position();
        let mut duplicate: Option<(&'static str, std::num::NonZeroU32)> = None;
        loop {
            if self.word("tables") {
                if all_tables && duplicate.is_none() {
                    duplicate = Some(("ALL TABLES can be specified only once.", all_pos));
                }
                all_tables = true;
                if self.kw(Except) {
                    excluded.extend(self.parens(|p| {
                        p.need(Table)?;
                        let only = p.kw(Only);
                        let mut names = vec![(p.name()?, only)];
                        p.eat(&T::Star);
                        while p.eat(&T::Comma) {
                            p.kw(Table);
                            let only = p.kw(Only);
                            names.push((p.name()?, only));
                            p.eat(&T::Star);
                        }
                        Ok(names)
                    })?);
                }
            } else if self.word("sequences") {
                if all_sequences && duplicate.is_none() {
                    duplicate = Some(("ALL SEQUENCES can be specified only once.", all_pos));
                }
                all_sequences = true;
            } else {
                return Err(self.expected("TABLES or SEQUENCES"));
            }
            if self.eat(&T::Comma) {
                all_pos = self.position();
                self.need(All)?;
            } else {
                break;
            }
        }
        if let Some((detail, pos)) = duplicate {
            return Err(sylphx_pg_error::PgError::error(
                sylphx_pg_error::SqlState::SYNTAX_ERROR,
                "invalid publication object list",
            )
            .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                detail: Some(detail.into()),
                position: Some(pos),
                ..std::default::Default::default()
            }));
        }
        Ok(match (all_tables, all_sequences) {
            (true, true) => PublicationScope::AllTablesAndSequences(excluded),
            (true, false) => PublicationScope::AllTables(excluded),
            (false, true) => PublicationScope::AllSequences,
            (false, false) => unreachable!(),
        })
    }
}
