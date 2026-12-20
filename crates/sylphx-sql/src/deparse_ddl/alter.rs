use super::*;

impl Writer<'_> {
    pub(super) fn alter_action(&mut self, a: &AlterAction) {
        match a {
            AlterAction::AttachPartition(child, bound, _, _) => {
                self.push("ATTACH PARTITION ");
                self.name(child);
                self.partition_bound(bound);
            }
            AlterAction::DetachPartition(child, mode) => {
                self.push("DETACH PARTITION ");
                self.name(child);
                self.push(match mode {
                    DetachMode::Immediate => "",
                    DetachMode::Concurrently => " CONCURRENTLY",
                    DetachMode::Finalize => " FINALIZE",
                });
            }
            AlterAction::Inherit(parent, attach) => {
                self.push(if *attach { "INHERIT " } else { "NO INHERIT " });
                self.name(parent);
            }
            AlterAction::OfType(ty) => {
                self.push("OF ");
                self.type_name(ty);
            }
            AlterAction::NotOf => {
                self.push("NOT OF");
            }
            AlterAction::SetWithoutOids => {
                self.push("SET WITHOUT OIDS");
            }
            AlterAction::Owner(role) => {
                self.push("OWNER TO ");
                self.principal(role);
            }
            AlterAction::RowSecurity(action) => {
                self.push(action);
                self.push(" ROW LEVEL SECURITY");
            }
            AlterAction::Trigger(target, mode) => {
                self.push(match mode {
                    crate::ast_ddl::TriggerEnableMode::Origin => "ENABLE TRIGGER ",
                    crate::ast_ddl::TriggerEnableMode::Always => "ENABLE ALWAYS TRIGGER ",
                    crate::ast_ddl::TriggerEnableMode::Replica => "ENABLE REPLICA TRIGGER ",
                    crate::ast_ddl::TriggerEnableMode::Disabled => "DISABLE TRIGGER ",
                });
                match target {
                    crate::ast_ddl::TriggerTarget::Named(name) => self.ident(name),
                    crate::ast_ddl::TriggerTarget::All => self.push("ALL"),
                    crate::ast_ddl::TriggerTarget::User => self.push("USER"),
                }
            }
            AlterAction::Rule(name, mode) => {
                self.push(match mode {
                    crate::ast_ddl::TriggerEnableMode::Origin => "ENABLE RULE ",
                    crate::ast_ddl::TriggerEnableMode::Always => "ENABLE ALWAYS RULE ",
                    crate::ast_ddl::TriggerEnableMode::Replica => "ENABLE REPLICA RULE ",
                    crate::ast_ddl::TriggerEnableMode::Disabled => "DISABLE RULE ",
                });
                self.ident(name);
            }
            AlterAction::AddColumn(guard, col) => {
                self.push("ADD COLUMN ");
                self.if_absent(*guard);
                self.column(col);
            }
            AlterAction::DropColumn(guard, n, c) | AlterAction::DropConstraint(guard, n, c) => {
                self.push(if matches!(a, AlterAction::DropColumn(..)) {
                    "DROP COLUMN "
                } else {
                    "DROP CONSTRAINT "
                });
                self.if_exists(*guard);
                self.ident(n);
                self.cascade(*c);
            }
            AlterAction::AddConstraint {
                constraint,
                not_valid,
            } => {
                self.push("ADD ");
                self.constraint(constraint);
                if *not_valid {
                    self.push(" NOT VALID");
                }
            }
            AlterAction::AddConstraintUsingIndex {
                name,
                index,
                primary,
                ..
            } => {
                self.push("ADD ");
                if let Some(name) = name {
                    self.push("CONSTRAINT ");
                    self.ident(name);
                    self.push(" ");
                }
                self.push(if *primary { "PRIMARY KEY" } else { "UNIQUE" });
                self.push(" USING INDEX ");
                self.ident(index);
            }
            AlterAction::ValidateConstraint(name) => {
                self.push("VALIDATE CONSTRAINT ");
                self.ident(name);
            }
            AlterAction::AlterConstraint {
                name,
                enforced,
                timing,
                inherit,
            } => {
                self.push("ALTER CONSTRAINT ");
                self.ident(name);
                if let Some(timing) = timing {
                    self.push(match timing {
                        ConstraintTiming::NotDeferrable => " NOT DEFERRABLE",
                        ConstraintTiming::InitiallyImmediate => " DEFERRABLE INITIALLY IMMEDIATE",
                        ConstraintTiming::InitiallyDeferred => " DEFERRABLE INITIALLY DEFERRED",
                    });
                }
                if let Some(enforced) = enforced {
                    self.push(if *enforced {
                        " ENFORCED"
                    } else {
                        " NOT ENFORCED"
                    });
                }
                if let Some(inherit) = inherit {
                    self.push(if *inherit { " INHERIT" } else { " NO INHERIT" });
                }
            }
            AlterAction::RenameConstraint(old, new) => {
                self.push("RENAME CONSTRAINT ");
                self.ident(old);
                self.push(" TO ");
                self.ident(new);
            }
            AlterAction::RenameColumn(old, new) => {
                self.push("RENAME COLUMN ");
                self.ident(old);
                self.push(" TO ");
                self.ident(new);
            }
            AlterAction::Rename(n) => {
                self.push("RENAME TO ");
                self.ident(n);
            }
            AlterAction::ClusterIndex(Some(name)) => {
                self.push("CLUSTER ON ");
                self.ident(name);
            }
            AlterAction::ClusterIndex(None) => self.push("SET WITHOUT CLUSTER"),
            AlterAction::ReplicaIdentity(mode) => {
                self.push("REPLICA IDENTITY ");
                match mode {
                    ReplicaIdentity::Default => self.push("DEFAULT"),
                    ReplicaIdentity::Full => self.push("FULL"),
                    ReplicaIdentity::Nothing => self.push("NOTHING"),
                    ReplicaIdentity::UsingIndex(name) => {
                        self.push("USING INDEX ");
                        self.ident(name);
                    }
                }
            }
            AlterAction::SetLogged(logged) => {
                self.push(if *logged {
                    "SET LOGGED"
                } else {
                    "SET UNLOGGED"
                });
            }
            AlterAction::StorageOptions { reset, options } => {
                self.push(if *reset { "RESET " } else { "SET " });
                self.reloption_list(options);
            }
            AlterAction::Schema(n) => {
                self.push("SET SCHEMA ");
                self.ident(n);
            }
            AlterAction::Null(n, not) => {
                self.push("ALTER COLUMN ");
                self.ident(n);
                self.push(if *not {
                    " SET NOT NULL"
                } else {
                    " DROP NOT NULL"
                });
            }
            AlterAction::Default(n, e) => {
                self.push("ALTER COLUMN ");
                self.ident(n);
                if let Some(e) = e {
                    self.push(" SET DEFAULT ");
                    self.expr(e);
                } else {
                    self.push(" DROP DEFAULT");
                }
            }
            AlterAction::AddIdentity(column, identity) => {
                self.push("ALTER COLUMN ");
                self.ident(column);
                self.push(" ADD ");
                self.identity(identity);
            }
            AlterAction::SetIdentity(column, options) => {
                self.push("ALTER COLUMN ");
                self.ident(column);
                for option in options {
                    match option {
                        IdentityOption::Generation(mode) => {
                            self.push(" SET GENERATED ");
                            self.identity_generation(*mode);
                        }
                        IdentityOption::Sequence(option) => {
                            self.push(if matches!(option, SequenceOption::Restart(_)) {
                                " "
                            } else {
                                " SET "
                            });
                            self.sequence_option(option);
                        }
                    }
                }
            }
            AlterAction::DropIdentity(column, guard) => {
                self.push("ALTER COLUMN ");
                self.ident(column);
                self.push(" DROP IDENTITY");
                if *guard {
                    self.push(" IF EXISTS");
                }
            }
            AlterAction::DropExpression(column, guard) => {
                self.push("ALTER COLUMN ");
                self.ident(column);
                self.push(" DROP EXPRESSION");
                if *guard {
                    self.push(" IF EXISTS");
                }
            }
            AlterAction::SetExpression(column, expr) => {
                self.push("ALTER COLUMN ");
                self.ident(column);
                self.push(" SET EXPRESSION AS (");
                self.expr(expr);
                self.push(")");
            }
            AlterAction::SetTablespace(name) => {
                self.push("SET TABLESPACE ");
                self.ident(name);
            }
            AlterAction::SetAccessMethod(method) => {
                self.push("SET ACCESS METHOD ");
                match method {
                    Some(name) => self.ident(name),
                    None => self.push("DEFAULT"),
                }
            }
            AlterAction::SetStorage(n, mode) => {
                self.push("ALTER COLUMN ");
                self.ident(n);
                self.push(" SET STORAGE ");
                self.ident(mode);
            }
            AlterAction::SetCompression(n, method) => {
                self.push("ALTER COLUMN ");
                self.ident(n);
                self.push(" SET COMPRESSION ");
                self.ident(method);
            }
            AlterAction::SetStatistics(n, target) => {
                self.push("ALTER COLUMN ");
                self.ident(n);
                self.push(&format!(" SET STATISTICS {target}"));
            }
            AlterAction::ColumnOptions(n, opts) => {
                self.push("ALTER COLUMN ");
                self.ident(n);
                self.push(" SET ");
                self.reloption_list(opts);
            }
            AlterAction::ResetColumnOptions(n, opts) => {
                self.push("ALTER COLUMN ");
                self.ident(n);
                self.push(" RESET (");
                self.list(opts, |w, opt| w.ident(opt));
                self.push(")");
            }
            AlterAction::GenericOptions(opts) => {
                self.generic_options(opts, true);
            }
            AlterAction::ColumnGenericOptions(n, opts) => {
                self.push("ALTER COLUMN ");
                self.ident(n);
                self.generic_options(opts, true);
            }
            AlterAction::Type(n, ty, coll, e) => {
                self.push("ALTER COLUMN ");
                self.ident(&n[0]);
                self.push(" TYPE ");
                self.type_name(ty);
                if let Some(coll) = coll {
                    self.push(" COLLATE ");
                    self.name(coll);
                }
                self.predicate(" USING ", e.as_ref());
            }
        }
    }
}
