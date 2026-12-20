//! Syntax-only migration classification; neither name binding nor authorization.

use super::{DdlKind, SafetyTarget, StatementSafetySummary};
use crate::{
    ast::{Ident, Statement},
    ast_ddl::{AlterAction, Ddl, GrantTarget, ObjectKind},
};

fn operator_target(op: &crate::ast_expr::OperatorName) -> SafetyTarget<'_> {
    SafetyTarget {
        catalog: None,
        schema: op.schema.as_deref(),
        object: Some(&op.symbol),
        name: std::slice::from_ref(&op.symbol),
    }
}

impl<'a> SafetyTarget<'a> {
    fn new(kind: ObjectKind, name: &'a [Ident]) -> Self {
        let qualified = !matches!(
            kind,
            ObjectKind::Schema
                | ObjectKind::Role
                | ObjectKind::Database
                | ObjectKind::Tablespace
                | ObjectKind::ForeignDataWrapper
                | ObjectKind::ForeignServer
                | ObjectKind::Extension
                | ObjectKind::Language
                | ObjectKind::AccessMethod
                | ObjectKind::LargeObject
        );
        Self {
            catalog: if qualified && name.len() == 3 {
                Some(&name[0])
            } else {
                None
            },
            schema: if kind == ObjectKind::Schema {
                name.last().map(String::as_str)
            } else if qualified {
                name.len()
                    .checked_sub(2)
                    .and_then(|i| name.get(i))
                    .map(String::as_str)
            } else {
                None
            },
            object: if kind == ObjectKind::Schema {
                None
            } else {
                name.last().map(String::as_str)
            },
            name,
        }
    }
}

impl<'a> StatementSafetySummary<'a> {
    /// Inspects a statement without resolving catalog names or executing it.
    pub fn inspect(statement: &'a Statement) -> Self {
        use DdlKind as K;
        use ObjectKind as O;
        let mut out = Self {
            kind: None,
            targets: vec![],
            on_relation: None,
            concurrently: false,
            destructive: false,
        };
        let Statement::Ddl(ddl) = statement else {
            return out;
        };
        let (kind, category, name): (_, _, &[Ident]) = match ddl.as_ref() {
            Ddl::SecurityLabel(_) => {
                out.kind = Some(K::SecurityLabel);
                return out;
            }
            Ddl::Comment(_) => {
                out.kind = Some(K::Comment);
                return out;
            }
            Ddl::CreateDatabase(spec) => (
                K::CreateDatabase,
                O::Database,
                std::slice::from_ref(&spec.name),
            ),
            Ddl::DropDatabase(spec) => {
                out.destructive = true;
                (
                    K::Drop(O::Database),
                    O::Database,
                    std::slice::from_ref(&spec.name),
                )
            }
            Ddl::CreatePublication(name, _, _) => (
                K::CreatePublication,
                O::Database,
                std::slice::from_ref(name),
            ),
            Ddl::AlterPublication(spec) => (
                K::AlterPublication,
                O::Database,
                std::slice::from_ref(&spec.name),
            ),
            Ddl::DropPublication(_, names, _) => {
                out.kind = Some(K::DropPublication);
                out.destructive = true;
                for name in names {
                    out.targets
                        .push(SafetyTarget::new(O::Database, std::slice::from_ref(name)));
                }
                return out;
            }
            Ddl::Schema(spec) => {
                out.kind = Some(K::CreateSchema);
                if let Some(name) = spec.name.as_ref().or(match &spec.owner {
                    Some(crate::ast_ddl::Principal::Role(name)) => Some(name),
                    _ => None,
                }) {
                    out.targets
                        .push(SafetyTarget::new(O::Schema, std::slice::from_ref(name)));
                }
                return out;
            }
            Ddl::CreateCollation(..) => {
                out.kind = Some(K::CreateCollation);
                return out;
            }
            Ddl::DropCollation(..) => {
                out.kind = Some(K::DropCollation);
                out.destructive = true;
                return out;
            }
            Ddl::CreateDomain(name, ..) => (K::CreateDomain, O::Domain, name),
            Ddl::AlterDomain(name, ..) => (K::AlterDomain, O::Domain, name),
            Ddl::CreateOperator(spec) => {
                out.kind = Some(K::CreateOperator);
                out.targets.push(operator_target(&spec.name));
                out.targets
                    .push(SafetyTarget::new(O::Function, &spec.function));
                return out;
            }
            Ddl::AlterOperator(spec) => {
                out.kind = Some(K::AlterOperator);
                out.targets.push(operator_target(&spec.name));
                return out;
            }
            Ddl::AlterOperatorMeta { name, .. } => {
                out.kind = Some(K::AlterOperator);
                out.targets.push(operator_target(name));
                return out;
            }
            Ddl::CreateOperatorClass(spec) => (K::CreateOperatorClass, O::Operator, &spec.name),
            Ddl::CreateOperatorFamily { name, .. } => (K::CreateOperatorClass, O::Operator, name),
            Ddl::AlterOperatorClass { name, .. } => (K::AlterOperator, O::Operator, name),
            Ddl::AlterOperatorFamily { name, .. } => (K::AlterOperator, O::Operator, name),
            Ddl::CreateLanguage { name, .. } => {
                out.kind = Some(K::CreateConversion);
                out.targets
                    .push(SafetyTarget::new(O::Language, std::slice::from_ref(name)));
                return out;
            }
            Ddl::AlterGeneric { kind, name, .. } => {
                out.kind = Some(K::AlterAggregate);
                out.targets.push(SafetyTarget::new(*kind, name));
                return out;
            }
            Ddl::DropOperatorClass(_, name, ..) => {
                out.kind = Some(K::DropOperatorClass);
                out.destructive = true;
                out.targets.push(SafetyTarget::new(O::Operator, name));
                return out;
            }
            Ddl::DropOperatorFamily(_, name, ..) => {
                out.kind = Some(K::DropOperatorFamily);
                out.destructive = true;
                out.targets.push(SafetyTarget::new(O::Operator, name));
                return out;
            }
            Ddl::CreateAggregate(spec) => {
                out.kind = Some(K::CreateAggregate);
                out.targets
                    .push(SafetyTarget::new(O::Aggregate, &spec.name));
                return out;
            }
            Ddl::AlterAggregate(spec) => {
                out.kind = Some(K::AlterAggregate);
                out.targets
                    .push(SafetyTarget::new(O::Aggregate, &spec.name));
                return out;
            }
            Ddl::CreateStatistics(spec) => {
                out.kind = Some(K::CreateStatistics);
                if let Some(name) = &spec.name {
                    out.targets.push(SafetyTarget::new(O::Statistics, name));
                }
                return out;
            }
            Ddl::AlterStatisticsTarget { name, .. } => {
                out.kind = Some(K::AlterAggregate);
                out.targets.push(SafetyTarget::new(O::Statistics, name));
                return out;
            }
            Ddl::CreateConversion { name, .. } => {
                out.kind = Some(K::CreateConversion);
                out.targets.push(SafetyTarget::new(O::Conversion, name));
                return out;
            }
            Ddl::CreateTextSearch { kind, name, .. } => {
                out.kind = Some(K::CreateTextSearch);
                out.targets.push(SafetyTarget::new(*kind, name));
                return out;
            }
            Ddl::AlterTextSearchDictionary { name, .. } => {
                out.kind = Some(K::AlterTextSearch);
                out.targets
                    .push(SafetyTarget::new(O::TextSearchDictionary, name));
                return out;
            }
            Ddl::AlterTextSearchConfiguration { name, .. } => {
                out.kind = Some(K::AlterTextSearch);
                out.targets
                    .push(SafetyTarget::new(O::TextSearchConfiguration, name));
                return out;
            }
            Ddl::DropOperator(spec) => {
                out.kind = Some(K::Drop(O::Operator));
                out.destructive = true;
                out.targets
                    .extend(spec.objects.iter().map(|(op, _)| operator_target(op)));
                return out;
            }
            Ddl::CreateBinaryCast(pair, _) | Ddl::CreateInoutCast(pair, _) => {
                out.kind = Some(K::CreateBinaryCast);
                for ty in [&pair.0, &pair.1] {
                    out.targets.push(SafetyTarget::new(O::Type, &ty.name));
                }
                return out;
            }
            Ddl::CreateFunctionCast(pair, function, _) => {
                out.kind = Some(K::CreateFunctionCast);
                out.targets
                    .push(SafetyTarget::new(O::Function, &function.name));
                for ty in [&pair.0, &pair.1] {
                    out.targets.push(SafetyTarget::new(O::Type, &ty.name));
                }
                return out;
            }
            Ddl::DropCast(pair, _) => {
                out.kind = Some(K::DropCast);
                out.destructive = true;
                for ty in [&pair.0, &pair.1] {
                    out.targets.push(SafetyTarget::new(O::Type, &ty.name));
                }
                return out;
            }
            Ddl::CreateShellType(name) => (K::CreateShellType, O::Type, name),
            Ddl::DefineBaseType(name, _) => (K::DefineBaseType, O::Type, name),
            Ddl::CreateEnum(name, _) => (K::CreateEnum, O::Type, name),
            Ddl::CreateComposite(name, _) => (K::CreateComposite, O::Type, name),
            Ddl::AlterComposite(name, actions) => {
                out.destructive = actions
                    .iter()
                    .any(|a| !matches!(a, crate::ast_ddl::CompositeAction::Add(..)));
                (K::AlterComposite, O::Type, name)
            }
            Ddl::CreateRange(range) => (K::CreateRange, O::Type, &range.name),
            Ddl::AddEnumValue(name, ..) => (K::AddEnumValue, O::Type, name),
            Ddl::RenameEnumValue(name, ..) => (K::RenameEnumValue, O::Type, name),
            Ddl::RenameType(name, _) => (K::RenameType, O::Type, name),
            Ddl::AlterTypeOwner(name, _) => (K::AlterTypeOwner, O::Type, name),
            Ddl::AlterTypeSet(name, _) => (K::AlterTypeSet, O::Type, name),
            Ddl::AlterTypeSchema(name, _) => (K::AlterTypeSchema, O::Type, name),
            Ddl::AlterViewOwner {
                materialized, name, ..
            } => (
                if *materialized {
                    K::AlterMaterializedView
                } else {
                    K::AlterView
                },
                O::View,
                name,
            ),
            Ddl::AlterViewOptions { name, .. }
            | Ddl::AlterViewColumnDefault { name, .. }
            | Ddl::AlterViewRenameColumn { name, .. } => (K::AlterView, O::View, name),
            Ddl::AlterLargeObjectOwner { oid, .. } => (
                K::AlterLargeObject,
                O::LargeObject,
                std::slice::from_ref(oid),
            ),
            Ddl::Table(table) => (K::CreateTable, O::Table, &table.name),
            Ddl::AlterTable(table) => {
                out.destructive = table.actions.iter().any(|a| {
                    matches!(
                        a,
                        AlterAction::DropColumn(..)
                            | AlterAction::DropConstraint(..)
                            | AlterAction::DropIdentity(..)
                            | AlterAction::DropExpression(..)
                    )
                });
                (
                    if table.materialized {
                        K::AlterMaterializedView
                    } else {
                        K::AlterTable
                    },
                    if table.materialized {
                        O::View
                    } else {
                        O::Table
                    },
                    &table.name,
                )
            }
            Ddl::CreateSequence(seq) => (K::CreateSequence, O::Sequence, &seq.name),
            Ddl::AlterSequence(seq) => (K::AlterSequence, O::Sequence, &seq.name),
            Ddl::ReindexSchema(name, concurrently) => {
                out.concurrently = *concurrently;
                (K::ReindexSchema, O::Schema, std::slice::from_ref(name))
            }
            Ddl::Reindex(name, concurrently) => {
                out.concurrently = *concurrently;
                (K::Reindex, O::Index, name)
            }
            Ddl::ReindexTable(name, concurrently) => {
                out.concurrently = *concurrently;
                (K::ReindexTable, O::Table, name)
            }
            Ddl::ReindexSpec(spec) => {
                out.concurrently = spec.concurrently;
                match spec.kind {
                    "SCHEMA" => (K::ReindexSchema, O::Schema, spec.name.as_slice()),
                    "TABLE" => (K::ReindexTable, O::Table, spec.name.as_slice()),
                    _ => (K::Reindex, O::Index, spec.name.as_slice()),
                }
            }
            Ddl::AlterIndex(name, _)
            | Ddl::AlterIndexTablespace(name, _)
            | Ddl::RenameIndex(name, ..)
            | Ddl::IndexStatistics(name, ..)
            | Ddl::AttachIndexPartition(name, _) => (K::AlterIndex, O::Index, name),
            Ddl::AlterAllInTablespace { tablespace, .. } => (
                K::AlterTablespace,
                O::Tablespace,
                std::slice::from_ref(tablespace),
            ),
            Ddl::Index(index) => {
                out.concurrently = index.concurrently;
                (K::CreateIndex, O::Table, &index.table)
            }
            Ddl::Cluster(name, _) => {
                if let Some(name) = name {
                    (K::Cluster, O::Table, name.as_slice())
                } else {
                    out.kind = Some(K::Cluster);
                    return out;
                }
            }
            Ddl::Repack(repack) => {
                if let Some(name) = &repack.table {
                    (K::Cluster, O::Table, name.as_slice())
                } else {
                    out.kind = Some(K::Cluster);
                    return out;
                }
            }
            Ddl::View(_, name, ..) => (K::CreateView, O::View, name),
            Ddl::MaterializedView(name, ..) => {
                (K::CreateMaterializedView, O::MaterializedView, name)
            }
            Ddl::RefreshMaterializedView(name, concurrently, _) => {
                out.concurrently = *concurrently;
                (K::RefreshMaterializedView, O::MaterializedView, name)
            }
            Ddl::Role(role) => (
                if role.alter {
                    K::AlterRole
                } else {
                    K::CreateRole
                },
                O::Role,
                std::slice::from_ref(&role.name),
            ),
            Ddl::Grant(grant) => {
                out.kind = Some(if grant.revoke { K::Revoke } else { K::Grant });
                out.targets = match &grant.target {
                    Some(GrantTarget::Objects(kind, targets)) => targets
                        .iter()
                        .map(|o| SafetyTarget::new(*kind, &o.name))
                        .collect(),
                    Some(
                        GrantTarget::AllTables(schemas)
                        | GrantTarget::AllSequences(schemas)
                        | GrantTarget::AllFunctions(schemas)
                        | GrantTarget::AllProcedures(schemas)
                        | GrantTarget::AllRoutines(schemas),
                    ) => schemas
                        .iter()
                        .map(|name| SafetyTarget::new(O::Schema, std::slice::from_ref(name)))
                        .collect(),
                    None => vec![],
                };
                return out;
            }
            Ddl::AlterDefaultPrivileges(dp) => {
                out.kind = Some(if dp.revoke { K::Revoke } else { K::Grant });
                out.targets = dp
                    .in_schemas
                    .iter()
                    .map(|name| SafetyTarget::new(O::Schema, std::slice::from_ref(name)))
                    .collect();
                return out;
            }
            Ddl::Policy(policy) => (K::CreatePolicy, O::Table, &policy.table),
            Ddl::AlterPolicy(policy) => (K::AlterPolicy, O::Table, &policy.table),
            Ddl::Rule(rule) => (K::CreateRule, O::Table, &rule.table),
            Ddl::Function(function) => (K::CreateFunction, O::Function, &function.name),
            Ddl::AlterFunction(object, _) => (K::AlterFunction, O::Function, &object.name),
            Ddl::AlterProcedure(object, _) => (K::AlterFunction, O::Procedure, &object.name),
            Ddl::AlterRoutine(object, _) => (K::AlterFunction, O::Routine, &object.name),
            Ddl::CreateForeignDataWrapper { name, .. } => (
                K::CreateForeignDataWrapper,
                O::ForeignDataWrapper,
                std::slice::from_ref(name),
            ),
            Ddl::CreateForeignServer { name, .. } => (
                K::CreateForeignServer,
                O::ForeignServer,
                std::slice::from_ref(name),
            ),
            Ddl::CreateForeignTable(spec) => (K::CreateForeignTable, O::ForeignTable, &spec.name),
            Ddl::CreateUserMapping { .. }
            | Ddl::AlterUserMapping { .. }
            | Ddl::DropUserMapping { .. }
            | Ddl::AlterForeignDataWrapper { .. }
            | Ddl::AlterForeignServer { .. }
            | Ddl::CreateTransform { .. }
            | Ddl::CreateSubscription(..)
            | Ddl::AlterSubscription(..)
            | Ddl::DropSubscription { .. }
            | Ddl::AlterForeignDataWrapperConnection { .. }
            | Ddl::ImportForeignSchema { .. }
            | Ddl::CreateAccessMethod(..)
            | Ddl::CreateEventTrigger(..)
            | Ddl::AlterEventTrigger(..)
            | Ddl::AlterIndexColumnSet(..) => return out,
            Ddl::DropEventTrigger(..) => {
                out.destructive = true;
                return out;
            }
            Ddl::Trigger(trigger) => (K::CreateTrigger, O::Table, &trigger.table),
            Ddl::RenameTrigger { table, .. } | Ddl::RenameRule { table, .. } => {
                (K::AlterTable, O::Table, table)
            }
            Ddl::DropOwned(roles, _) => {
                out.kind = Some(K::DropOwned);
                out.destructive = true;
                out.targets = roles
                    .iter()
                    .filter_map(|role| match role {
                        crate::ast_ddl::Principal::Role(name) => {
                            Some(SafetyTarget::new(O::Role, std::slice::from_ref(name)))
                        }
                        _ => None,
                    })
                    .collect();
                return out;
            }
            Ddl::Drop(drop) => {
                out.kind = Some(K::Drop(drop.kind));
                out.concurrently = drop.concurrently;
                out.destructive = true;
                out.targets = drop
                    .objects
                    .iter()
                    .map(|o| SafetyTarget::new(drop.kind, &o.name))
                    .collect();
                out.on_relation = drop.on.as_ref().map(|on| SafetyTarget::new(O::Table, on));
                return out;
            }
            Ddl::CreateTablespace(spec) => (
                K::CreateTablespace,
                O::Database,
                std::slice::from_ref(&spec.name),
            ),
            Ddl::AlterSchema(name, _) => (K::AlterSchema, O::Schema, std::slice::from_ref(name)),
            Ddl::AlterDatabase(name, _) => {
                (K::AlterDatabase, O::Database, std::slice::from_ref(name))
            }
            Ddl::AlterTablespace(name, _) => (
                K::AlterTablespace,
                O::Tablespace,
                std::slice::from_ref(name),
            ),
            Ddl::ReassignOwned(..) => {
                out.kind = Some(K::ReassignOwned);
                return out;
            }
            Ddl::DropTablespace(_, name) => {
                out.destructive = true;
                (K::DropTablespace, O::Database, std::slice::from_ref(name))
            }
            Ddl::Truncate(targets, ..) => {
                out.kind = Some(K::Truncate);
                out.destructive = true;
                out.targets = targets
                    .iter()
                    .map(|target| SafetyTarget::new(O::Table, &target.name))
                    .collect();
                return out;
            }
        };
        out.kind = Some(kind);
        out.targets.push(SafetyTarget::new(category, name));
        out
    }
}
