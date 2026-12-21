//! Pending-file policy over the canonical lexer and PostgreSQL AST.
use std::collections::{BTreeMap, BTreeSet};

use sylphx_sql::{
    Statement, StatementSafetySummary,
    ast::{DataChange, Setting, WriteAction},
    ast_ddl::{
        AlterAction, Column, ConstraintKind, Ddl, GrantTarget, ObjectKind, Principal, TableElement,
    },
    ast_expr::{Expr, Literal},
    ast_query::SetExpr,
    lexer::tokenize,
    parse_sql,
    token::TokenKind,
};

use crate::{
    MigrationFile, PlanningError, SqlLintOptions,
    concurrent_index::{CONCURRENT_DECL_RULE, ConcurrentIndex, ConcurrentIndexDeclaration},
    filename::VersionMode,
    ledger::SCHEMA,
    sql_lint::{has_implicit_columns, setting_name},
};

pub(crate) const LEX: &str = "MIG001: use supported quoting and UTF-8 SQL";
const UNSUPPORTED: &str =
    "MIG002: use supported schema DDL; do not run data changes or dynamic SQL";
const PARSE: &str = "MIG002: syntax is outside the canonical migration parser";
const ADD_NOT_NULL: &str = "MIG101: add a nullable column or use a simple non-NULL literal default";
const COLUMN_TYPE: &str = "MIG102: add and backfill a new column instead of changing its type";
const CONSTRAINT: &str = "MIG103: CHECK and FOREIGN KEY require NOT VALID; add the column separately from inline constraints";
const VALIDATE: &str =
    "MIG103: put one VALIDATE CONSTRAINT alone in its file, with optional leading timeout metadata";
pub(crate) const INDEX: &str = "MIG104: use CONCURRENTLY unless creating an index on a table created unconditionally earlier in this file";
const DESTRUCTIVE: &str = "MIG105: destructive DDL requires a preceding -- data-migrate:approve MIG105 <ticket>: <reason>";
const REVIEWED_OBJECT: &str =
    "MIG002: this statement requires a preceding -- data-migrate:approve MIG002 <ticket>: <reason>";
pub(crate) const SELF_GRANT: &str =
    "MIG002: do not grant to or revoke from the migration connection role";
const UNUSED_APPROVAL: &str = "MIG002: approval must name the applicable rule and use -- data-migrate:approve <CODE> <ticket>: <reason>";
const RLS: &str =
    "MIG106: ENABLE and FORCE row-level security on the new tenant table in this file";
const CONCURRENT: &str = "MIG107: put one unguarded concurrent index operation alone in its file";
const CREATE_CONCURRENT: &str = "MIG107: require an explicit concurrent index name, unambiguous table, default B-tree column keys and at most a column IS NOT NULL predicate";
const TRANSACTION: &str =
    "MIG108: remove explicit transaction control; the runner owns transaction boundaries";
const RESERVED: &str = "MIG109: migration SQL cannot reference reserved ledger objects";

#[path = "admission_report.rs"]
mod report;
pub use report::*;

/// Review bound to one statement and its required gate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatementApproval {
    /// One-based statement number.
    pub statement: usize,
    /// Approved rule identifier.
    pub code: &'static str,
    /// Review ticket.
    pub ticket: String,
    /// Stated reason for the exception.
    pub reason: String,
}

fn preceding_directive<'a>(
    sql: &'a str,
    lower: usize,
    start: usize,
    marker: &str,
) -> Option<&'a str> {
    // Verify a physical line, not a slice made to look like one by a preceding
    // semicolon. The prefix check proves the candidate is outside block comments.
    let before = sql[..start].trim_end_matches([' ', '\t']);
    let before = before
        .strip_suffix("\r\n")
        .or_else(|| before.strip_suffix(['\r', '\n']))?;
    let line = before.rsplit(['\r', '\n']).next()?;
    comment_directive(sql, lower, before.len() - line.len(), line, marker)
}

fn comment_directive<'a>(
    sql: &'a str,
    lower: usize,
    offset: usize,
    line: &'a str,
    marker: &str,
) -> Option<&'a str> {
    let value = line
        .trim_ascii()
        .strip_prefix("--")?
        .trim_ascii_start()
        .strip_prefix(marker)?;
    let prefix = sql.get(lower..offset)?;
    tokenize(prefix).is_ok().then_some(value)
}

fn explicit_tenant(sql: &str, lower: usize, start: usize) -> bool {
    let mut offset = lower;
    for line in sql[lower..start].split_inclusive(['\n', '\r']) {
        let at_line_start = offset == 0 || matches!(sql.as_bytes()[offset - 1], b'\r' | b'\n');
        if at_line_start
            && comment_directive(sql, lower, offset, line, "data-migrate:tenant-scoped") == Some("")
        {
            return true;
        }
        offset += line.len();
    }
    false
}

fn simple_default(expr: &Expr) -> bool {
    let number = |e: &Expr| matches!(e, Expr::Literal(Literal::Integer(_) | Literal::Numeric(_)));
    matches!(expr, Expr::Literal(Literal::Boolean(_) | Literal::Text(_)))
        || number(expr)
        || matches!(expr, Expr::Unary("+" | "-", arg) if number(arg))
}

fn check_add_column(column: &Column) -> Result<(), &'static str> {
    let mut required = false;
    let mut simple = false;
    for constraint in &column.constraints {
        match &constraint.kind {
            ConstraintKind::Null(true)
            | ConstraintKind::NullNoInherit
            | ConstraintKind::TableNotNull(..) => required = true,
            ConstraintKind::Default(expr) if simple_default(expr) => simple = true,
            // Adding a generated expression rewrites/computes column values.
            ConstraintKind::GeneratedStored(_) | ConstraintKind::GeneratedVirtual(_) => {
                return Err(CONSTRAINT);
            }
            ConstraintKind::Default(_) | ConstraintKind::Identity(_) => return Err(ADD_NOT_NULL),
            ConstraintKind::Foreign(..)
            | ConstraintKind::Check(..)
            | ConstraintKind::Primary(_)
            | ConstraintKind::Unique(_)
            | ConstraintKind::Exclude(..) => return Err(CONSTRAINT),
            ConstraintKind::Null(false) => {}
        }
    }
    if (required && !simple)
        || (column.ty.builtin
            && matches!(column.ty.name.as_slice(), [name] if matches!(name.as_str(), "serial" | "smallserial" | "bigserial")))
    {
        return Err(ADD_NOT_NULL);
    }
    Ok(())
}

pub(crate) fn table_key(name: &[String]) -> &[String] {
    if matches!(name, [schema, _] if schema == "public") {
        &name[1..]
    } else {
        name
    }
}

#[derive(Default)]
pub(crate) struct FileAdmission {
    pub(crate) approvals: Vec<StatementApproval>,
    pub(crate) grant_roles: BTreeSet<String>,
    pub(crate) policy_roles: BTreeSet<String>,
    pub(crate) concurrent_index: Option<ConcurrentIndex>,
    pub(crate) concurrent_index_drops: bool,
    // One entry per unqualified nonconcurrent index. The fixed search path
    // implicitly checks pg_catalog first, so prove there is no shadow at apply.
    pub(crate) catalog_checks: BTreeMap<usize, String>,
}

fn collect_policy_role(
    target: &mut BTreeSet<String>,
    principal: &Principal,
) -> Result<(), &'static str> {
    let name = match principal {
        Principal::Special(_) => return Ok(()),
        // PostgreSQL treats quoted lowercase "public" as PUBLIC too.
        Principal::Role(name) if name == "public" => return Ok(()),
        Principal::Role(name) => name,
    };
    if name.is_empty() || name.len() > 63 || !name.is_ascii() {
        return Err(UNSUPPORTED);
    }
    target.insert(name.clone());
    Ok(())
}

fn bind_approval(raw: &str, code: &'static str, statement: usize) -> Option<StatementApproval> {
    let (actual, note) = raw.trim_ascii_start().split_once(' ')?;
    if actual != code {
        return None;
    }
    let (ticket, reason) = note.trim_ascii_start().split_once(':')?;
    let reason = reason.trim();
    (ticket.bytes().any(|b| b.is_ascii_digit())
        && ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'#'))
        && !reason.is_empty())
    .then(|| StatementApproval {
        statement,
        code,
        ticket: ticket.to_owned(),
        reason: reason.to_owned(),
    })
}

fn literal_seed(change: &DataChange) -> bool {
    let WriteAction::Insert {
        source: Some(source),
        conflict: None,
        overriding: None,
        column_indirections,
        ..
    } = &change.action
    else {
        return false;
    };
    change.with.is_none()
        && change.returning.is_empty()
        && column_indirections.iter().all(Vec::is_empty)
        && source.with.is_none()
        && source.order.is_empty()
        && source.limit.is_none()
        && source.offset.is_none()
        && source.locks.is_empty()
        && matches!(&source.body, SetExpr::Values(rows) if rows.iter().flatten().all(|expr| matches!(expr, Expr::Literal(_))))
}

fn transaction_word(word: &str) -> bool {
    [
        "begin",
        "start",
        "commit",
        "end",
        "rollback",
        "abort",
        "savepoint",
        "release",
        "prepare",
    ]
    .iter()
    .any(|w| word.eq_ignore_ascii_case(w))
}

fn reserved(kind: &TokenKind) -> bool {
    matches!(kind, TokenKind::Ident { value, .. } if matches!(value.as_str(),
            SCHEMA | "_data_migrate" | "schema_migrations" | "_data_schema_migrations" | "_sqlx_migrations" | "atlas_schema_revisions" | "__drizzle_migrations" | "_prisma_migrations"))
}

pub(crate) fn inspect(
    versions: VersionMode,
    file: &MigrationFile,
    options: &SqlLintOptions,
) -> Result<FileAdmission, PlanningError> {
    let refuse = |rule| PlanningError::SafetyGate {
        version: file.version,
        rule,
    };
    let tokens = tokenize(&file.sql).map_err(|_| refuse(LEX))?;
    // Inspect real identifiers, not words buried in comments or strings.
    if tokens.iter().any(|t| reserved(&t.kind)) {
        return Err(refuse(RESERVED));
    }
    let mut spans = Vec::new();
    let mut lower = 0;
    let mut start = None;
    let mut delimiters = Vec::new();
    for t in &tokens {
        match &t.kind {
            TokenKind::LParen => delimiters.push(')'),
            TokenKind::LBracket => delimiters.push(']'),
            TokenKind::RParen if delimiters.pop() != Some(')') => return Err(refuse(LEX)),
            TokenKind::RBracket if delimiters.pop() != Some(']') => return Err(refuse(LEX)),
            TokenKind::Ident { quoted: true, .. }
                if file.sql.as_bytes()[t.span.start].eq_ignore_ascii_case(&b'u') =>
            {
                return Err(refuse(LEX));
            }
            _ => {}
        }

        if matches!(t.kind, TokenKind::Semi | TokenKind::Eof) {
            if !delimiters.is_empty() {
                return Err(refuse(LEX));
            }
            if let Some(start) = start.take() {
                spans.push((lower, start));
            }
            lower = t.span.end;
        } else if start.is_none() {
            start = Some(t.span.start);
            // Include aliases/unsupported forms even if the AST cannot express
            // them. Match only the first unquoted token of a statement.
            let word = &file.sql[t.span.start..t.span.end];
            if transaction_word(word) {
                return Err(refuse(TRANSACTION));
            }
        }
    }
    let decl = ConcurrentIndexDeclaration::parse_leading(&file.sql, file.version)?;
    let statements = parse_sql(&file.sql).map_err(|_| refuse(PARSE))?;
    if statements.len() != spans.len() {
        return Err(PlanningError::StatementBoundaryMismatch {
            version: file.version,
        });
    }
    let mut admitted = FileAdmission::default();
    let input = AdmissionInput {
        sql: &file.sql,
        options,
        extra: None,
        spans: &spans,
        allow_seed: versions.sequential(file.version),
        decl,
    };
    let parsed = statements.iter().map(Some).collect::<Vec<_>>();
    input.check(&parsed, &mut admitted, |_, rule| Err(refuse(rule)))?;
    Ok(admitted)
}

struct AdmissionInput<'a> {
    sql: &'a str,
    options: &'a SqlLintOptions,
    extra: Option<&'a AdmissionOptions>,
    spans: &'a [(usize, usize)],
    allow_seed: bool,
    decl: Option<ConcurrentIndexDeclaration>,
}

impl AdmissionInput<'_> {
    fn key<'a>(&self, name: &'a [String]) -> &'a [String] {
        let Some(options) = self.extra else {
            return table_key(name);
        };
        if matches!(name,[schema,_] if *schema==options.sql_lint.default_schema.to_ascii_lowercase())
        {
            &name[1..]
        } else {
            name
        }
    }

    // Planning stops on the first failure. Inspection records it and continues
    // with the same AST checks, including cross-statement proofs.
    fn check<E>(
        &self,
        statements: &[Option<&Statement>],
        admitted: &mut FileAdmission,
        mut emit: impl FnMut(usize, &'static str) -> Result<(), E>,
    ) -> Result<(), E> {
        let options = self.options;

        let mut tenant = BTreeMap::<_, (usize, bool, bool)>::new();

        let mut fresh = BTreeSet::new();
        let mut operation_count = 0;
        let mut timeout_count = 0;
        let mut validating = Vec::new();
        let mut drops = Vec::new();
        let mut create_index = 0;
        let mut unguarded_concurrent_drop = false;
        for (i, (statement, &(lower, start))) in statements.iter().zip(self.spans).enumerate() {
            let Some(statement) = *statement else {
                continue;
            };
            let concurrent = StatementSafetySummary::inspect(statement).concurrently;
            let is_drop_index = matches!(
                statement,
                Statement::Ddl(ddl) if matches!(ddl.as_ref(), Ddl::Drop(drop) if drop.kind == ObjectKind::Index)
            );
            if concurrent && !is_drop_index && statements.len() != 1 {
                emit(i, CONCURRENT)?;
            }
            let mut required = None;
            match statement {
                Statement::Setting(Setting::Set(_, name, _)) if setting_name(name).is_some() => {
                    timeout_count += 1
                }
                Statement::Ddl(ddl) => {
                    operation_count += 1;
                    match ddl.as_ref() {
                        Ddl::Table(table) if has_implicit_columns(table) => {
                            emit(i, UNSUPPORTED)?;
                        }
                        Ddl::Table(table)
                            if table.persistence.is_none()
                                && !matches!(table.name.as_slice(), [schema, _] if schema == "pg_temp" || schema.starts_with("pg_temp_")) =>
                        {
                            if !table.if_not_exists
                                && matches!(table.name.len(), 1 | 2)
                                && table.name.iter().all(|part| part.len() <= 63)
                            {
                                fresh.insert(self.key(&table.name));
                            }
                            let marked = self.extra.is_some_and(|o| {
                                crate::statements::leading_comments(self.sql, lower, start)
                                    .iter()
                                    .any(|line| {
                                        let body = line[2..].trim_ascii();
                                        o.tenant_markers.iter().any(|marker| marker == body)
                                    })
                            });
                            let has_key = table.elements.iter().any(|element| {
                                let TableElement::Column(column) = element else {
                                    return false;
                                };
                                ["org_id", "organization_id", "tenant_id", "project_id"]
                                    .into_iter()
                                    .chain(options.tenant_key_columns.iter().map(String::as_str))
                                    .any(|key| key.eq_ignore_ascii_case(&column.name))
                            });
                            if marked || has_key || explicit_tenant(self.sql, lower, start) {
                                tenant.insert(self.key(&table.name), (i, false, false));
                            }
                        }
                        Ddl::AlterTable(table) => {
                            for action in &table.actions {
                                match action {
                                    AlterAction::AddColumn(_, column) => {
                                        if let Err(rule) = check_add_column(column) {
                                            emit(i, rule)?;
                                        }
                                    }
                                    AlterAction::Type(..) => emit(i, COLUMN_TYPE)?,
                                    AlterAction::AddConstraint {
                                        constraint,
                                        not_valid,
                                    } if matches!(
                                        constraint.kind,
                                        ConstraintKind::Check(..) | ConstraintKind::Foreign(..)
                                    ) =>
                                    {
                                        if !not_valid {
                                            emit(i, CONSTRAINT)?;
                                        }
                                    }
                                    AlterAction::ValidateConstraint(_) => {
                                        if table.actions.len() != 1 {
                                            emit(i, VALIDATE)?;
                                        }
                                        validating.push(i);
                                    }
                                    AlterAction::DropColumn(..)
                                    | AlterAction::DropConstraint(..) => {
                                        required = Some(("MIG105", DESTRUCTIVE))
                                    }
                                    AlterAction::RowSecurity(mode @ ("ENABLE" | "FORCE")) => {
                                        if let Some((_, enabled, forced)) =
                                            tenant.get_mut(self.key(&table.name))
                                        {
                                            *enabled |= *mode == "ENABLE";
                                            *forced |= *mode == "FORCE";
                                        }
                                    }
                                    AlterAction::Default(..) | AlterAction::Null(_, false) => {}
                                    _ => emit(i, UNSUPPORTED)?,
                                }
                            }
                        }
                        Ddl::Index(index) => {
                            if !concurrent && !fresh.contains(self.key(&index.table)) {
                                emit(i, INDEX)?;
                            }
                            if !concurrent && let [name] = index.table.as_slice() {
                                // Built-in virtual catalogs also exist on engines
                                // whose pg_class only lists stored relations.
                                if name.starts_with("pg_") {
                                    emit(i, INDEX)?;
                                }
                                admitted
                                    .catalog_checks
                                    .insert(i - timeout_count, name.clone());
                            }
                            if concurrent {
                                create_index = i;
                                admitted.concurrent_index = ConcurrentIndex::from_ast(index);
                                if admitted.concurrent_index.is_none() {
                                    emit(i, CREATE_CONCURRENT)?;
                                }
                            }
                        }
                        Ddl::Drop(drop) if drop.kind == ObjectKind::Index => {
                            if !concurrent {
                                emit(i, INDEX)?;
                            }
                            if drop.objects.len() != 1 || drop.cascade == Some(true) {
                                emit(i, CONCURRENT)?;
                            }
                            drops.push(i);
                            if !drop.if_exists {
                                unguarded_concurrent_drop = true;
                            }
                            required = Some(("MIG105", DESTRUCTIVE));
                        }
                        Ddl::Drop(drop) if drop.kind == ObjectKind::Table => {
                            for object in &drop.objects {
                                // An ambiguous/truncated name is not proof of
                                // identity. Discard the proof rather than guess.
                                if matches!(object.name.len(), 1 | 2)
                                    && object.name.iter().all(|p| p.len() <= 63)
                                {
                                    fresh.remove(self.key(&object.name));
                                } else {
                                    fresh.clear();
                                }
                            }
                            required = Some(("MIG105", DESTRUCTIVE));
                        }
                        Ddl::Drop(drop) if drop.kind == ObjectKind::Policy => {
                            required = Some(("MIG105", DESTRUCTIVE));
                        }
                        Ddl::Truncate(..) => required = Some(("MIG105", DESTRUCTIVE)),
                        Ddl::Function(f) if !f.is_procedure => {
                            required = Some(("MIG002", REVIEWED_OBJECT));
                        }
                        Ddl::Trigger(_) | Ddl::CreateSequence(_) | Ddl::View(true, ..) => {
                            required = Some(("MIG002", REVIEWED_OBJECT));
                        }
                        Ddl::Grant(grant)
                            if !grant.option
                                && grant.cascade != Some(true)
                                && matches!(
                                    grant.target,
                                    Some(GrantTarget::Objects(
                                        ObjectKind::Table
                                            | ObjectKind::Schema
                                            | ObjectKind::Sequence
                                            | ObjectKind::Function
                                            | ObjectKind::Procedure,
                                        _
                                    ))
                                ) =>
                        {
                            for grantee in &grant.grantees {
                                // Compare only names that cannot be truncated or folded
                                // differently by a server running a different encoding.
                                let name = match grantee {
                                    Principal::Special("PUBLIC") if grant.revoke => continue,
                                    // PostgreSQL treats quoted lowercase "public" as PUBLIC too.
                                    Principal::Role(name) if name == "public" && grant.revoke => {
                                        continue;
                                    }
                                    Principal::Role(name) if name != "public" => name,
                                    _ => {
                                        emit(i, UNSUPPORTED)?;
                                        continue;
                                    }
                                };
                                if name.is_empty() || name.len() > 63 || !name.is_ascii() {
                                    emit(i, UNSUPPORTED)?;
                                    continue;
                                }
                                admitted.grant_roles.insert(name.clone());
                            }
                            required = Some(("MIG002", REVIEWED_OBJECT));
                        }
                        Ddl::Schema(s) if s.owner.is_none() && s.elements.is_empty() => {}
                        Ddl::Policy(policy) => {
                            for role in &policy.roles {
                                if let Err(rule) =
                                    collect_policy_role(&mut admitted.policy_roles, role)
                                {
                                    emit(i, rule)?;
                                }
                            }
                        }
                        Ddl::AlterPolicy(alter) => {
                            for role in alter.roles.as_deref().unwrap_or_default() {
                                if let Err(rule) =
                                    collect_policy_role(&mut admitted.policy_roles, role)
                                {
                                    emit(i, rule)?;
                                }
                            }
                        }
                        Ddl::View(false, ..) | Ddl::Comment(_) => {}
                        _ => emit(i, UNSUPPORTED)?,
                    }
                }
                // Only literal seed rows in opted-in short files; all other gates still apply.
                Statement::Dml(change) if self.allow_seed && literal_seed(change) => {
                    operation_count += 1;
                }
                Statement::Transaction(_) => emit(i, TRANSACTION)?,
                _ => emit(i, UNSUPPORTED)?,
            }
            let note = preceding_directive(self.sql, lower, start, "sylphx-migrate:approve")
                .or_else(|| preceding_directive(self.sql, lower, start, "data-migrate:approve"))
                .map(|note| (note, None))
                .or_else(|| {
                    self.extra?.approval_directives.iter().find_map(|spec| {
                        let raw = preceding_directive(self.sql, lower, start, &spec.prefix)?;
                        (raw.is_empty() || raw.starts_with(char::is_whitespace))
                            .then_some((raw, spec.fixed_rule_id))
                    })
                });
            if let Some((code, diagnostic)) = required {
                let approval = note.and_then(|(raw, fixed)| {
                    let raw = raw.strip_prefix(' ')?;
                    match fixed {
                        Some(id) if id == code => {
                            bind_approval(&format!("{id} {raw}"), code, i + 1)
                        }
                        Some(_) => None,
                        None => bind_approval(raw, code, i + 1),
                    }
                });
                if let Some(approval) = approval {
                    admitted.approvals.push(approval);
                } else {
                    emit(i, diagnostic)?;
                }
            } else if note
                .is_some_and(|(note, _)| note.is_empty() || note.starts_with(char::is_whitespace))
            {
                emit(i, UNUSED_APPROVAL)?;
            }
        }
        if operation_count != 1 {
            for i in validating {
                emit(i, VALIDATE)?;
            }
        }
        if operation_count == 0 && timeout_count == statements.len() {
            emit(0, UNSUPPORTED)?;
        }
        if !drops.is_empty() {
            if drops.len() != operation_count
                || (unguarded_concurrent_drop && statements.len() != 1)
            {
                for i in drops {
                    emit(i, CONCURRENT)?;
                }
            }
            admitted.concurrent_index_drops = true;
        }
        for (i, enabled, forced) in tenant.into_values() {
            if !(enabled && forced) {
                emit(i, RLS)?;
            }
        }
        if let Some(decl) = &self.decl {
            if !admitted
                .concurrent_index
                .as_ref()
                .is_some_and(|index| index.matches_declaration(decl))
            {
                emit(create_index, CONCURRENT_DECL_RULE)?;
            }
        } else if admitted
            .concurrent_index
            .as_ref()
            .is_some_and(ConcurrentIndex::is_null_predicate)
        {
            emit(create_index, CREATE_CONCURRENT)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(sql: &str) -> MigrationFile {
        use sha2::{Digest, Sha256};

        let checksum = crate::ContentHash::from_bytes(Sha256::digest(sql.as_bytes()).into());
        MigrationFile::parse_with_checksum("202611270001_test.sql", sql, checksum).unwrap()
    }

    fn privilege(sql: &str) -> Result<FileAdmission, PlanningError> {
        inspect(VersionMode::Strict, &file(sql), &SqlLintOptions::default())
    }

    fn reviewed(sql: &str) -> String {
        format!("-- data-migrate:approve MIG002 DB-42: restrict access\n{sql}")
    }

    #[test]
    fn platform_revokes_require_review_and_track_only_named_roles() {
        let cases: &[(&str, &[&str])] = &[
            ("REVOKE ALL ON access.platform_grant, access.platform_revocation, access.platform_decision
FROM PUBLIC, runtime_app;", &["runtime_app"]),
            ("REVOKE ALL ON FUNCTION access.use_platform_grant(text,text,text,text),
 access.issue_platform_grant(text,text,text,text,text,text,timestamptz),
 access.revoke_platform_grant(text,text,uuid) FROM PUBLIC;", &[]),
            ("REVOKE ALL ON release.vcs_green_refs, release.vcs_sources FROM PUBLIC, runtime_app, runtime_app_r2;", &["runtime_app", "runtime_app_r2"]),
            ("REVOKE ALL ON TABLE t FROM PUBLIC, reader RESTRICT", &["reader"]),
            ("REVOKE ALL ON FUNCTION f(int) FROM PUBLIC, reader", &["reader"]),
            (r#"REVOKE ALL ON SCHEMA app FROM "public""#, &[]),
            ("REVOKE ALL ON SEQUENCE seq FROM reader", &["reader"]),
            ("REVOKE EXECUTE ON FUNCTION app.f(text) FROM PUBLIC", &[]),
            ("REVOKE ALL ON PROCEDURE p() FROM PUBLIC", &[]),
        ];
        for &(sql, roles) in cases {
            assert!(
                matches!(
                    privilege(sql),
                    Err(PlanningError::SafetyGate {
                        rule: REVIEWED_OBJECT,
                        ..
                    })
                ),
                "{sql}"
            );
            let admitted = privilege(&reviewed(sql)).unwrap();
            assert_eq!(
                admitted
                    .grant_roles
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                roles
            );
        }
    }

    #[test]
    fn review_cannot_override_privilege_limits() {
        for sql in [
            "GRANT ALL ON t TO PUBLIC",
            r#"GRANT ALL ON t TO "public""#,
            "REVOKE GRANT OPTION FOR SELECT ON t FROM reader",
            "REVOKE EXECUTE ON FUNCTION app.f(text) FROM PUBLIC CASCADE",
            "REVOKE ALL ON t FROM PUBLIC CASCADE",
            "REVOKE ALL ON ALL TABLES IN SCHEMA app FROM PUBLIC",
            "REVOKE ALL ON DATABASE app FROM reader",
            "REVOKE reader FROM app",
            "REVOKE ALL ON t FROM PUBLIC, CURRENT_USER",
            "REVOKE ALL ON t FROM SESSION_USER",
            "REVOKE ALL ON t FROM CURRENT_ROLE",
            r#"REVOKE ALL ON t FROM "rôle""#,
            r#"REVOKE ALL ON t FROM """#,
            &format!("REVOKE ALL ON t FROM {}", "r".repeat(64)),
        ] {
            assert!(privilege(&reviewed(sql)).is_err(), "{sql}");
        }
    }

    #[test]
    fn rejects_table_inheritance() {
        let inherited = file("CREATE TABLE child PARTITION OF parent DEFAULT");
        assert_eq!(
            inspect(VersionMode::Strict, &inherited, &SqlLintOptions::default()).err(),
            Some(PlanningError::SafetyGate {
                version: inherited.version,
                rule: UNSUPPORTED,
            })
        );
        for persistence in ["", "TEMP ", "UNLOGGED "] {
            for columns in ["id bigint", "id bigint, org_id bigint"] {
                let sql = format!("CREATE {persistence}TABLE child ({columns}) INHERITS (parent);");
                let file = file(&sql);
                assert_eq!(
                    inspect(VersionMode::Strict, &file, &SqlLintOptions::default()).err(),
                    Some(PlanningError::SafetyGate {
                        version: file.version,
                        rule: UNSUPPORTED
                    }),
                    "{sql}",
                );
            }
        }
    }

    #[test]
    fn refuses_altering_constraint_state_in_managed_files() {
        for attrs in ["NOT ENFORCED", "ENFORCED", "DEFERRABLE INITIALLY DEFERRED"] {
            let migration = file(&format!(
                "ALTER TABLE inventory ALTER CONSTRAINT ck {attrs};"
            ));
            assert!(matches!(
                inspect(VersionMode::Strict, &migration, &SqlLintOptions::default()),
                Err(PlanningError::SafetyGate {
                    rule: UNSUPPORTED,
                    ..
                })
            ));
        }
    }

    #[test]
    fn refuses_adding_exclusion_constraints_to_existing_tables() {
        let sql =
            "ALTER TABLE bookings ADD CONSTRAINT no_overlap EXCLUDE USING gist (slot WITH &&);";
        assert!(matches!(
            inspect(VersionMode::Strict, &file(sql), &SqlLintOptions::default()),
            Err(PlanningError::SafetyGate {
                rule: UNSUPPORTED,
                ..
            })
        ));
    }

    #[test]
    fn explicit_columns_and_constraints_preserve_tenant_admission() {
        let sql = "CREATE TABLE child (org_id bigint, id bigint, PRIMARY KEY (org_id, id));";
        let options = SqlLintOptions::default();
        assert!(matches!(
            inspect(VersionMode::Strict, &file(sql), &options),
            Err(PlanningError::SafetyGate { rule: RLS, .. })
        ));
        let secured = format!(
            "{sql} ALTER TABLE child ENABLE ROW LEVEL SECURITY;
            ALTER TABLE child FORCE ROW LEVEL SECURITY;"
        );
        assert!(inspect(VersionMode::Strict, &file(&secured), &options).is_ok());
    }

    #[test]
    fn admits_zero_trust_rls_timeout_drop_policy_and_multi_role_acl() {
        let contract_sql = "\
SET LOCAL lock_timeout = '3s';
-- data-migrate:approve MIG105 SEC-20270128: isolate application policy
DROP POLICY IF EXISTS tenant ON public.ledger_accounts;
CREATE POLICY tenant ON public.ledger_accounts FOR ALL TO PUBLIC USING (true);
-- data-migrate:approve MIG002 SEC-20270128: revoke truncate from runtime roles
REVOKE TRUNCATE ON TABLE public.ledger_accounts FROM PUBLIC, app_rw, app_ro;
";
        let contract = inspect(
            VersionMode::Strict,
            &file(contract_sql),
            &SqlLintOptions::default(),
        )
        .unwrap();
        assert_eq!(contract.approvals.len(), 2);
        assert_eq!(contract.approvals[0].code, "MIG105");
        assert_eq!(contract.approvals[1].code, "MIG002");
        assert!(contract.grant_roles.contains("app_rw"));
        assert!(contract.grant_roles.contains("app_ro"));

        let expand_sql = "\
SET LOCAL lock_timeout = '3s';
-- data-migrate:approve MIG002 SEC-20270128: grant schema usage
GRANT USAGE ON SCHEMA reporting, public TO app_rw, app_ro;
-- data-migrate:approve MIG002 SEC-20270128: grant table dml
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.ledger_accounts TO app_rw, app_ro;
-- data-migrate:approve MIG002 SEC-20270128: grant sequence usage
GRANT USAGE, SELECT ON SEQUENCE public.ledger_seq TO app_rw, app_ro;
";
        let expand = inspect(
            VersionMode::Strict,
            &file(expand_sql),
            &SqlLintOptions::default(),
        )
        .unwrap();
        assert_eq!(expand.approvals.len(), 3);
        assert!(expand.grant_roles.contains("app_rw"));
        assert!(expand.grant_roles.contains("app_ro"));
    }

    #[test]
    fn collects_named_policy_roles_and_skips_special_principals() {
        let sql = "\
CREATE POLICY p_public ON public.events FOR ALL TO PUBLIC USING (true);
CREATE POLICY p_scoped ON public.events FOR SELECT TO events_app, events_auditor, CURRENT_USER USING (true);
ALTER POLICY p_scoped ON public.events TO events_reader, \"public\" USING (true);
";
        let admitted =
            inspect(VersionMode::Strict, &file(sql), &SqlLintOptions::default()).unwrap();
        assert!(admitted.grant_roles.is_empty());
        assert_eq!(
            admitted
                .policy_roles
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["events_app", "events_auditor", "events_reader"]
        );

        let too_long = format!(
            "CREATE POLICY p_long ON public.events FOR ALL TO {} USING (true);",
            "r".repeat(64)
        );
        assert!(matches!(
            inspect(
                VersionMode::Strict,
                &file(&too_long),
                &SqlLintOptions::default()
            ),
            Err(PlanningError::SafetyGate {
                rule: UNSUPPORTED,
                ..
            })
        ));
    }
}
