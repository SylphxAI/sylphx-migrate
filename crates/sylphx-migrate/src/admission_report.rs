//! Read-only admission diagnostics. No inspection option changes release authorization.
use super::*;
use crate::{SqlStatementSpan, statements};
use std::{num::NonZeroU64, ops::Range};
use sylphx_sql::{ast_ddl::Object, lexer::Lexer};

/// Additional syntax for an existing statement-local review gate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalDirectiveSpec {
    /// Marker after the comment dashes.
    pub prefix: String,
    /// Implicit rule; otherwise the next word must name the rule.
    pub fixed_rule_id: Option<&'static str>,
}
/// Caller-defined restriction on creating a schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReservedSchemaRule {
    /// Schema name as decoded by PostgreSQL.
    pub schema: String,
    /// Caller-defined diagnostic identifier.
    pub rule_id: &'static str,
    /// Explanation returned verbatim.
    pub message: &'static str,
}
/// Additional conventions for in-memory linting only.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdmissionOptions {
    /// Tenant column and default schema conventions.
    pub sql_lint: SqlLintOptions,
    /// Additional review markers, without the comment dashes.
    pub approval_directives: Vec<ApprovalDirectiveSpec>,
    /// Additional tenant markers, without the comment dashes.
    pub tenant_markers: Vec<String>,
    /// Additional identifiers protected as ledger objects.
    pub extra_reserved_objects: Vec<String>,
    /// Additional schema creation restrictions.
    pub reserved_schemas: Vec<ReservedSchemaRule>,
}
/// A source-located lint finding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionDiagnostic {
    /// One-based line of the statement.
    pub line: usize,
    /// Statement byte range in the input.
    pub span: Range<usize>,
    /// Stable rule identifier.
    pub rule_id: &'static str,
    /// Explanation excluding the rule prefix.
    pub message: &'static str,
}
/// One named grantee and function target in an EXECUTE grant or revocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionGrantEvidence {
    /// First source byte of the statement.
    pub statement_start: usize,
    /// SQL name and argument types; omitted and empty signatures remain distinct.
    pub signature: String,
    /// PostgreSQL role name.
    pub role: String,
}
/// Evidence from all readable statements, even when other statements fail.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdmissionReport {
    /// Findings ordered by line and rule identifier.
    pub diagnostics: Vec<AdmissionDiagnostic>,
    /// Byte ranges in source order.
    pub statement_spans: Vec<Range<usize>>,
    /// Valid reviews in source order.
    pub approvals: Vec<StatementApproval>,
    /// Named grantees, excluding special principals.
    pub grant_roles: BTreeSet<String>,
    /// Named policy principals.
    pub policy_roles: BTreeSet<String>,
    /// Function EXECUTE evidence in source order.
    pub function_grants: Vec<FunctionGrantEvidence>,
    /// A concurrent index operation was observed.
    pub has_concurrent_index: bool,
    /// A concurrent index drop was observed.
    pub concurrent_index_drops: bool,
}

fn name(parts: &[String]) -> String {
    parts
        .iter()
        .map(|p| {
            if p.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_lowercase() || b == b'_' || (i > 0 && (b.is_ascii_digit() || b == b'$'))
            }) {
                p.clone()
            } else {
                format!("\"{}\"", p.replace('"', "\"\""))
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn signature(object: &Object) -> String {
    let mut result = name(&object.name);
    if let Some(types) = &object.signature {
        result.push('(');
        for (i, ty) in types.iter().enumerate() {
            if i > 0 {
                result.push(',');
            }
            result.push_str(&name(&ty.name));
            if let Some(suffix) = ty.suffix {
                result.push(' ');
                result.push_str(&suffix.to_ascii_lowercase());
            }
            if !ty.array.is_empty() {
                result.push_str("[]");
            }
        }
        result.push(')');
    }
    result
}

impl AdmissionReport {
    fn finding(&mut self, source: &SqlStatementSpan<'_>, rule: &'static str) {
        let (rule_id, message) = rule
            .split_once(": ")
            .expect("internal admission rule has a code");
        self.diagnostics.push(AdmissionDiagnostic {
            line: source.line,
            span: source.span.clone(),
            rule_id,
            message,
        });
    }
    fn evidence(&mut self, source: &SqlStatementSpan<'_>, ddl: &Ddl, options: &AdmissionOptions) {
        let g = match ddl {
            Ddl::Schema(s) => {
                for rule in &options.reserved_schemas {
                    if s.name.as_ref() == Some(&rule.schema) {
                        self.diagnostics.push(AdmissionDiagnostic {
                            line: source.line,
                            span: source.span.clone(),
                            rule_id: rule.rule_id,
                            message: rule.message,
                        });
                    }
                }
                return;
            }
            Ddl::Grant(g) => g,
            _ => return,
        };
        for principal in &g.grantees {
            let Principal::Role(role) = principal else {
                continue;
            };
            if role == "public" {
                continue;
            }
            if !role.is_ascii() || !(1..=63).contains(&role.len()) {
                self.finding(source, UNSUPPORTED);
                continue;
            }
            self.grant_roles.insert(role.clone());
            if let Some(GrantTarget::Objects(ObjectKind::Function, objects)) = &g.target
                && (g.all
                    || g.privileges
                        .iter()
                        .any(|privilege| privilege.eq_ignore_ascii_case("execute")))
            {
                for object in objects {
                    self.function_grants.push(FunctionGrantEvidence {
                        statement_start: source.span.start,
                        signature: signature(object),
                        role: role.clone(),
                    });
                }
            }
        }
    }
}

// On broken quoting the rest of the file cannot be split authoritatively.
// Recover at raw semicolons only after the lexer fails; never execute recovered SQL.
fn recover(sql: &str) -> Vec<SqlStatementSpan<'_>> {
    let mut result = Vec::new();
    let mut offset = 0;
    let mut line = 1;
    while offset < sql.len() {
        let rest = &sql[offset..];
        // NUL is checked globally by the lexer. Preserve earlier statements.
        let prefix = rest
            .split_once(char::from(0))
            .map_or(rest, |(prefix, _)| prefix);
        let mut lexer = Lexer::new(prefix);
        let mut tokens = Vec::new();
        let mut lower = 0;
        let failed = loop {
            match lexer.next_token() {
                Ok(token) => {
                    let eof = token.kind.is_eof();
                    if token.kind == TokenKind::Semi {
                        lower = token.span.end;
                    }
                    if eof && prefix.len() != rest.len() {
                        break true;
                    }
                    tokens.push(token);
                    if eof {
                        break false;
                    }
                }
                Err(_) => break true,
            }
        };
        for mut source in statements::spans(rest, &tokens) {
            source.index = result.len() + 1;
            source.line += line - 1;
            source.span.start += offset;
            source.span.end += offset;
            result.push(source);
        }
        if !failed {
            break;
        }
        let last = tokens.last().map_or(lower, |token| token.span.end);
        let end = rest[last..].find(';').map_or(rest.len(), |i| last + i);
        let first = tokens
            .iter()
            .find(|t| t.span.start >= lower)
            .map_or(lower, |t| t.span.start);
        let fragment = rest[first..end].trim_ascii_start();
        let start = end - fragment.len();
        result.push(SqlStatementSpan {
            index: result.len() + 1,
            line: line + statements::lines(&rest[..start]),
            span: offset + start..offset + end,
            sql: fragment,
            leading_comments: Vec::new(),
        });
        if end == rest.len() {
            break;
        }
        offset += end + 1;
        line += statements::lines(&rest[..=end]);
    }
    result
}

fn parse(
    source: &SqlStatementSpan<'_>,
    options: &AdmissionOptions,
    report: &mut AdmissionReport,
) -> Option<Statement> {
    let scanned = source
        .sql
        .split_once(char::from(0))
        .map_or(source.sql, |(prefix, _)| prefix);
    let mut lexer = Lexer::new(scanned);
    let mut stack = Vec::new();
    let mut invalid = scanned.len() != source.sql.len();
    let mut transaction = false;
    let mut protected = false;
    loop {
        let Ok(token) = lexer.next_token() else {
            invalid = true;
            break;
        };
        let raw = &source.sql[token.span.start..token.span.end];
        if token.span.start == 0 {
            transaction = transaction_word(raw);
        }
        protected |= reserved(&token.kind);
        match &token.kind {
            TokenKind::Ident { value, quoted } => {
                protected |= options.extra_reserved_objects.contains(value);
                invalid |= *quoted && raw.starts_with(['u', 'U']);
            }
            TokenKind::Keyword(_) => {
                protected |= options
                    .extra_reserved_objects
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(raw))
            }
            TokenKind::LParen => stack.push(')'),
            TokenKind::LBracket => stack.push(']'),
            TokenKind::RParen => invalid |= stack.pop() != Some(')'),
            TokenKind::RBracket => invalid |= stack.pop() != Some(']'),
            TokenKind::Eof => break,
            _ => {}
        }
    }
    if protected {
        report.finding(source, RESERVED);
    }
    if transaction {
        report.finding(source, TRANSACTION);
    }
    if invalid || !stack.is_empty() {
        report.finding(source, LEX);
        return None;
    }
    if transaction {
        return None;
    }
    let Ok(mut parsed) = parse_sql(source.sql) else {
        report.finding(source, PARSE);
        return None;
    };
    if parsed.len() != 1 {
        report.finding(source, PARSE);
        return None;
    }
    let statement = parsed.pop()?;
    if let Statement::Ddl(ddl) = &statement {
        report.evidence(source, ddl, options);
        if StatementSafetySummary::inspect(&statement).concurrently {
            report.has_concurrent_index = true;
            report.concurrent_index_drops |=
                matches!(ddl.as_ref(),Ddl::Drop(d) if d.kind==ObjectKind::Index);
        }
    }
    Some(statement)
}

/// Lint the complete script. This does not authorize applying a migration.
#[must_use]
pub fn inspect_admission(sql: &str, options: &AdmissionOptions) -> AdmissionReport {
    let mut report = AdmissionReport::default();
    let sources = crate::split_sql_statement_spans(sql).unwrap_or_else(|_| recover(sql));
    let empty = SqlStatementSpan {
        index: 1,
        line: 1,
        span: 0..sql.len(),
        sql,
        leading_comments: Vec::new(),
    };
    let mut offsets = Vec::new();
    let mut parsed = Vec::new();
    let mut lower = 0;
    for source in &sources {
        offsets.push((lower, source.span.start));
        lower = source.span.end + 1;
        report.statement_spans.push(source.span.clone());
        parsed.push(parse(source, options, &mut report));
    }
    let decl =
        ConcurrentIndexDeclaration::parse_leading(sql, NonZeroU64::MIN).unwrap_or_else(|_| {
            report.finding(sources.first().unwrap_or(&empty), CONCURRENT_DECL_RULE);
            None
        });
    let input = AdmissionInput {
        sql,
        options: &options.sql_lint,
        extra: Some(options),
        spans: &offsets,
        allow_seed: false,
        decl,
    };
    let mut admitted = FileAdmission::default();
    let refs = parsed.iter().map(Option::as_ref).collect::<Vec<_>>();
    let Ok(()) = input.check(&refs, &mut admitted, |i, rule| {
        report.finding(sources.get(i).unwrap_or(&empty), rule);
        Ok::<_, std::convert::Infallible>(())
    });
    report.policy_roles = admitted.policy_roles;
    report.approvals = admitted.approvals;
    report
        .diagnostics
        .sort_by_key(|d| (d.line, d.rule_id, d.span.start, d.message));
    report.diagnostics.dedup();
    report
}
