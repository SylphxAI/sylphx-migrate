//! Helper utilities for squawk_lint.

use std::{collections::BTreeSet, fs, path::Path};

use super::{AuditOptions, LintFinding, LintReport, LintSeverity, audit_migration_sql};

pub(super) fn canon_name(name: &[sylphx_sql::ast::Ident]) -> String {
    name.iter()
        .map(|p| p.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(".")
}

pub(super) fn line_col(sql: &str, byte_offset: usize) -> (usize, usize) {
    let prefix = &sql[..byte_offset.min(sql.len())];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = prefix
        .rfind('\n')
        .map_or(prefix.len(), |p| prefix.len() - p - 1)
        + 1;
    (line, col)
}

pub(super) fn approved_codes(window: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for line in window.lines() {
        let trimmed = line.trim();
        let rest = trimmed.strip_prefix("--").map(str::trim).and_then(|s| {
            s.strip_prefix("sylphx-migrate:approve")
                .or_else(|| s.strip_prefix("data-migrate:approve"))
        });
        if let Some(rest) = rest
            && let Some(code) = rest.split_whitespace().next()
        {
            set.insert(code.to_ascii_uppercase());
        }
    }
    set
}

/// Audits every .sql file in a migration directory independently, tagging each finding with its filename.
pub fn audit_migration_dir(dir: &Path, options: AuditOptions) -> Result<LintReport, String> {
    let mut paths: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "sql"))
        .collect();
    paths.sort();
    let mut all_findings = Vec::new();
    for p in paths {
        let fname = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_owned();
        let content =
            fs::read_to_string(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
        let sub = audit_migration_sql(&content, options);
        for mut f in sub.findings {
            f.file = Some(fname.clone());
            all_findings.push(f);
        }
    }
    Ok(finalize(all_findings, options))
}

pub(super) fn is_extension_ddl(stmt: &str) -> bool {
    let mut words = stmt.split_whitespace();
    let first = words.next().unwrap_or("");
    let second = words.next().unwrap_or("");
    (first.eq_ignore_ascii_case("CREATE") || first.eq_ignore_ascii_case("DROP"))
        && second.eq_ignore_ascii_case("EXTENSION")
}

pub(super) fn finalize(findings: Vec<LintFinding>, options: AuditOptions) -> LintReport {
    let errors = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let warnings = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warning)
        .count();
    let ok = errors == 0 && (!options.strict_advisories || warnings == 0);
    LintReport {
        ok,
        errors,
        warnings,
        findings,
    }
}
