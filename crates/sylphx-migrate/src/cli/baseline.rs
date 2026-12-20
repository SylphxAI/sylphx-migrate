//! Local lint pins and independent, engine-verified historical findings.
use serde::Deserialize;
use std::{collections::BTreeMap, fs, path::Path};
use sylphx_migrate::{ContentHash, ExecutionPolicy, MigrationFile, PlanningError, ReleaseSafety};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    file: String,
    sha256: String,
    findings: Vec<Finding>,
    justification: Option<String>,
    engine_finding: Option<String>,
    #[serde(default)]
    autocommit: bool,
    #[serde(default)]
    atlas_baseline: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    line: usize,
    rule_id: String,
}

pub(super) struct Pin {
    hash: ContentHash,
    autocommit: bool,
    engine_finding: Option<String>,
}

impl Pin {
    pub(super) fn verify(self, name: &str, file: &mut MigrationFile) -> Result<(), String> {
        if self.hash != file.checksum {
            return Err(format!("legacy lint baseline SHA-256 mismatch for {name}"));
        }
        if let Some(expected) = self.engine_finding {
            // Replay strict admission on the unpinned file, regardless of the live
            // phase filter, authorization or ledger. Never trust a supplied rule.
            let result = ReleaseSafety::default().plan(
                std::slice::from_ref(file),
                &[],
                &ExecutionPolicy::default(),
            );
            let actual = match result {
                Err(PlanningError::MixedPhasesInFile { .. }) => Some("MIG110"),
                Err(PlanningError::ContractNotAllowed { .. }) => Some("MIG111"),
                Err(PlanningError::SafetyGate { rule, .. }) => {
                    rule.split_once(':').map(|(id, _)| id).filter(|id| {
                        matches!(*id, "MIG002" | "MIG101" | "MIG103" | "MIG105" | "MIG106")
                    })
                }
                _ => None,
            };
            if actual != Some(expected.as_str()) {
                return Err(format!(
                    "stale or ineligible engine finding {expected} for {name}"
                ));
            }
        }
        file.pin_legacy_sql(self.hash, self.autocommit)
            .map_err(|_| format!("legacy lint baseline SHA-256 mismatch for {name}"))
    }
}

pub(super) fn read(path: &Path) -> Result<BTreeMap<String, Pin>, String> {
    let bytes = fs::read(path).map_err(|_| "cannot read legacy lint baseline")?;
    let entries: Vec<Entry> =
        serde_json::from_slice(&bytes).map_err(|_| "invalid legacy lint baseline JSON")?;
    let mut pins = BTreeMap::new();
    for entry in entries {
        let hash = ContentHash::parse_hex(&entry.sha256).map_err(
            |_| "invalid legacy lint baseline SHA-256; expected 64 lowercase hex digits",
        )?;
        if entry.engine_finding.is_some() {
            if !entry.findings.is_empty()
                || entry.autocommit
                || entry.atlas_baseline
                || entry
                    .justification
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err(format!("invalid engine acknowledgement for {}", entry.file));
            }
        } else if (entry.findings.is_empty() && !entry.atlas_baseline)
            || entry.findings.iter().any(|f| {
                f.line == 0
                    || !matches!(
                        f.rule_id.as_str(),
                        "MIG001"
                            | "MIG002"
                            | "MIG101"
                            | "MIG102"
                            | "MIG103"
                            | "MIG104"
                            | "MIG105"
                            | "MIG106"
                            | "MIG107"
                            | "MIG108"
                    )
            })
        {
            return Err(format!("invalid legacy lint findings for {}", entry.file));
        }
        let pin = Pin {
            hash,
            autocommit: entry.autocommit,
            engine_finding: entry.engine_finding,
        };
        if pins.insert(entry.file, pin).is_some() {
            return Err("duplicate file in legacy lint baseline".into());
        }
    }
    Ok(pins)
}
