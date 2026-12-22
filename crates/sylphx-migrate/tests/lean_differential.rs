//! Differential checks of strict filename reconciliation and the index gate.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use sylphx_migrate::{
    ContentHash, HistoryOrigin as Origin, MigrateError as Error, MigrationFile, RecordedRevision,
    ReleasePhase, SafetyPolicy, SafetyViolation as Violation, StatementOp, evaluate_safety_gates,
    plan_migrations,
};

// A deterministic stream, independent of platform and rand crate versions.
struct Stream(u64);
impl Stream {
    fn pick(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

fn plan(files: &[MigrationFile], rows: &[RecordedRevision]) -> Value {
    match plan_migrations(files, rows) {
        Ok(result) => {
            // Versions reference immutable input descriptors. Check everything
            // (including SQL and digest) before encoding those references.
            for f in &result.pending {
                assert!(files.contains(f));
            }
            let pending: Vec<_> = result.pending.iter().map(|f| f.version).collect();
            json!([
                "plan",
                result.already_applied,
                pending,
                result.release_phase.map(|p| p == ReleasePhase::Contract)
            ])
        }
        Err(Error::DirtyHistory { version }) => json!(["dirty", version]),
        Err(Error::MissingAppliedFile { version }) => json!(["missing", version]),
        Err(Error::ChecksumMismatch {
            version,
            expected,
            actual,
        }) => json!(["drift", version, expected.to_hex(), actual.to_hex()]),
        Err(Error::OutOfOrderMigration {
            version,
            max_applied,
        }) => json!(["late", version, max_applied]),
        Err(Error::MixedReleasePhases) => json!(["mixed"]),
        Err(e) => panic!("unexpected planner result: {e:?}"),
    }
}

fn diagnostics(timeout: Option<u64>, contract: bool, concurrent: bool) -> Vec<Value> {
    let mut ops = Vec::new();
    if let Some(millis) = timeout {
        ops.push(StatementOp::SetLockTimeout { millis });
    }
    ops.push(StatementOp::CreateIndex { concurrent });
    let phase = if contract {
        ReleasePhase::Contract
    } else {
        ReleasePhase::Expand
    };
    evaluate_safety_gates(phase, &ops, &SafetyPolicy::strict_default())
        .into_iter()
        .map(|v| match v {
            Violation::MissingLockTimeout => json!("missing"),
            Violation::LockTimeoutTooHigh {
                configured_ms,
                max_ms,
            } => json!([configured_ms, max_ms]),
            Violation::NonConcurrentIndexInExpand => json!("blocking"),
            other => panic!("unexpected diagnostic: {other:?}"),
        })
        .collect()
}

fn snapshot(rng: &mut Stream) -> (Vec<MigrationFile>, Vec<RecordedRevision>, Vec<[Value; 4]>) {
    let mut files = vec![];
    let mut rows = vec![];
    let mut wire = vec![];
    let origins = [
        (Origin::Native, "native"),
        (Origin::AtlasTakeover, "atlas"),
        (Origin::SqlxTakeover, "sqlx"),
        (Origin::Sha256Takeover, "sha256"),
        (Origin::DrizzleTakeover, "drizzle"),
        (Origin::PrismaTakeover, "prisma"),
    ];
    for i in 1..=rng.pick(9) {
        let slug = if rng.pick(2) == 0 {
            "contract_drop"
        } else {
            "expand_add"
        };
        let sql = format!("SELECT {};", rng.pick(1_000_000));
        let digest = ContentHash::from_bytes(Sha256::digest(sql.as_bytes()).into());
        let file =
            MigrationFile::parse_with_checksum(&format!("20261125{i:04}_{slug}.sql"), sql, digest)
                .unwrap();
        if rng.pick(2) == 0 {
            let (origin, label) = origins[rng.pick(6) as usize];
            let completed = rng.pick(10) != 0;
            let mut bytes = *digest.as_bytes();
            if rng.pick(7) == 0 {
                bytes[rng.pick(32) as usize] ^= 1;
            }
            let checksum = ContentHash::from_bytes(bytes);
            rows.push(RecordedRevision {
                version: file.version,
                checksum,
                completed,
                origin,
            });
            wire.push([
                json!(file.version),
                json!(checksum.to_hex()),
                json!(completed),
                json!(label),
            ]);
            if rng.pick(10) == 0 {
                continue;
            }
        }
        files.push(file);
    }
    if rng.pick(2) == 0 {
        files.reverse();
    }
    if rng.pick(2) == 0 {
        rows.reverse();
        wire.reverse();
    }
    (files, rows, wire)
}

#[test]
fn production_matches_native_oracle() {
    let mut child = Command::new(
        env!("CARGO_MANIFEST_DIR").to_owned()
            + "/../../formal/migrate-oracle/.lake/build/bin/migrate-oracle",
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .expect("build the Lean oracle with formal/migrate-oracle/verify.sh");
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut rng = Stream(0x75af_4210_e8c3_d911);
    let mut outcomes = std::collections::BTreeSet::new();
    for case in 0..10_024 {
        let (files, rows, wire) = snapshot(&mut rng);
        let timeout = [
            None,
            Some(0),
            Some(1),
            Some(5000),
            Some(5001),
            Some(u64::MAX),
            Some(rng.pick(10000)),
        ][rng.pick(7) as usize];
        let contract = rng.pick(2) == 1;
        let concurrent = rng.pick(2) == 1;
        let mut fields = vec![
            json!(timeout),
            json!(contract),
            json!(concurrent),
            json!(files.len()),
        ];
        for f in &files {
            fields.extend([
                json!(f.version),
                json!(f.checksum.to_hex()),
                json!(f.phase == ReleasePhase::Contract),
            ]);
        }
        fields.extend(wire.into_iter().flatten());
        let request = Value::Array(fields);
        writeln!(input, "{request}").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        assert_ne!(output.read_line(&mut line).unwrap(), 0, "early oracle EOF");
        let result = plan(&files, &rows);
        outcomes.insert(result[0].as_str().unwrap().to_owned());
        let actual = json!([result, diagnostics(timeout, contract, concurrent)]);
        assert_eq!(
            actual.to_string(),
            line.strip_suffix(char::from(10)).unwrap(),
            "case {case}: Rust vs Lean"
        );
    }
    drop(input);
    assert!(child.wait().unwrap().success());
    assert_eq!(outcomes.len(), 6);
    eprintln!("10024 seeded transitions matched: {outcomes:?}");
}
