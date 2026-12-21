//! Verified, read-only ingestion of Drizzle and Prisma PostgreSQL ledgers.
use crate::{
    DrizzleRevisionRow, ExecutionPolicy, HistoryOrigin, ImportedMigration, LegacyTable,
    LegacyTakeoverReport, LiveMigrateError as Error, LiveMigrator, PlanningError,
    PrismaRevisionRow,
    checksum::verify_checksum,
    execution::validate_policy,
    filename::VersionMode,
    ledger::Writer,
    legacy::scalar,
    legacy_importers::{applied_prisma, canonical_files, verify_drizzle_revisions},
    pg_wire::Row,
    reconcile::{insert_record, require_completed},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};
use sylphx_pgwire::TxStatus::{Idle, InTransaction};

#[derive(Clone, Copy)]
enum Ledger {
    Drizzle,
    Prisma,
}

impl LiveMigrator<'_> {
    /// Adopt a verified Drizzle journal prefix. Fence legacy writers first.
    pub fn takeover_drizzle(
        &self,
        table: LegacyTable<'_>,
        migrations: &[ImportedMigration],
    ) -> Result<LegacyTakeoverReport, Error> {
        self.takeover_drizzle_with_policy(table, migrations, &ExecutionPolicy::default())
    }
    /// Like [Self::takeover_drizzle], with explicit timeout ceilings.
    pub fn takeover_drizzle_with_policy(
        &self,
        table: LegacyTable<'_>,
        migrations: &[ImportedMigration],
        policy: &ExecutionPolicy,
    ) -> Result<LegacyTakeoverReport, Error> {
        Ledger::Drizzle.takeover(self, table, migrations, policy)
    }
    /// Adopt finished, non-rolled-back Prisma migrations. Fence legacy writers first.
    pub fn takeover_prisma(
        &self,
        table: LegacyTable<'_>,
        migrations: &[ImportedMigration],
    ) -> Result<LegacyTakeoverReport, Error> {
        self.takeover_prisma_with_policy(table, migrations, &ExecutionPolicy::default())
    }
    /// Like [Self::takeover_prisma], with explicit timeout ceilings.
    pub fn takeover_prisma_with_policy(
        &self,
        table: LegacyTable<'_>,
        migrations: &[ImportedMigration],
        policy: &ExecutionPolicy,
    ) -> Result<LegacyTakeoverReport, Error> {
        Ledger::Prisma.takeover(self, table, migrations, policy)
    }
}

impl Ledger {
    fn origin(self) -> HistoryOrigin {
        match self {
            Self::Drizzle => HistoryOrigin::DrizzleTakeover,
            Self::Prisma => HistoryOrigin::PrismaTakeover,
        }
    }
    fn invalid(self, reason: &'static str) -> Error {
        Error::InvalidLegacyHistory {
            origin: self.origin(),
            version: None,
            reason,
        }
    }
    fn takeover(
        self,
        migrator: &LiveMigrator<'_>,
        table: LegacyTable<'_>,
        migrations: &[ImportedMigration],
        policy: &ExecutionPolicy,
    ) -> Result<LegacyTakeoverReport, Error> {
        validate_policy(policy)?;
        let mut writer = Writer::acquire(migrator.connect_takeover(policy)?)?;
        let result = self.import(&mut writer, table, migrations);
        writer.finish(result)
    }
    fn import(
        self,
        writer: &mut Writer<'_>,
        table: LegacyTable<'_>,
        migrations: &[ImportedMigration],
    ) -> Result<LegacyTakeoverReport, Error> {
        let conn = &mut writer.connection;
        conn.command("BEGIN", InTransaction, "BEGIN")?;
        let catalog = conn.query(
            &format!(
                "SELECT c.relrowsecurity {} AND c.relkind='r'",
                table.catalog()
            ),
            InTransaction,
        )?;
        if scalar(&catalog.rows) != Some(b"f") {
            return Err(self.invalid("legacy table is missing or has unsafe visibility"));
        }
        let qualified = table.qualified();
        let (source, query) = match self {
            Self::Drizzle => (
                "drizzle",
                format!("SELECT id, hash, created_at FROM {qualified} ORDER BY id ASC"),
            ),
            Self::Prisma => (
                "prisma",
                format!(
                    "SELECT migration_name, checksum, finished_at IS NOT NULL, rolled_back_at IS NOT NULL FROM {qualified}"
                ),
            ),
        };
        let files = canonical_files(migrations, source)
            .map_err(|_| self.invalid("invalid local migration identity or checksum"))?;
        let rows = conn.query(&query, InTransaction)?.rows;
        let applied = self.verify(migrations, &rows)?;
        let mut history = BTreeMap::new();
        for row in writer.read_history_with_versions(InTransaction, VersionMode::Strict)? {
            require_completed(&row).map_err(PlanningError::from)?;
            if row.origin == self.origin() && !applied.contains(&row.version) {
                return Err(self.invalid("legacy history no longer contains a taken-over revision"));
            }
            insert_record(&mut history, row).map_err(PlanningError::from)?;
        }
        let mut pending = Vec::new();
        for file in &files {
            if !applied.contains(&file.version) {
                continue;
            }
            if let Some(row) = history.get(&file.version) {
                verify_checksum(file.version, row.checksum, file.checksum)
                    .map_err(PlanningError::from)?;
                if row.origin != self.origin() {
                    return Err(self.invalid("native ledger has conflicting provenance"));
                }
            } else {
                pending.push(file);
            }
        }
        let imported = pending.len();
        for file in pending {
            writer.insert_revision(file, self.origin(), true, InTransaction)?;
        }
        writer.connection.command("COMMIT", Idle, "COMMIT")?;
        Ok(LegacyTakeoverReport {
            imported,
            already_present: applied.len() - imported,
        })
    }
    fn verify(
        self,
        migrations: &[ImportedMigration],
        rows: &[Row],
    ) -> Result<BTreeSet<NonZeroU64>, Error> {
        let malformed = || self.invalid("malformed legacy revision");
        let text = |i: usize, row: &Row| {
            row.get(i)
                .and_then(Option::as_deref)
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_owned)
                .ok_or_else(malformed)
        };
        match self {
            Self::Drizzle => {
                let mut live = Vec::new();
                let mut previous = None;
                for row in rows {
                    let id = text(0, row)?.parse::<i64>().map_err(|_| malformed())?;
                    if previous == Some(id) {
                        return Err(self.invalid("duplicate Drizzle row id"));
                    }
                    previous = Some(id);
                    live.push(DrizzleRevisionRow {
                        hash: text(1, row)?,
                        created_at: text(2, row)?.parse().map_err(|_| malformed())?,
                    });
                }
                let count = verify_drizzle_revisions(migrations, &live).map_err(|_| {
                    self.invalid(
                        "Drizzle rows do not match journal prefix timestamps and SHA-256 digests",
                    )
                })?;
                Ok(migrations[..count]
                    .iter()
                    .map(|m| m.canonical_version)
                    .collect())
            }
            Self::Prisma => {
                let mut live = Vec::new();
                for row in rows {
                    let boolean = |i| match text(i, row)?.as_str() {
                        "t" => Ok(true),
                        "f" => Ok(false),
                        _ => Err(malformed()),
                    };
                    live.push(PrismaRevisionRow {
                        migration_name: text(0, row)?,
                        checksum: text(1, row)?,
                        finished: boolean(2)?,
                        rolled_back: boolean(3)?,
                    });
                }
                applied_prisma(migrations, &live).map_err(|_| {
                    self.invalid(
                        "unfinished, unknown, duplicate or checksum-mismatched Prisma revision",
                    )
                })
            }
        }
    }
}
