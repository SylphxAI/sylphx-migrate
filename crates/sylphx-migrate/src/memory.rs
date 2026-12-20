//! In-memory reference implementation of writer and transaction semantics.

use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc};

use crate::checksum::verify_checksum;
use crate::filename::validate_sql;
use crate::reconcile::{insert_record, require_after, require_completed};
use crate::{
    ContentHash, ContentHasher, HistoryOrigin, MigrateError, Migration, MigrationFile, Migrator,
    Outcome, RecordedRevision, plan_migrations,
};

/// A capability to use or release one acquisition of a migrator's writer lock.
///
/// Clones refer to the same acquisition. Releasing any clone invalidates all of
/// them; dropping a token does not implicitly release the lock.
#[derive(Clone, Debug)]
pub struct WriterToken(Arc<()>);

/// A non-durable reference migrator with exclusive writers and staged commits.
///
/// The schema is modeled as a list of strings, not a running SQL database.
/// Use a real engine transaction for SQL side effects in a database adapter.
pub struct MemoryMigrator<'a> {
    hasher: &'a dyn ContentHasher,
    history: BTreeMap<NonZeroU64, RecordedRevision>,
    schema: Vec<String>,
    writer: Option<WriterToken>,
}

impl<'a> MemoryMigrator<'a> {
    /// Starts with empty schema and history, using the provided digest algorithm.
    #[must_use]
    pub fn new(hasher: &'a dyn ContentHasher) -> Self {
        Self {
            hasher,
            history: BTreeMap::new(),
            schema: Vec::new(),
            writer: None,
        }
    }

    /// Borrows the committed schema model, unaffected by failed executions.
    #[must_use]
    pub fn schema(&self) -> &[String] {
        &self.schema
    }

    /// Copies the committed history in ascending version order.
    #[must_use]
    pub fn recorded_revisions(&self) -> Vec<RecordedRevision> {
        self.history.values().cloned().collect()
    }

    /// Acquires exclusive writer access for a named caller.
    ///
    /// A second acquisition fails, even for the same name. The opaque token,
    /// not the caller's label, identifies this particular acquisition.
    pub fn acquire_writer_lock(&mut self, owner: &str) -> Result<WriterToken, MigrateError> {
        self.require_unlocked()?;
        if owner.trim().is_empty() {
            return Err(MigrateError::InvalidWriterOwner);
        }
        let token = WriterToken(Arc::new(()));
        self.writer = Some(token.clone());
        Ok(token)
    }

    /// Releases the lock if the token identifies the active acquisition.
    pub fn release_writer_lock(&mut self, token: WriterToken) -> Result<(), MigrateError> {
        self.require_writer(&token)?;
        self.writer = None;
        Ok(())
    }

    /// Seeds a snapshot of imported legacy history without executing its SQL.
    ///
    /// Rejects duplicates and native rows atomically. An explicit incomplete
    /// row preserves evidence of a prior failure and blocks future application.
    /// Seeding is only permitted before any native history exists.
    pub fn seed_legacy_history(
        &mut self,
        revisions: impl IntoIterator<Item = RecordedRevision>,
    ) -> Result<(), MigrateError> {
        self.require_unlocked()?;
        if self
            .history
            .values()
            .any(|row| row.origin == HistoryOrigin::Native)
        {
            return Err(MigrateError::LegacySeedAfterNativeHistory);
        }
        let mut history = self.history.clone();
        for row in revisions {
            if row.origin == HistoryOrigin::Native {
                return Err(MigrateError::InvalidLegacyOrigin {
                    version: row.version,
                });
            }
            insert_record(&mut history, row)?;
        }
        self.history = history;
        Ok(())
    }

    /// Checks a file and applies it once under an implicit exclusive writer.
    ///
    /// To advance imported history, use the full-manifest plan path instead.
    pub fn apply_file(&mut self, file: &MigrationFile) -> Result<Outcome, MigrateError> {
        self.require_unlocked()?;
        let digest = self.verify_file(file)?;
        self.apply_one(file.version, &file.sql, digest)
    }

    /// Reconciles the complete file set under the active writer token, then runs
    /// only pending migrations and commits their schema and history together.
    ///
    /// The callback receives an isolated copy of the schema and must confine its
    /// writes to that copy; this method cannot roll back external side effects.
    /// If any callback errors, all staged changes are discarded. Outcomes are in
    /// version order and cover only newly applied files (an empty vector is a
    /// no-op). The caller retains the writer lock on both success and error.
    pub fn apply_plan_with_executor<F>(
        &mut self,
        token: &WriterToken,
        files: &[MigrationFile],
        mut execute: F,
    ) -> Result<Vec<Outcome>, MigrateError>
    where
        F: FnMut(&MigrationFile, &mut Vec<String>) -> Result<(), MigrateError>,
    {
        self.require_writer(token)?;
        let plan = plan_migrations(files, &self.recorded_revisions())?;
        for file in files {
            verify_checksum(
                file.version,
                file.checksum,
                self.hasher.hash(file.sql.as_bytes()),
            )?;
        }
        if plan.pending.is_empty() {
            return Ok(Vec::new());
        }

        let mut schema = self.schema.clone();
        let mut history = self.history.clone();
        for file in &plan.pending {
            execute(file, &mut schema)?;
            insert_record(&mut history, native_record(file.version, file.checksum))?;
        }
        (self.schema, self.history) = (schema, history);
        Ok(vec![Outcome::Applied; plan.pending.len()])
    }

    fn verify_file(&self, file: &MigrationFile) -> Result<ContentHash, MigrateError> {
        file.validate()?;
        let digest = self.hasher.hash(file.sql.as_bytes());
        verify_checksum(file.version, file.checksum, digest)?;
        Ok(digest)
    }

    fn apply_one(
        &mut self,
        version: NonZeroU64,
        sql: &str,
        digest: ContentHash,
    ) -> Result<Outcome, MigrateError> {
        for row in self.history.values() {
            require_completed(row)?;
        }
        if let Some(row) = self.history.get(&version) {
            verify_checksum(version, row.checksum, digest)?;
            return Ok(Outcome::Unchanged);
        }
        require_after(
            version,
            self.history.last_key_value().map(|(&version, _)| version),
        )?;
        if self
            .history
            .values()
            .any(|row| row.origin != HistoryOrigin::Native)
        {
            return Err(MigrateError::LegacyReconciliationRequired);
        }
        let sql = sql.to_owned();
        insert_record(&mut self.history, native_record(version, digest))?;
        self.schema.push(sql);
        Ok(Outcome::Applied)
    }

    fn require_unlocked(&self) -> Result<(), MigrateError> {
        if self.writer.is_some() {
            Err(MigrateError::WriterLockContention)
        } else {
            Ok(())
        }
    }

    fn require_writer(&self, token: &WriterToken) -> Result<(), MigrateError> {
        if self
            .writer
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(&active.0, &token.0))
        {
            Ok(())
        } else {
            Err(MigrateError::InvalidWriterToken)
        }
    }
}

impl Migrator for MemoryMigrator<'_> {
    type Error = MigrateError;

    fn apply(&mut self, migration: Migration<'_>) -> Result<Outcome, Self::Error> {
        self.require_unlocked()?;
        validate_sql(migration.version, migration.sql)?;
        self.apply_one(
            migration.version,
            migration.sql,
            self.hasher.hash(migration.sql.as_bytes()),
        )
    }
}

fn native_record(version: NonZeroU64, checksum: ContentHash) -> RecordedRevision {
    RecordedRevision {
        version,
        checksum,
        origin: HistoryOrigin::Native,
        completed: true,
    }
}
