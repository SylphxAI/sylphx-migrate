//! Deterministic tests of the migration engine and its ports.

mod memory;
mod policy;
mod reconcile;

use crate::{
    ContentHash, ContentHasher, HistoryOrigin, MigrateError, MigrationFile, RecordedRevision,
    ReleasePhase,
};

// A deliberately non-cryptographic test double. Never used by production code.
pub(super) struct TestHasher;

impl ContentHasher for TestHasher {
    fn hash(&self, bytes: &[u8]) -> ContentHash {
        let mut digest = [0u8; 32];
        for (i, &byte) in bytes.iter().enumerate() {
            let slot = &mut digest[i % 32];
            *slot = slot.wrapping_mul(31).wrapping_add(byte);
        }
        ContentHash::from_bytes(digest)
    }
}

fn file(filename: &str, sql: &str) -> MigrationFile {
    MigrationFile::parse(filename, sql, &TestHasher).unwrap()
}

pub(super) fn revision(file: &MigrationFile, origin: HistoryOrigin) -> RecordedRevision {
    RecordedRevision {
        version: file.version,
        checksum: file.checksum,
        origin,
        completed: true,
    }
}

#[test]
fn checksum_text_round_trips_known_digest_and_bytes() {
    // A known digest fixture tests the value representation, not the external algorithm.
    let hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let bytes = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    let digest = ContentHash::from_bytes(bytes);
    assert_eq!(ContentHash::parse_hex(hex), Ok(digest));
    assert_eq!(digest.as_bytes(), &bytes);
    assert_eq!(digest.to_hex(), hex);
    assert_eq!(digest.to_string(), hex);
    assert_eq!(ContentHash::from_bytes([0; 32]).to_hex(), "0".repeat(64));
}

#[test]
fn checksum_rejects_wrong_length_non_hex_unicode_and_uppercase() {
    for invalid in [
        "".into(),
        "1".repeat(63),
        "1".repeat(65),
        "f".repeat(63) + "A",
        "f".repeat(63) + "g",
        "a".repeat(63) + " ",
        "é".repeat(32),
    ] {
        assert_eq!(
            ContentHash::parse_hex(&invalid),
            Err(MigrateError::InvalidChecksumHex)
        );
    }
}

#[test]
fn numbered_files_preserve_sql_bytes_and_detect_both_contract_markers() {
    struct CheckInput;
    impl ContentHasher for CheckInput {
        fn hash(&self, bytes: &[u8]) -> ContentHash {
            assert_eq!(bytes, b"  SELECT 'caf\xc3\xa9';\r\n");
            ContentHash::from_bytes([27; 32])
        }
    }
    let sql = "  SELECT 'café';\r\n";
    let migration = MigrationFile::parse("202611250001_add_tenant2.sql", sql, &CheckInput).unwrap();
    assert_eq!(migration.version.get(), 202611250001);
    assert_eq!(migration.slug, "add_tenant2");
    assert_eq!(migration.phase, ReleasePhase::Expand);
    assert_eq!(migration.sql, sql);
    assert_eq!(migration.checksum, ContentHash::from_bytes([27; 32]));
    assert_eq!(
        MigrationFile::parse_with_checksum("202611250001_add_tenant2.sql", sql, migration.checksum),
        Ok(migration)
    );
    for filename in [
        "200002299999_contract_archive.sql",
        "202402290001_archive_contract.sql",
    ] {
        assert_eq!(file(filename, sql).phase, ReleasePhase::Contract);
    }
    assert_eq!(
        file("999912319999_contractor.sql", sql).phase,
        ReleasePhase::Expand
    );
}

#[test]
fn rejects_invalid_calendar_prefix_slug_and_paths() {
    for filename in [
        "202611250001.sql",
        "20261125001_short.sql",
        "2026112500001_long.sql",
        "+02611250001_signed.sql",
        "20261125000x_nan.sql",
        "２０２６１１２５０００１_wide.sql",
        "199912310001_old.sql",
        "202600250001_month_zero.sql",
        "202613250001_month_high.sql",
        "202611000001_day_zero.sql",
        "202601320001_day_high.sql",
        "202611310001_nov31.sql",
        "202602290001_not_leap.sql",
        "210002290001_century.sql",
        "202611250000_seq_zero.sql",
        "202611250001_.sql",
        "202611250001_Case.sql",
        "202611250001_two-words.sql",
        "202611250001_two words.sql",
        "202611250001_é.sql",
        "202611250001_new.SQL",
        "202611250001_new.sql.bak",
        "../202611250001_new.sql",
        "dir/202611250001_new.sql",
        "dir\\202611250001_new.sql",
        "202611250001_new..sql",
        "202611250001_new/table.sql",
        "202611250001_new\\table.sql",
        "202611250001_\0.sql",
    ] {
        assert_eq!(
            MigrationFile::parse(filename, "SELECT 1;", &TestHasher),
            Err(MigrateError::InvalidFilename {
                filename: filename.into()
            }),
            "{filename:?}"
        );
    }
}

#[test]
fn both_parse_paths_refuse_empty_sql() {
    let filename = "202611250001_blank.sql";
    let version = 202611250001.try_into().unwrap();
    for sql in ["", " \t\n\u{2003}"] {
        let expected = Err(MigrateError::EmptySql { version });
        assert_eq!(MigrationFile::parse(filename, sql, &TestHasher), expected);
        assert_eq!(
            MigrationFile::parse_with_checksum(filename, sql, ContentHash::from_bytes([0; 32])),
            expected
        );
    }
}
