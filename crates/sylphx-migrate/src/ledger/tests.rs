use super::*;

#[test]
fn sequential_ledger_reads_are_scoped_to_native_and_sqlx() {
    let row = |origin: &[u8]| {
        vec![
            Some(b"51".to_vec()),
            Some(vec![b'1'; 64]),
            Some(origin.to_vec()),
            Some(b"t".to_vec()),
        ]
    };
    for origin in [b"native".as_slice(), b"sqlx_takeover", b"sha256_takeover"] {
        assert!(decode_revision(row(origin), VersionMode::Strict).is_err());
        assert_eq!(
            decode_revision(row(origin), VersionMode::LegacySqlx)
                .unwrap()
                .version
                .get(),
            51
        );
    }
    assert!(decode_revision(row(b"atlas_takeover"), VersionMode::LegacySqlx).is_err());
}
