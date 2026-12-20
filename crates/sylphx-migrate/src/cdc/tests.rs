use super::*;
use sylphx_pgwire::TruncateOptions;

fn sample_rel(identity: ReplicaIdentity) -> CachedRelation {
    CachedRelation {
        namespace: "public".to_owned(),
        name: "users".to_owned(),
        replica_identity: identity,
        columns: vec![
            RelationColumn {
                flags: 1,
                name: "id".to_owned(),
                type_oid: 23,
                type_modifier: -1,
            },
            RelationColumn {
                flags: 0,
                name: "name".to_owned(),
                type_oid: 25,
                type_modifier: -1,
            },
            RelationColumn {
                flags: 0,
                name: "bio".to_owned(),
                type_oid: 25,
                type_modifier: -1,
            },
        ],
    }
}

fn metadata(values: &[&str]) -> Row {
    values.iter().map(|s| Some(s.as_bytes().to_vec())).collect()
}

#[test]
fn identify_system_rejects_missing_invalid_and_regressed_wal() {
    let row = metadata(&["18446744073709551615", "2", "A/10", "db"]);
    let lsn = "A/10".parse::<Lsn>().unwrap();
    assert_eq!(
        validate_system(std::slice::from_ref(&row), lsn, "db").unwrap(),
        "18446744073709551615:2:db"
    );
    assert!(validate_system(&[], lsn, "db").is_err());
    assert!(validate_system(&[row.clone(), row.clone()], lsn, "db").is_err());
    for (index, value) in [
        (0, "0"),
        (0, "invalid"),
        (1, "0"),
        (1, "4294967296"),
        (2, "A/F"),
        (2, "oops"),
        (3, "other"),
    ] {
        let mut bad = row.clone();
        bad[index] = Some(value.as_bytes().to_vec());
        assert!(validate_system(&[bad], lsn, "db").is_err());
    }
}

#[test]
fn explicit_snapshot_cannot_bypass_filters_or_projection() {
    let mut cfg = CdcConfig::new("slot", "pub");
    let name = ("public".to_owned(), "users".to_owned());
    cfg.snapshot_tables.push(name.clone());
    let mut row = metadata(&["public", "users", r#"["b,c","a\"b"]"#, "tenant = 42", "r"]);
    let plans = snapshot_plans(&cfg, std::slice::from_ref(&row)).unwrap();
    let plan = &plans[&name];
    assert!(plan.filtered);
    assert_eq!(
        plan.input,
        r#"COPY "public"."users" ("b,c", "a""b") FROM STDIN"#
    );
    assert_eq!(
        plan.output,
        r#"COPY (SELECT "b,c", "a""b" FROM ONLY "public"."users" WHERE (tenant = 42)) TO STDOUT"#
    );
    row[3] = None;
    cfg.snapshot_publication = true;
    assert!(!snapshot_plans(&cfg, std::slice::from_ref(&row)).unwrap()[&name].filtered);
    row[2] = None;
    assert!(snapshot_plans(&cfg, &[row]).is_err());
    assert!(snapshot_plans(&cfg, &[]).is_err());
}

#[test]
fn apply_requires_one_row_of_the_expected_kind() {
    for verb in ["UPDATE", "DELETE"] {
        assert!(check_apply_tag(verb, &format!("{verb} 1")).is_ok());
        for count in ["0", "2", "-1", "", "1 extra"] {
            assert!(check_apply_tag(verb, &format!("{verb} {count}")).is_err());
        }
    }
    assert!(check_apply_tag("UPDATE t", "DELETE 1").is_err());
}

#[test]
fn builds_insert_update_delete_and_truncate_sql_safely() {
    let rel = sample_rel(ReplicaIdentity::Default);
    let ins = build_insert_sql(
        &rel,
        &TupleData {
            columns: vec![
                TupleColumn::Text(b"7".as_slice()),
                TupleColumn::Text(b"O'Reilly".as_slice()),
                TupleColumn::Null,
            ],
        },
    )
    .unwrap();
    assert_eq!(
        ins,
        "INSERT INTO \"public\".\"users\" (\"id\", \"name\", \"bio\") OVERRIDING SYSTEM VALUE VALUES ('7', 'O''Reilly', NULL)"
    );

    // UPDATE with unchanged TOAST column and unchanged PK (no old_tuple).
    let upd_toast = build_update_sql(
        &rel,
        None,
        &TupleData {
            columns: vec![
                TupleColumn::Text(b"7".as_slice()),
                TupleColumn::Text(b"Ada".as_slice()),
                TupleColumn::UnchangedToast,
            ],
        },
    )
    .unwrap();
    assert_eq!(
        upd_toast,
        "UPDATE \"public\".\"users\" SET \"id\" = '7', \"name\" = 'Ada' WHERE \"id\" = '7'"
    );

    // UPDATE changing PK emits OldTupleKind::Key predicate on old PK.
    let upd_pk = build_update_sql(
        &rel,
        Some(&(
            OldTupleKind::Key,
            TupleData {
                columns: vec![
                    TupleColumn::Text(b"7".as_slice()),
                    TupleColumn::Null,
                    TupleColumn::Null,
                ],
            },
        )),
        &TupleData {
            columns: vec![
                TupleColumn::Text(b"8".as_slice()),
                TupleColumn::Text(b"Ada".as_slice()),
                TupleColumn::Null,
            ],
        },
    )
    .unwrap();
    assert_eq!(
        upd_pk,
        "UPDATE \"public\".\"users\" SET \"id\" = '8', \"name\" = 'Ada', \"bio\" = NULL WHERE \"id\" = '7'"
    );

    // DELETE with REPLICA IDENTITY FULL handles NULL columns with IS NULL.
    let full_rel = sample_rel(ReplicaIdentity::Full);
    let del_full = build_delete_sql(
        &full_rel,
        OldTupleKind::Full,
        &TupleData {
            columns: vec![
                TupleColumn::Text(b"8".as_slice()),
                TupleColumn::Text(b"Ada".as_slice()),
                TupleColumn::Null,
            ],
        },
    )
    .unwrap();
    assert_eq!(
        del_full,
        "DELETE FROM \"public\".\"users\" WHERE \"id\" = '8' AND \"name\" = 'Ada' AND \"bio\" IS NULL"
    );

    let trn = build_truncate_sql(
        &[&rel],
        TruncateOptions(TruncateOptions::RESTART_IDENTITY | TruncateOptions::CASCADE),
    )
    .unwrap();
    assert_eq!(
        trn,
        "TRUNCATE TABLE ONLY \"public\".\"users\" RESTART IDENTITY RESTRICT"
    );
}

#[test]
fn transaction_budget_rejects_overflow_without_retaining_partial_change() {
    let mut pending = PendingTxn::default();
    assert!(pending.push("abc".into(), 3).is_err());
    pending.boundary = Some(PendingBoundary {
        commit_lsn: Lsn::new(0x10),
        commit_time_us: 1,
    });
    pending.push("abc".into(), 3).unwrap();
    assert!(pending.push("d".into(), 3).is_err());
    assert_eq!(pending.statements, [PendingStmt::Dml("abc".into())]);
    pending = PendingTxn::default();
    assert_eq!(pending.sql_bytes, 0);
}

#[test]
fn config_validation_and_prometheus_metrics_format() {
    assert!(CdcConfig::new("slot_1", "pub_main").validate().is_ok());
    assert!(CdcConfig::new("Bad-Slot!", "pub_main").validate().is_err());
    assert!(CdcConfig::new("", "pub_main").validate().is_err());

    let stats = CdcStats {
        applied_txns: 12,
        applied_inserts: 100,
        applied_updates: 25,
        applied_deletes: 5,
        applied_truncates: 1,
        snapshot_rows: 500,
        confirmed_flush_lsn: Lsn::new(4096),
        last_feedback_lsn: None,
        upstream_wal_end_lsn: Lsn::new(4608),
    };
    assert_eq!(stats.lag_bytes(), 512);
    let prom = stats.prometheus_metrics("replica_slot");
    assert!(prom.contains("datad_cdc_applied_txns_total{slot=\"replica_slot\"} 12"));
    assert!(prom.contains("datad_cdc_applied_rows_total{slot=\"replica_slot\",op=\"insert\"} 100"));
    assert!(prom.contains("datad_cdc_lag_bytes{slot=\"replica_slot\"} 512"));
}

#[test]
fn publication_snapshot_query_and_fk_topological_ordering() {
    let q_all = build_publication_tables_query("app_pub", false);
    assert!(q_all.contains("WHERE pt.pubname = 'app_pub'"));
    assert!(!q_all.contains("relrowsecurity"));

    let q_no_rls = build_publication_tables_query("app'pub", true);
    assert!(q_no_rls.contains("WHERE pt.pubname = 'app''pub' AND NOT c.relrowsecurity"));

    let tables = vec![
        ("public".to_owned(), "turns".to_owned()),
        ("public".to_owned(), "threads".to_owned()),
        ("public".to_owned(), "orgs".to_owned()),
        ("public".to_owned(), "cycle_a".to_owned()),
        ("public".to_owned(), "cycle_b".to_owned()),
    ];
    let fk_edges = vec![
        // turns -> threads -> orgs
        (
            ("public".to_owned(), "turns".to_owned()),
            ("public".to_owned(), "threads".to_owned()),
        ),
        (
            ("public".to_owned(), "threads".to_owned()),
            ("public".to_owned(), "orgs".to_owned()),
        ),
        // self-FK and external-table FK must be ignored safely
        (
            ("public".to_owned(), "turns".to_owned()),
            ("public".to_owned(), "turns".to_owned()),
        ),
        (
            ("public".to_owned(), "orgs".to_owned()),
            ("public".to_owned(), "external_table".to_owned()),
        ),
        // mutual FK cycle appended deterministically without dropping
        (
            ("public".to_owned(), "cycle_a".to_owned()),
            ("public".to_owned(), "cycle_b".to_owned()),
        ),
        (
            ("public".to_owned(), "cycle_b".to_owned()),
            ("public".to_owned(), "cycle_a".to_owned()),
        ),
    ];
    let ordered = order_tables_by_fk_dependencies(&tables, &fk_edges);
    assert_eq!(ordered.len(), 5);
    let pos = |name: &str| ordered.iter().position(|(_, t)| t == name).unwrap();
    assert!(pos("orgs") < pos("threads"));
    assert!(pos("threads") < pos("turns"));
    assert!(ordered.contains(&("public".to_owned(), "cycle_a".to_owned())));
    assert!(ordered.contains(&("public".to_owned(), "cycle_b".to_owned())));

    let trunc = build_snapshot_truncate_sql(&[
        ("public".to_owned(), "orgs".to_owned()),
        ("public".to_owned(), "threads".to_owned()),
    ]);
    assert_eq!(
        trunc,
        "TRUNCATE TABLE ONLY \"public\".\"orgs\", ONLY \"public\".\"threads\" RESTRICT"
    );
}

#[test]
fn truncate_scope_enforces_exclusivity_row_filter_and_options() {
    let excl = ("public".to_owned(), "users".to_owned());
    let shared = ("public".to_owned(), "shared".to_owned());
    let filtered = ("public".to_owned(), "tenant_rows".to_owned());
    let discovered = BTreeSet::from([filtered.clone()]);

    // Default TruncateScope is fail-closed for both snapshot and stream.
    let default_scope = TruncateScope::default();
    assert!(
        default_scope
            .snapshot_reset_tables(
                &[excl.clone(), shared.clone(), filtered.clone()],
                &discovered
            )
            .is_empty()
    );
    let rel_excl = sample_rel(ReplicaIdentity::Default);
    assert!(
        default_scope
            .validate_stream_truncate(&[&rel_excl], TruncateOptions(0), &discovered)
            .is_err()
    );

    // Explicit exclusive table allows snapshot reset ONLY for unfiltered exclusive table.
    let mut scope = TruncateScope {
        exclusive_tables: vec![excl.clone(), filtered.clone()],
        filtered_tables: Vec::new(),
        allow_stream_truncate: true,
        allow_restart_identity: false,
        allow_truncate_triggers: false,
        allow_cascade: false,
    };
    assert_eq!(
        scope.snapshot_reset_tables(
            &[excl.clone(), shared.clone(), filtered.clone()],
            &discovered
        ),
        vec![excl.clone()]
    );
    assert_eq!(
        scope
            .validate_stream_truncate(&[&rel_excl], TruncateOptions(0), &discovered)
            .unwrap(),
        vec![excl.clone()]
    );
    assert!(
        scope
            .validate_stream_truncate(
                &[&rel_excl],
                TruncateOptions(TruncateOptions::RESTART_IDENTITY),
                &discovered
            )
            .is_err()
    );
    assert!(
        scope
            .validate_stream_truncate(
                &[&rel_excl],
                TruncateOptions(TruncateOptions::CASCADE),
                &discovered
            )
            .is_err()
    );
    scope.allow_restart_identity = true;
    assert!(
        scope
            .validate_stream_truncate(
                &[&rel_excl],
                TruncateOptions(TruncateOptions::RESTART_IDENTITY),
                &discovered
            )
            .is_ok()
    );
}
