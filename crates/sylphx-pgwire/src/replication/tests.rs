use super::*;

#[test]
fn lsn_parse_format_and_ordering() {
    assert_eq!(Lsn::ZERO.to_string(), "0/0");
    let parsed: Lsn = "16/B374D848".parse().unwrap();
    assert_eq!(parsed.get(), 0x0000_0016_B374_D848);
    assert_eq!(parsed.to_string(), "16/B374D848");
    assert_eq!("0/16b3748".parse::<Lsn>().unwrap(), Lsn::new(0x16B3748));
    assert!(Lsn::new(1) < parsed);

    for bad in ["", "1234", "/1", "1/", "123456789/0", "0/123456789", "G/0"] {
        assert_eq!(bad.parse::<Lsn>(), Err(WireError::InvalidField));
    }
}

#[test]
fn wal_stream_xlog_and_keepalive_wire_vectors() {
    let xlog = WalStreamMessage::XLogData {
        wal_start: Lsn::new(0x0000_0001_0000_0020),
        wal_end: Lsn::new(0x0000_0001_0000_0080),
        server_time_us: 789_000_123_456,
        data: vec![b'E'],
    };
    let encoded = xlog.encode();
    assert_eq!(encoded.len(), 26);
    assert_eq!(encoded[0], b'w');
    assert_eq!(WalStreamMessage::decode(&encoded).unwrap(), xlog);

    let keepalive = WalStreamMessage::PrimaryKeepalive {
        wal_end: Lsn::new(0x0000_0002_DEAD_BEEF),
        server_time_us: 123_456_789,
        reply_requested: true,
    };
    let encoded_ka = keepalive.encode();
    assert_eq!(encoded_ka.len(), 18);
    assert_eq!(encoded_ka[0], b'k');
    assert_eq!(encoded_ka[17], 1);
    assert_eq!(WalStreamMessage::decode(&encoded_ka).unwrap(), keepalive);

    // Reject invalid keepalive reply flag and trailing bytes.
    let mut bad = encoded_ka.clone();
    bad[17] = 2;
    assert_eq!(WalStreamMessage::decode(&bad), Err(WireError::InvalidField));
    let mut trailing = encoded_ka;
    trailing.push(0);
    assert_eq!(
        WalStreamMessage::decode(&trailing),
        Err(WireError::TrailingBytes)
    );
}

#[test]
fn standby_status_update_and_hot_standby_feedback_vectors() {
    let status = StandbyMessage::StatusUpdate {
        write_lsn: Lsn::new(0x100),
        flush_lsn: Lsn::new(0x100),
        apply_lsn: Lsn::new(0xF0),
        client_time_us: 42_000_000,
        reply_requested: false,
    };
    let encoded = status.encode();
    assert_eq!(encoded.len(), 34);
    assert_eq!(encoded[0], b'r');
    assert_eq!(StandbyMessage::decode(&encoded).unwrap(), status);

    let fb = StandbyMessage::HotStandbyFeedback {
        client_time_us: 99_000_000,
        xmin: 700,
        xmin_epoch: 1,
        catalog_xmin: 650,
        catalog_xmin_epoch: 1,
    };
    let encoded_fb = fb.encode();
    assert_eq!(encoded_fb.len(), 25);
    assert_eq!(encoded_fb[0], b'h');
    assert_eq!(StandbyMessage::decode(&encoded_fb).unwrap(), fb);

    let epoch_2000 = UNIX_EPOCH + Duration::from_secs(PG_EPOCH_UNIX_SECS as u64);
    assert_eq!(pg_epoch_micros(epoch_2000), 0);
    assert_eq!(
        pg_epoch_micros(epoch_2000 + Duration::from_secs(5)),
        5_000_000
    );
}

#[test]
fn pgoutput_v1_full_transaction_roundtrip() {
    let messages = vec![
        LogicalMessage::Begin {
            final_lsn: Lsn::new(0x16B3748),
            commit_time_us: 800_000_000_000,
            xid: 1001,
        },
        LogicalMessage::Origin {
            commit_lsn: Lsn::new(0x16B3700),
            name: "origin_a".to_owned(),
        },
        LogicalMessage::Type {
            xid: None,
            type_oid: 16390,
            namespace: "public".to_owned(),
            name: "mood".to_owned(),
        },
        LogicalMessage::Relation {
            xid: None,
            relation_id: 16384,
            namespace: "public".to_owned(),
            name: "items".to_owned(),
            replica_identity: ReplicaIdentity::Default,
            columns: vec![
                RelationColumn {
                    flags: 1,
                    name: "id".to_owned(),
                    type_oid: 23,
                    type_modifier: -1,
                },
                RelationColumn {
                    flags: 0,
                    name: "payload".to_owned(),
                    type_oid: 25,
                    type_modifier: -1,
                },
                RelationColumn {
                    flags: 0,
                    name: "raw".to_owned(),
                    type_oid: 17,
                    type_modifier: -1,
                },
            ],
        },
        LogicalMessage::Insert {
            xid: None,
            relation_id: 16384,
            tuple: TupleData {
                columns: vec![
                    TupleColumn::Text(b"42".to_vec()),
                    TupleColumn::Text(b"hello".to_vec()),
                    TupleColumn::Null,
                ],
            },
        },
        LogicalMessage::Update {
            xid: None,
            relation_id: 16384,
            old_tuple: Some((
                OldTupleKind::Key,
                TupleData {
                    columns: vec![
                        TupleColumn::Text(b"42".to_vec()),
                        TupleColumn::Null,
                        TupleColumn::Null,
                    ],
                },
            )),
            new_tuple: TupleData {
                columns: vec![
                    TupleColumn::Text(b"43".to_vec()),
                    TupleColumn::UnchangedToast,
                    TupleColumn::Binary(vec![0xDE, 0xAD, 0xBE, 0xEF]),
                ],
            },
        },
        LogicalMessage::Update {
            xid: None,
            relation_id: 16384,
            old_tuple: None,
            new_tuple: TupleData {
                columns: vec![
                    TupleColumn::Text(b"43".to_vec()),
                    TupleColumn::Text(b"updated".to_vec()),
                    TupleColumn::Null,
                ],
            },
        },
        LogicalMessage::Delete {
            xid: None,
            relation_id: 16384,
            kind: OldTupleKind::Full,
            old_tuple: TupleData {
                columns: vec![
                    TupleColumn::Text(b"43".to_vec()),
                    TupleColumn::Text(b"updated".to_vec()),
                    TupleColumn::Null,
                ],
            },
        },
        LogicalMessage::Truncate {
            xid: None,
            options: TruncateOptions(TruncateOptions::CASCADE | TruncateOptions::RESTART_IDENTITY),
            relation_ids: vec![16384, 16385],
        },
        LogicalMessage::Message {
            xid: None,
            flags: 1,
            lsn: Lsn::new(0x16B3740),
            prefix: "audit".to_owned(),
            content: b"checkpoint-marker".to_vec(),
        },
        LogicalMessage::Commit {
            flags: 0,
            commit_lsn: Lsn::new(0x16B3748),
            end_lsn: Lsn::new(0x16B3790),
            commit_time_us: 800_000_000_000,
        },
    ];

    for msg in &messages {
        let wire = msg.encode().unwrap();
        let decoded = LogicalMessage::decode(&wire).unwrap();
        assert_eq!(&decoded, msg);
    }

    // Verify column helpers.
    if let LogicalMessage::Relation { columns, .. } = &messages[3] {
        assert!(columns[0].is_key());
        assert!(!columns[1].is_key());
    }
    if let LogicalMessage::Insert { tuple, .. } = &messages[4] {
        assert_eq!(tuple.columns[0].as_text_str().unwrap(), Some("42"));
        assert_eq!(tuple.columns[2].as_text_str().unwrap(), None);
    }
    if let LogicalMessage::Truncate { options, .. } = &messages[8] {
        assert!(options.cascade());
        assert!(options.restart_identity());
    }
}

#[test]
fn pgoutput_v2_streaming_and_v4_abort_roundtrip() {
    let start = LogicalMessage::StreamStart {
        xid: 5000,
        first_segment: true,
    };
    assert_eq!(
        LogicalMessage::decode(&start.encode().unwrap()).unwrap(),
        start
    );

    let streamed_insert = LogicalMessage::Insert {
        xid: Some(5001),
        relation_id: 16384,
        tuple: TupleData {
            columns: vec![TupleColumn::Text(b"streamed".to_vec())],
        },
    };
    let wire = streamed_insert.encode().unwrap();
    assert_eq!(
        LogicalMessage::decode_with_streaming(&wire, true).unwrap(),
        streamed_insert
    );

    let stop = LogicalMessage::StreamStop;
    assert_eq!(
        LogicalMessage::decode(&stop.encode().unwrap()).unwrap(),
        stop
    );

    let commit = LogicalMessage::StreamCommit {
        xid: 5000,
        flags: 0,
        commit_lsn: Lsn::new(0x2000),
        end_lsn: Lsn::new(0x2040),
        commit_time_us: 900_000_000,
    };
    assert_eq!(
        LogicalMessage::decode(&commit.encode().unwrap()).unwrap(),
        commit
    );

    let abort_v2 = LogicalMessage::StreamAbort {
        xid: 5000,
        subxid: 5001,
        abort_lsn: None,
        abort_time_us: None,
    };
    assert_eq!(
        LogicalMessage::decode(&abort_v2.encode().unwrap()).unwrap(),
        abort_v2
    );

    let abort_v4 = LogicalMessage::StreamAbort {
        xid: 5000,
        subxid: 5001,
        abort_lsn: Some(Lsn::new(0x2100)),
        abort_time_us: Some(900_000_500),
    };
    assert_eq!(
        LogicalMessage::decode(&abort_v4.encode().unwrap()).unwrap(),
        abort_v4
    );
}

#[test]
fn pgoutput_rejects_malformed_and_truncated_inputs() {
    assert_eq!(LogicalMessage::decode(&[]), Err(WireError::InvalidField));
    assert_eq!(
        LogicalMessage::decode(b"Z"),
        Err(WireError::UnexpectedTag(b'Z'))
    );
    // Reserved bits on otherwise complete messages must not reach a sink.
    let mut commit = [0; 26];
    commit[..2].copy_from_slice(b"C\x01");
    for frame in [
        commit.as_slice(),
        b"T\0\0\0\x01\x04\0\0\0\x01",
        b"R\0\0\0\x01public\0items\0d\0\x01\x02id\0\0\0\0\x17\xff\xff\xff\xff",
    ] {
        assert_eq!(LogicalMessage::decode(frame), Err(WireError::InvalidField));
    }
    // Insert missing 'N' tuple marker.
    assert_eq!(
        LogicalMessage::decode(&[b'I', 0, 0, 0x40, 0, b'X', 0, 0]),
        Err(WireError::InvalidField)
    );
    // Truncate declaring huge relation count beyond remaining bytes.
    assert_eq!(
        LogicalMessage::decode(&[b'T', 0x7f, 0xff, 0xff, 0xff, 0]),
        Err(WireError::InvalidLength)
    );
    // Negative tuple column length.
    assert_eq!(
        LogicalMessage::decode(&[b'I', 0, 0, 0, 1, b'N', 0, 1, b't', 0xff, 0xff, 0xff, 0xff]),
        Err(WireError::InvalidLength)
    );
}
