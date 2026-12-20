//! ALTER TYPE distinguishes type names from enum labels.

use sylphx_sql::{StatementSafetySummary, deparse, deparse::DdlKind, parse_sql};

#[test]
fn alter_type_rename_round_trips_and_targets_the_old_type() {
    let input = r#"ALTER TYPE db.colors.shade RENAME TO "Tint""#;
    let statements = parse_sql(input).unwrap();
    let canonical = deparse(&statements[0]);
    assert_eq!(
        canonical,
        r#"ALTER TYPE "db"."colors"."shade" RENAME TO "Tint""#
    );
    assert_eq!(parse_sql(&canonical).unwrap(), statements);
    let summary = StatementSafetySummary::inspect(&statements[0]);
    assert_eq!(summary.kind, Some(DdlKind::RenameType));
    let [target] = &summary.targets[..] else {
        panic!("expected one target")
    };
    assert_eq!(
        (target.catalog, target.schema, target.object),
        (Some("db"), Some("colors"), Some("shade"))
    );
    assert!(parse_sql("ALTER TYPE colors.shade RENAME TO other.tint").is_err());
    assert!(parse_sql("ALTER TYPE colors.shade RENAME TO 'tint'").is_err());
}
