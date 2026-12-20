//! PostgreSQL 18 database lifecycle syntax, independent of execution privileges.
use crate::one;
use sylphx_sql::ast_ddl::{
    CreateDatabase, DatabaseAction, Ddl, DropDatabase, ObjectKind, Principal,
};
use sylphx_sql::deparse::DdlKind;
use sylphx_sql::{Statement, StatementSafetySummary};

#[test]
fn create_database_preserves_named_options_and_normalizes_default() {
    for (sql, owner, template) in [
        ("CREATE DATABASE tenant", None, None),
        ("CREATE DATABASE tenant WITH", None, None),
        (
            "CREATE DATABASE tenant WITH OWNER = DEFAULT TEMPLATE DEFAULT",
            None,
            None,
        ),
        (
            r#"CREATE DATABASE tenant TEMPLATE 'template1' OWNER = "Mixed Case""#,
            Some("Mixed Case"),
            Some("template1"),
        ),
        (
            r#"CREATE DATABASE tenant OWNER "default" TEMPLATE 'default'"#,
            Some("default"),
            Some("default"),
        ),
    ] {
        let stmt = one(sql);
        let safety = StatementSafetySummary::inspect(&stmt);
        assert_eq!(safety.kind, Some(DdlKind::CreateDatabase));
        assert_eq!(safety.targets[0].object, Some("tenant"));
        assert!(safety.targets[0].schema.is_none() && !safety.destructive);
        assert_eq!(
            stmt,
            Statement::Ddl(Box::new(Ddl::CreateDatabase(Box::new(CreateDatabase {
                name: "tenant".into(),
                owner: owner.map(str::to_owned),
                template: template.map(str::to_owned),
                encoding: None,
                lc_collate: None,
                lc_ctype: None,
                tablespace: None,
                connection_limit: None,
                strategy: None,
            }))))
        );
    }
    let full = one(
        r#"CREATE DATABASE regression_tbd ENCODING utf8 LC_COLLATE "C" LC_CTYPE "C" TEMPLATE template0 TABLESPACE regress_tblspace CONNECTION_LIMIT 123 STRATEGY = WAL_LOG"#,
    );
    assert_eq!(
        full,
        Statement::Ddl(Box::new(Ddl::CreateDatabase(Box::new(CreateDatabase {
            name: "regression_tbd".into(),
            owner: None,
            template: Some("template0".into()),
            encoding: Some("utf8".into()),
            lc_collate: Some("C".into()),
            lc_ctype: Some("C".into()),
            tablespace: Some("regress_tblspace".into()),
            connection_limit: Some(123),
            strategy: Some("wal_log".into()),
        }))))
    );
    let file_copy = one("CREATE DATABASE branch WITH TEMPLATE prod STRATEGY FILE_COPY");
    assert_eq!(
        file_copy,
        Statement::Ddl(Box::new(Ddl::CreateDatabase(Box::new(CreateDatabase {
            name: "branch".into(),
            owner: None,
            template: Some("prod".into()),
            encoding: None,
            lc_collate: None,
            lc_ctype: None,
            tablespace: None,
            connection_limit: None,
            strategy: Some("file_copy".into()),
        }))))
    );
}

#[test]
fn alter_database_roundtrips_all_actions() {
    for (sql, action) in [
        (
            "ALTER DATABASE a RENAME TO b",
            DatabaseAction::Rename("b".into()),
        ),
        (
            "ALTER DATABASE a OWNER TO bob",
            DatabaseAction::Owner(Principal::Role("bob".into())),
        ),
        (
            "ALTER DATABASE a SET TABLESPACE pg_default",
            DatabaseAction::SetTablespace("pg_default".into()),
        ),
        (
            "ALTER DATABASE a CONNECTION_LIMIT 123",
            DatabaseAction::ConnectionLimit(123),
        ),
        (
            "ALTER DATABASE a WITH CONNECTION LIMIT = -1",
            DatabaseAction::ConnectionLimit(-1),
        ),
    ] {
        let stmt = one(sql);
        let safety = StatementSafetySummary::inspect(&stmt);
        assert_eq!(safety.kind, Some(DdlKind::AlterDatabase));
        assert_eq!(safety.targets[0].object, Some("a"));
        assert_eq!(
            stmt,
            Statement::Ddl(Box::new(Ddl::AlterDatabase("a".into(), action)))
        );
    }
}

#[test]
fn drop_database_is_destructive_and_never_loses_force() {
    for (suffix, force) in [
        ("", false),
        (" (FORCE)", true),
        (" WITH (FORCE)", true),
        (" (FORCE, FORCE)", true),
    ] {
        let stmt = one(&format!(r#"DROP DATABASE IF EXISTS "Tenant A"{suffix}"#));
        let safety = StatementSafetySummary::inspect(&stmt);
        assert_eq!(safety.kind, Some(DdlKind::Drop(ObjectKind::Database)));
        assert_eq!(safety.targets[0].object, Some("Tenant A"));
        assert!(safety.destructive && !safety.concurrently);
        assert_eq!(
            stmt,
            Statement::Ddl(Box::new(Ddl::DropDatabase(Box::new(DropDatabase {
                if_exists: true,
                name: "Tenant A".into(),
                force,
            }))))
        );
    }
}

#[test]
fn malformed_and_unimplemented_options_are_not_ignored() {
    crate::reject(&[
        "CREATE OR REPLACE DATABASE tenant",
        "CREATE DATABASE IF NOT EXISTS tenant",
        "CREATE DATABASE public.tenant",
        "CREATE DATABASE tenant OWNER",
        "CREATE DATABASE tenant OWNER DEFAULT OWNER other",
        "CREATE DATABASE tenant TEMPLATE template1 TEMPLATE DEFAULT",
        "CREATE DATABASE tenant TEMPLATE template1 LOCALE_PROVIDER builtin",
        "CREATE DATABASE tenant OWNER CURRENT_ROLE",
        "DROP DATABASE tenant, other",
        "DROP DATABASE public.tenant",
        "DROP DATABASE tenant CASCADE",
        "DROP DATABASE tenant RESTRICT",
        "DROP DATABASE tenant WITH",
        "DROP DATABASE tenant (FORCE true)",
    ]);
}
