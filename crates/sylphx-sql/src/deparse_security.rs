//! SQL serialization for privilege and routine definitions.

use crate::{ast_ddl::*, deparse::Writer};

impl Writer<'_> {
    pub(crate) fn function_options(&mut self, options: &[FunctionOption]) {
        for option in options {
            match option {
                FunctionOption::Parallel(value) => {
                    self.push(" PARALLEL ");
                    self.push(value);
                }
                FunctionOption::Cost(value) => {
                    self.push(" COST ");
                    self.push(value);
                }
                FunctionOption::Rows(value) => {
                    self.push(" ROWS ");
                    self.push(value);
                }
                FunctionOption::Support(name) => {
                    self.push(" SUPPORT ");
                    self.name(name);
                }
            }
        }
    }
    fn function_setting(&mut self, setting: &FunctionSetting) {
        self.push(" SET ");
        match setting {
            FunctionSetting::Set(name, values) => {
                self.name(name);
                self.push(" TO ");
                self.list(values, Self::expr);
            }
            FunctionSetting::FromCurrent(name) => {
                self.name(name);
                self.push(" FROM CURRENT");
            }
        }
    }
    pub(crate) fn setting_change(&mut self, change: &FunctionSettingChange) {
        match change {
            FunctionSettingChange::Set(setting) => self.function_setting(setting),
            FunctionSettingChange::Reset(Some(name)) => {
                self.push(" RESET ");
                self.name(name);
            }
            FunctionSettingChange::Reset(None) => self.push(" RESET ALL"),
        }
    }
    pub(crate) fn role(&mut self, r: &Role) {
        self.push(if r.alter {
            "ALTER ROLE "
        } else {
            "CREATE ROLE "
        });
        self.ident(&r.name);
        if let Some(new_name) = &r.rename_to {
            self.push(" RENAME TO ");
            self.ident(new_name);
            return;
        }
        if let [RoleOption::Setting(db, change)] = r.options.as_slice() {
            if let Some(db) = db {
                self.push(" IN DATABASE ");
                self.ident(db);
            }
            self.setting_change(change);
            return;
        }
        if !r.options.is_empty() {
            self.push(" WITH");
        }
        for option in &r.options {
            self.push(" ");
            match option {
                RoleOption::Flag(flag) => self.push(flag),
                RoleOption::Password(p) => {
                    self.push("PASSWORD ");
                    if let Some(p) = p {
                        self.text(p);
                    } else {
                        self.push("NULL");
                    }
                }
                RoleOption::ValidUntil(ts) => {
                    self.push("VALID UNTIL ");
                    self.text(ts);
                }
                RoleOption::ConnectionLimit(n) => {
                    self.push("CONNECTION LIMIT ");
                    self.push(&n.to_string());
                }
                RoleOption::InRole(roles)
                | RoleOption::Members(roles)
                | RoleOption::Admins(roles) => {
                    self.push(match option {
                        RoleOption::InRole(_) => "IN ROLE ",
                        RoleOption::Members(_) => "ROLE ",
                        _ => "ADMIN ",
                    });
                    self.list(roles, Self::principal);
                }
                RoleOption::SysId(id) => {
                    self.push("SYSID ");
                    self.push(&id.to_string());
                }
                RoleOption::Setting(db, change) => {
                    if let Some(db) = db {
                        self.push("IN DATABASE ");
                        self.ident(db);
                        self.push(" ");
                    }
                    match change {
                        FunctionSettingChange::Set(FunctionSetting::Set(name, values)) => {
                            self.push("SET ");
                            self.name(name);
                            self.push(" TO ");
                            self.list(values, Self::expr);
                        }
                        FunctionSettingChange::Set(FunctionSetting::FromCurrent(name)) => {
                            self.push("SET ");
                            self.name(name);
                            self.push(" FROM CURRENT");
                        }
                        FunctionSettingChange::Reset(Some(name)) => {
                            self.push("RESET ");
                            self.name(name);
                        }
                        FunctionSettingChange::Reset(None) => {
                            self.push("RESET ALL");
                        }
                    }
                }
            }
        }
    }
    pub(crate) fn grant(&mut self, g: &Grant) {
        self.push(if g.revoke { "REVOKE " } else { "GRANT " });
        if g.revoke && g.option {
            self.push("GRANT OPTION FOR ");
        } else if let Some(option) = g.membership.revoke {
            self.push(membership_option(option));
            self.push(" OPTION FOR ");
        }
        if g.all {
            self.push("ALL PRIVILEGES");
        } else if g.target.is_some() {
            self.list(&g.privileges, |w, p| w.push(&p.to_ascii_uppercase()));
            for (i, p) in g.column_privileges.iter().enumerate() {
                if i > 0 || !g.privileges.is_empty() {
                    self.push(", ");
                }
                self.push(&p.privilege.to_ascii_uppercase());
                self.push(" (");
                self.list(&p.columns, |w, name| w.ident(name));
                self.push(")");
            }
        } else {
            self.list(&g.privileges, |w, p| w.ident(p));
        }
        match &g.target {
            Some(GrantTarget::Objects(kind, objects)) => {
                self.push(" ON ");
                self.push(kind.sql());
                self.push(" ");
                if *kind == ObjectKind::LargeObject {
                    self.list(objects, |w, o| {
                        if let [oid] = o.name.as_slice() {
                            w.push(oid);
                        }
                    });
                } else {
                    self.list(objects, Self::object);
                }
            }
            Some(GrantTarget::AllTables(schemas)) => self.grant_schema("TABLES", schemas),
            Some(GrantTarget::AllSequences(schemas)) => self.grant_schema("SEQUENCES", schemas),
            Some(GrantTarget::AllFunctions(schemas)) => self.grant_schema("FUNCTIONS", schemas),
            Some(GrantTarget::AllProcedures(schemas)) => self.grant_schema("PROCEDURES", schemas),
            Some(GrantTarget::AllRoutines(schemas)) => self.grant_schema("ROUTINES", schemas),
            None => {}
        }
        self.push(if g.revoke { " FROM " } else { " TO " });
        self.list(&g.grantees, Self::principal);
        if !g.revoke && g.option {
            self.push(" WITH GRANT OPTION");
        } else if !g.membership.grant.is_empty() {
            self.push(" WITH ");
            self.list(&g.membership.grant, |w, &(name, enabled)| {
                w.push(membership_option(name));
                w.push(if enabled { " TRUE" } else { " FALSE" });
            });
        }
        if let Some(grantor) = &g.membership.grantor {
            self.push(" GRANTED BY ");
            self.principal(grantor);
        }
        self.cascade(g.cascade);
    }
    pub(crate) fn default_privileges(&mut self, dp: &DefaultPrivileges) {
        self.push("ALTER DEFAULT PRIVILEGES ");
        if !dp.for_roles.is_empty() {
            self.push("FOR ROLE ");
            self.list(&dp.for_roles, Self::principal);
            self.push(" ");
        }
        if !dp.in_schemas.is_empty() {
            self.push("IN SCHEMA ");
            self.list(&dp.in_schemas, |w, s| w.ident(s));
            self.push(" ");
        }
        self.push(if dp.revoke { "REVOKE " } else { "GRANT " });
        if dp.revoke && dp.grant_option {
            self.push("GRANT OPTION FOR ");
        }
        if dp.all {
            self.push("ALL PRIVILEGES");
        } else {
            self.list(&dp.privileges, |w, p| w.push(&p.to_ascii_uppercase()));
        }
        self.push(" ON ");
        self.push(match dp.object_kind {
            ObjectKind::Table => "TABLES",
            ObjectKind::Sequence => "SEQUENCES",
            ObjectKind::Function => "FUNCTIONS",
            ObjectKind::Type => "TYPES",
            ObjectKind::Schema => "SCHEMAS",
            ObjectKind::LargeObject => "LARGE OBJECTS",
            _ => "TABLES",
        });
        self.push(if dp.revoke { " FROM " } else { " TO " });
        self.list(&dp.grantees, Self::principal);
        if !dp.revoke && dp.grant_option {
            self.push(" WITH GRANT OPTION");
        }
        self.cascade(dp.cascade);
    }
    fn grant_schema(&mut self, kind: &str, schemas: &[String]) {
        self.push(" ON ALL ");
        self.push(kind);
        self.push(" IN SCHEMA ");
        self.list(schemas, |w, schema| w.ident(schema));
    }
    pub(crate) fn principal(&mut self, p: &Principal) {
        match p {
            Principal::Role(name) => self.ident(name),
            Principal::Special(s) => self.push(s),
        }
    }
    pub(crate) fn policy(&mut self, p: &Policy) {
        self.push("CREATE POLICY ");
        self.ident(&p.name);
        self.push(" ON ");
        self.name(&p.table);
        if let Some(v) = p.permissive {
            self.push(if v {
                " AS PERMISSIVE"
            } else {
                " AS RESTRICTIVE"
            });
        }
        if let Some(command) = p.command {
            self.push(" FOR ");
            self.push(command);
        }
        if !p.roles.is_empty() {
            self.push(" TO ");
            self.list(&p.roles, Self::principal);
        }
        self.paren_predicate(" USING ", p.using.as_ref());
        self.paren_predicate(" WITH CHECK ", p.check.as_ref());
    }
    pub(crate) fn alter_policy(&mut self, p: &AlterPolicy) {
        self.push("ALTER POLICY ");
        self.ident(&p.name);
        self.push(" ON ");
        self.name(&p.table);
        if let Some(new_name) = &p.rename_to {
            self.push(" RENAME TO ");
            self.ident(new_name);
            return;
        }
        if let Some(roles) = &p.roles {
            self.push(" TO ");
            self.list(roles, Self::principal);
        }
        self.paren_predicate(" USING ", p.using.as_ref());
        self.paren_predicate(" WITH CHECK ", p.check.as_ref());
    }
    pub(crate) fn function(&mut self, f: &Function) {
        self.create_prefix(
            f.replace,
            if f.is_procedure {
                "PROCEDURE "
            } else {
                "FUNCTION "
            },
        );
        self.name(&f.name);
        self.push("(");
        self.list(&f.args, |w, arg| {
            if let Some(mode) = arg.mode {
                w.push(mode);
                w.push(" ");
            }
            if let Some(name) = &arg.name {
                w.ident(name);
                w.push(" ");
            }
            w.type_name(&arg.ty);
            w.predicate(" DEFAULT ", arg.default.as_ref());
        });
        self.push(")");
        if let Some((ty, set)) = &f.returns {
            self.push(if *set { " RETURNS SETOF " } else { " RETURNS " });
            self.type_name(ty);
        }
        if !f.table_returns.is_empty() {
            self.push(" RETURNS TABLE (");
            self.list(&f.table_returns, |w, (name, ty)| {
                w.ident(name);
                w.push(" ");
                w.type_name(ty);
            });
            self.push(")");
        }
        self.push(" LANGUAGE ");
        self.ident(&f.language);
        for attr in &f.attributes {
            self.push(" ");
            self.push(attr);
        }
        self.function_options(&f.options);
        for setting in &f.settings {
            self.function_setting(setting);
        }
        if !f.body.is_empty() {
            self.push(" AS ");
            self.list(&f.body, |w, s| w.text(s));
        }
        self.predicate(" RETURN ", f.sql_body.as_ref());
        if let Some(stmts) = &f.sql_atomic {
            self.push(" BEGIN ATOMIC");
            for stmt in stmts {
                self.push(" ");
                match stmt {
                    AtomicStatement::Statement(s) => self.statement(s),
                    AtomicStatement::Return(expr) => {
                        self.push("RETURN ");
                        self.expr(expr);
                    }
                }
                self.push(";");
            }
            self.push(" END");
        }
    }
    pub(crate) fn trigger(&mut self, t: &Trigger) {
        self.create_prefix(
            t.replace,
            if t.constraint {
                "CONSTRAINT TRIGGER "
            } else {
                "TRIGGER "
            },
        );
        self.ident(&t.name);
        self.push(" ");
        self.push(t.timing);
        self.push(" ");
        for (i, (event, columns)) in t.events.iter().enumerate() {
            if i > 0 {
                self.push(" OR ");
            }
            self.push(event);
            if !columns.is_empty() {
                self.push(" OF ");
                self.list(columns, |w, n| w.ident(n));
            }
        }
        self.push(" ON ");
        self.name(&t.table);
        if let Some(referenced) = &t.referenced_table {
            self.push(" FROM ");
            self.name(referenced);
        }
        match t.deferrable {
            Some(true) => self.push(" DEFERRABLE"),
            Some(false) => self.push(" NOT DEFERRABLE"),
            None => {}
        }
        match t.initially_deferred {
            Some(true) => self.push(" INITIALLY DEFERRED"),
            Some(false) => self.push(" INITIALLY IMMEDIATE"),
            None => {}
        }
        if t.referencing_old.is_some() || t.referencing_new.is_some() {
            self.push(" REFERENCING");
            if let Some(old) = &t.referencing_old {
                self.push(" OLD TABLE AS ");
                self.ident(old);
            }
            if let Some(new) = &t.referencing_new {
                self.push(" NEW TABLE AS ");
                self.ident(new);
            }
        }
        if let Some(row) = t.row {
            self.push(if row {
                " FOR EACH ROW"
            } else {
                " FOR EACH STATEMENT"
            });
        }
        self.paren_predicate(" WHEN ", t.when.as_ref());
        self.push(" EXECUTE FUNCTION ");
        self.name(&t.function);
        self.push("(");
        self.list(&t.args, |w, arg| w.text(arg));
        self.push(")");
    }
}

fn membership_option(option: MembershipOption) -> &'static str {
    match option {
        MembershipOption::Admin => "ADMIN",
        MembershipOption::Inherit => "INHERIT",
        MembershipOption::Set => "SET",
    }
}
