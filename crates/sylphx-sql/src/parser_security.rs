//! Role, privilege, row-policy, rule, routine and trigger productions.

use crate::{
    ast_ddl::*,
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn alter_group(&mut self) -> Result<Ddl> {
        let name = self.ident()?;
        if self.word("rename") {
            self.need(K::To)?;
            return Ok(Ddl::Role(Box::new(Role {
                alter: true,
                name,
                options: Vec::new(),
                rename_to: Some(self.ident()?),
            })));
        }
        let revoke = if self.kw(K::Add) {
            false
        } else if self.kw(K::Drop) {
            true
        } else {
            return Err(self.expected("ADD, DROP, or RENAME"));
        };
        self.need(K::User)?;
        let grantees = self.list(Self::principal)?;
        Ok(Ddl::Grant(Box::new(crate::ast_ddl::Grant {
            revoke,
            privileges: vec![name],
            column_privileges: Vec::new(),
            all: false,
            target: None,
            grantees,
            option: false,
            membership: Default::default(),
            cascade: None,
            alter_group: true,
        })))
    }

    pub(crate) fn role(&mut self, alter: bool) -> Result<Ddl> {
        let name = self.ident()?;
        if alter && self.word("rename") {
            self.need(K::To)?;
            return Ok(Ddl::Role(Box::new(Role {
                alter,
                name,
                options: Vec::new(),
                rename_to: Some(self.ident()?),
            })));
        }
        if alter {
            let db = if self.kw(K::In) {
                self.need_word("database")?;
                Some(self.ident()?)
            } else {
                None
            };
            let setting = if self.kw(K::Set) {
                Some(FunctionSettingChange::Set(
                    self.function_setting_after_set()?,
                ))
            } else if self.kw(K::Reset) {
                Some(self.function_reset_after_reset()?)
            } else if db.is_some() {
                return Err(self.expected("SET or RESET"));
            } else {
                None
            };
            if let Some(change) = setting {
                return Ok(Ddl::Role(Box::new(Role {
                    alter,
                    name,
                    options: vec![RoleOption::Setting(db, change)],
                    rename_to: None,
                })));
            }
        }
        let with = self.kw(K::With);
        let mut options = Vec::new();
        loop {
            let option = if self.word("password") {
                RoleOption::Password(if self.kw(K::Null) {
                    None
                } else {
                    Some(self.string()?)
                })
            } else if self.word("encrypted") {
                self.need_word("password")?;
                RoleOption::Password(Some(self.string()?))
            } else if self.word("valid") {
                self.need_word("until")?;
                RoleOption::ValidUntil(self.string()?)
            } else if self.word("connection") {
                self.need(K::Limit)?;
                let negative = self.eat(&T::Minus);
                if !negative {
                    self.eat(&T::Plus);
                }
                let T::IntLit(value) = self.peek() else {
                    return Err(self.expected("integer"));
                };
                let value = value.parse::<i32>().map_err(|_| self.expected("integer"))?;
                self.skip();
                RoleOption::ConnectionLimit(if negative { -value } else { value })
            } else if !alter && self.kw(K::In) {
                if !self.kw(K::Group) {
                    self.need(K::Role)?;
                }
                RoleOption::InRole(self.list(Self::principal)?)
            } else if !alter && (self.kw(K::Role) || self.kw(K::User)) {
                RoleOption::Members(self.list(Self::principal)?)
            } else if !alter && self.word("admin") {
                RoleOption::Admins(self.list(Self::principal)?)
            } else if self.word("sysid") {
                RoleOption::SysId(self.signed_i32()?)
            } else if let Some(flag) = self.words(&[
                ("login", "LOGIN"),
                ("nologin", "NOLOGIN"),
                ("superuser", "SUPERUSER"),
                ("nosuperuser", "NOSUPERUSER"),
                ("createdb", "CREATEDB"),
                ("nocreatedb", "NOCREATEDB"),
                ("createrole", "CREATEROLE"),
                ("nocreaterole", "NOCREATEROLE"),
                ("inherit", "INHERIT"),
                ("noinherit", "NOINHERIT"),
                ("replication", "REPLICATION"),
                ("noreplication", "NOREPLICATION"),
                ("bypassrls", "BYPASSRLS"),
                ("nobypassrls", "NOBYPASSRLS"),
            ]) {
                RoleOption::Flag(flag)
            } else {
                break;
            };
            options.push(option);
        }
        if (with || alter) && options.is_empty() {
            return Err(self.expected("role attribute"));
        }
        Ok(Ddl::Role(Box::new(Role {
            alter,
            name,
            options,
            rename_to: None,
        })))
    }
    /// CREATE USER is CREATE ROLE whose LOGIN default an explicit NOLOGIN overrides.
    pub(crate) fn user(&mut self) -> Result<Ddl> {
        let mut ddl = self.role(false)?;
        if let Ddl::Role(role) = &mut ddl
            && !role
                .options
                .iter()
                .any(|o| matches!(o, RoleOption::Flag("LOGIN" | "NOLOGIN")))
        {
            role.options.insert(0, RoleOption::Flag("LOGIN"));
        }
        Ok(ddl)
    }
    pub(crate) fn words(&mut self, words: &[(&str, &'static str)]) -> Option<&'static str> {
        words
            .iter()
            .find_map(|&(word, output)| self.word(word).then_some(output))
    }
    pub(crate) fn grant(&mut self, revoke: bool) -> Result<Ddl> {
        use K::*;
        use std::option::Option::{None, Some};
        let mut membership = MembershipOptions::default();
        let mut option = false;
        if revoke {
            option = self.kw(Grant);
            if !option && matches!(self.nth(1), T::Keyword(Option)) {
                membership.revoke = self.membership_option();
            }
            if option || membership.revoke.is_some() {
                self.need(Option)?;
                self.need(For)?;
            }
        }
        let mut all = self.kw(All);
        let words = if all {
            self.kw(Privileges);
            let columns = self.columns()?;
            if columns.is_empty() {
                vec![]
            } else {
                all = false;
                vec![("all".into(), false, columns)]
            }
        } else {
            self.list(|p| {
                let quoted = matches!(p.peek(), T::Ident { quoted: true, .. });
                Ok((p.label()?, quoted, p.columns()?))
            })?
        };
        let target = if !self.kw(On) {
            None
        } else if self.kw(All) {
            let bulk_kind = if self.word("tables") {
                0
            } else if self.word("sequences") {
                1
            } else if self.word("functions") {
                2
            } else if self.word("procedures") {
                3
            } else if self.word("routines") {
                4
            } else {
                return Err(self.expected("TABLES, SEQUENCES, FUNCTIONS, PROCEDURES, or ROUTINES"));
            };
            self.need(In)?;
            self.need(Schema)?;
            let schemas = self.list(Self::ident)?;
            Some(match bulk_kind {
                0 => GrantTarget::AllTables(schemas),
                1 => GrantTarget::AllSequences(schemas),
                2 => GrantTarget::AllFunctions(schemas),
                3 => GrantTarget::AllProcedures(schemas),
                _ => GrantTarget::AllRoutines(schemas),
            })
        } else {
            let kind = if self.kw(K::Type) {
                ObjectKind::Type
            } else if self.kw(K::Domain) {
                ObjectKind::Domain
            } else if self.word("language") {
                ObjectKind::Language
            } else if self.word("large") {
                self.need_word("object")?;
                ObjectKind::LargeObject
            } else if self.kw(K::Foreign) {
                if self.is_word("data") {
                    self.foreign_data_wrapper()?;
                    ObjectKind::ForeignDataWrapper
                } else {
                    self.need_word("server")?;
                    ObjectKind::ForeignServer
                }
            } else {
                self.object_kind().unwrap_or(ObjectKind::Table)
            };
            if !matches!(
                kind,
                ObjectKind::Table
                    | ObjectKind::Schema
                    | ObjectKind::Database
                    | ObjectKind::Tablespace
                    | ObjectKind::Function
                    | ObjectKind::Procedure
                    | ObjectKind::Sequence
                    | ObjectKind::Type
                    | ObjectKind::Domain
                    | ObjectKind::LargeObject
                    | ObjectKind::ForeignServer
                    | ObjectKind::ForeignDataWrapper
                    | ObjectKind::Language
            ) {
                return Err(self.expected(
                    "TABLE, SCHEMA, DATABASE, FUNCTION, TYPE or SEQUENCE privilege target",
                ));
            }
            Some(GrantTarget::Objects(kind, self.list(|p| p.object(kind))?))
        };
        if matches!(target, Some(GrantTarget::Objects(ObjectKind::Sequence, _)))
            && words.iter().any(|(name, quoted, _)| {
                *quoted || !matches!(name.as_str(), "usage" | "select" | "update")
            })
        {
            return Err(self.expected("USAGE, SELECT, UPDATE or ALL sequence privileges"));
        }
        if target.is_some()
            && words.iter().any(|(name, quoted, _)| {
                *quoted
                    || !matches!(
                        name.as_str(),
                        "all"
                            | "select"
                            | "insert"
                            | "update"
                            | "delete"
                            | "truncate"
                            | "references"
                            | "trigger"
                            | "maintain"
                            | "usage"
                            | "create"
                            | "connect"
                            | "temporary"
                            | "temp"
                            | "execute"
                    )
            })
        {
            return Err(self.expected("object privilege keyword"));
        }
        if words.iter().any(|(name, quoted, columns)| {
            !columns.is_empty()
                && (*quoted
                    || !matches!(
                        target,
                        Some(
                            GrantTarget::Objects(ObjectKind::Table, _)
                                | GrantTarget::AllTables(_)
                                | GrantTarget::AllSequences(_)
                        )
                    )
                    || !matches!(
                        name.as_str(),
                        "all" | "select" | "insert" | "update" | "references"
                    ))
        }) {
            return Err(self.expected("column privilege on TABLE"));
        }
        if target.is_none() && all {
            return Err(self.expected("ON after ALL PRIVILEGES"));
        }
        if (option && target.is_none()) || (membership.revoke.is_some() && target.is_some()) {
            return Err(self.expected("option matching privilege or membership"));
        }
        self.need(if revoke { From } else { To })?;
        let grantees = self.list(|p| {
            if target.is_some() {
                p.kw(Group);
            }
            p.principal()
        })?;
        if !revoke && self.kw(With) {
            if target.is_some() {
                self.need(Grant)?;
                self.need(Option)?;
                option = true;
            } else {
                membership.grant = self.list(|p| {
                    let key = p
                        .membership_option()
                        .ok_or_else(|| p.expected("ADMIN, INHERIT or SET"))?;
                    let value = if p.kw(True) || p.kw(Option) {
                        true
                    } else if p.kw(False) {
                        false
                    } else {
                        return Err(p.expected("TRUE, FALSE or OPTION"));
                    };
                    Ok((key, value))
                })?;
            }
        }
        if self.word("granted") {
            self.need(By)?;
            membership.grantor = Some(self.principal()?);
        }
        let cascade = if revoke { self.cascade() } else { None };
        let mut privileges = Vec::new();
        let mut column_privileges = Vec::new();
        for (name, _, columns) in words {
            if columns.is_empty() {
                privileges.push(name);
            } else {
                column_privileges.push(ColumnPrivilege {
                    privilege: name,
                    columns,
                });
            }
        }
        Ok(Ddl::Grant(Box::new(crate::ast_ddl::Grant {
            revoke,
            privileges,
            column_privileges,
            all,
            target,
            grantees,
            option,
            membership,
            cascade,
            alter_group: false,
        })))
    }
    pub(crate) fn alter_default_privileges(&mut self) -> Result<Ddl> {
        use K::*;
        use std::option::Option::None;
        let mut for_roles = Vec::new();
        let mut in_schemas = Vec::new();
        loop {
            if self.kw(For) {
                if !self.kw(Role) {
                    self.need(User)?;
                }
                for_roles.extend(self.list(Self::principal)?);
            } else if self.kw(In) {
                self.need(Schema)?;
                in_schemas.extend(self.list(Self::ident)?);
            } else {
                break;
            }
        }
        let revoke = if self.kw(Grant) {
            false
        } else {
            self.need(Revoke)?;
            true
        };
        let mut grant_option = false;
        if revoke && self.kw(Grant) {
            self.need(Option)?;
            self.need(For)?;
            grant_option = true;
        }
        let all = self.kw(All);
        let privileges = if all {
            self.kw(Privileges);
            Vec::new()
        } else {
            self.list(|p| {
                let quoted = matches!(p.peek(), T::Ident { quoted: true, .. });
                let name = p.label()?;
                if quoted
                    || !matches!(
                        name.as_str(),
                        "select"
                            | "insert"
                            | "update"
                            | "delete"
                            | "truncate"
                            | "references"
                            | "trigger"
                            | "maintain"
                            | "usage"
                            | "create"
                            | "execute"
                    )
                {
                    return Err(p.expected("default privilege keyword"));
                }
                Ok(name)
            })?
        };
        self.need(On)?;
        let object_kind = if self.word("tables") {
            ObjectKind::Table
        } else if self.word("sequences") {
            ObjectKind::Sequence
        } else if self.word("functions") || self.word("procedures") || self.word("routines") {
            ObjectKind::Function
        } else if self.word("types") {
            ObjectKind::Type
        } else if self.word("schemas") {
            ObjectKind::Schema
        } else if self.word("large") {
            self.need_word("objects")?;
            ObjectKind::LargeObject
        } else {
            return Err(
                self.expected("TABLES, SEQUENCES, FUNCTIONS, TYPES, SCHEMAS or LARGE OBJECTS")
            );
        };
        self.need(if revoke { From } else { To })?;
        let grantees = self.list(|p| {
            p.kw(Group);
            p.principal()
        })?;
        if !revoke && self.kw(With) {
            self.need(Grant)?;
            self.need(Option)?;
            grant_option = true;
        }
        let cascade = if revoke { self.cascade() } else { None };
        Ok(Ddl::AlterDefaultPrivileges(Box::new(DefaultPrivileges {
            for_roles,
            in_schemas,
            revoke,
            privileges,
            all,
            object_kind,
            grantees,
            grant_option,
            cascade,
        })))
    }
    fn membership_option(&mut self) -> Option<MembershipOption> {
        if self.word("admin") {
            Some(MembershipOption::Admin)
        } else if self.word("inherit") {
            Some(MembershipOption::Inherit)
        } else if self.kw(K::Set) {
            Some(MembershipOption::Set)
        } else {
            None
        }
    }
    pub(crate) fn principal(&mut self) -> Result<Principal> {
        if let Some(s) = self.words(&[
            ("public", "PUBLIC"),
            ("current_user", "CURRENT_USER"),
            ("current_role", "CURRENT_ROLE"),
            ("session_user", "SESSION_USER"),
        ]) {
            Ok(Principal::Special(s))
        } else {
            self.ident().map(Principal::Role)
        }
    }
    pub(crate) fn policy(&mut self) -> Result<Ddl> {
        let name = self.ident()?;
        self.need(K::On)?;
        let table = self.name()?;
        let permissive = if self.kw(K::As) {
            let pos = self.position();
            if self.word("permissive") {
                Some(true)
            } else if self.word("restrictive") {
                Some(false)
            } else {
                let bad = self.ident()?;
                return Err(sylphx_pg_error::PgError::error(
                    sylphx_pg_error::SqlState::SYNTAX_ERROR,
                    format!(r#"unrecognized row security option "{bad}""#),
                )
                .with_diagnostics(sylphx_pg_error::PgErrorDetail {
                    position: Some(pos),
                    hint: Some(
                        "Only PERMISSIVE or RESTRICTIVE policies are supported currently.".into(),
                    ),
                    ..Default::default()
                }));
            }
        } else {
            None
        };
        let command = if self.kw(K::For) {
            Some(
                self.words(&[
                    ("select", "SELECT"),
                    ("insert", "INSERT"),
                    ("update", "UPDATE"),
                    ("delete", "DELETE"),
                    ("all", "ALL"),
                ])
                .ok_or_else(|| self.expected("policy command"))?,
            )
        } else {
            None
        };
        let roles = if self.kw(K::To) {
            self.list(Self::principal)?
        } else {
            vec![]
        };
        let using = if self.kw(K::Using) {
            Some(self.parens(Self::expr)?)
        } else {
            None
        };
        let check = if self.kw(K::With) {
            self.need(K::Check)?;
            Some(self.parens(Self::expr)?)
        } else {
            None
        };
        Ok(Ddl::Policy(Box::new(Policy {
            name,
            table,
            permissive,
            command,
            roles,
            using,
            check,
        })))
    }
    pub(crate) fn alter_policy(&mut self) -> Result<Ddl> {
        let name = self.ident()?;
        self.need(K::On)?;
        let table = self.name()?;
        if self.kw(K::Rename) {
            self.need(K::To)?;
            return Ok(Ddl::AlterPolicy(Box::new(AlterPolicy {
                name,
                table,
                rename_to: Some(self.ident()?),
                roles: None,
                using: None,
                check: None,
            })));
        }
        let roles = if self.kw(K::To) {
            Some(self.list(Self::principal)?)
        } else {
            None
        };
        let using = if self.kw(K::Using) {
            Some(self.parens(Self::expr)?)
        } else {
            None
        };
        let check = if self.kw(K::With) {
            self.need(K::Check)?;
            Some(self.parens(Self::expr)?)
        } else {
            None
        };
        Ok(Ddl::AlterPolicy(Box::new(AlterPolicy {
            name,
            table,
            rename_to: None,
            roles,
            using,
            check,
        })))
    }
    pub(crate) fn rule(&mut self, replace: bool) -> Result<Ddl> {
        let name = self.ident()?;
        self.need(K::As)?;
        self.need(K::On)?;
        let event = self
            .words(&[
                ("select", "SELECT"),
                ("insert", "INSERT"),
                ("update", "UPDATE"),
                ("delete", "DELETE"),
            ])
            .ok_or_else(|| self.expected("rule event"))?;
        self.need(K::To)?;
        let table = self.name()?;
        let predicate = self.predicate(K::Where)?;
        self.need(K::Do)?;
        let instead = self.kw(K::Instead);
        if !instead {
            self.kw(K::Also);
        }
        let actions = if self.kw(K::Nothing) {
            vec![]
        } else if self.eat(&T::LParen) {
            let mut list = Vec::new();
            loop {
                while self.eat(&T::Semi) {}
                if self.eat(&T::RParen) {
                    break;
                }
                list.push(self.rule_action()?);
                if self.eat(&T::RParen) {
                    break;
                }
                self.require(&T::Semi, "';' between rule actions")?;
            }
            list
        } else {
            vec![self.rule_action()?]
        };
        Ok(Ddl::Rule(Box::new(Rule {
            replace,
            name,
            event,
            table,
            predicate,
            instead,
            actions,
        })))
    }

    fn rule_action(&mut self) -> Result<crate::Statement> {
        if !matches!(
            self.peek(),
            T::Keyword(
                K::Select | K::Values | K::Insert | K::Update | K::Delete | K::Notify | K::With,
            )
        ) {
            return Err(self.expected("rule action"));
        }
        self.statement()
    }
}

mod trigger;
