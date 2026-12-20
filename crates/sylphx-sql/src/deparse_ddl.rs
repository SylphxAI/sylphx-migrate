//! SQL serialization for catalog definitions.

mod alter;
mod range;

use crate::{ast::Ident, ast_ddl::*, deparse::Writer};

impl ObjectKind {
    /// Canonical PostgreSQL command spelling of the object class.
    pub fn sql(self) -> &'static str {
        match self {
            Self::Schema => "SCHEMA",
            Self::Type => "TYPE",
            Self::Domain => "DOMAIN",
            Self::Table => "TABLE",
            Self::Index => "INDEX",
            Self::Sequence => "SEQUENCE",
            Self::View => "VIEW",
            Self::MaterializedView => "MATERIALIZED VIEW",
            Self::Database => "DATABASE",
            Self::Tablespace => "TABLESPACE",
            Self::ForeignDataWrapper => "FOREIGN DATA WRAPPER",
            Self::ForeignTable => "FOREIGN TABLE",
            Self::ForeignServer => "SERVER",
            Self::Role => "ROLE",
            Self::Policy => "POLICY",
            Self::Rule => "RULE",
            Self::Function => "FUNCTION",
            Self::Procedure => "PROCEDURE",
            Self::Routine => "ROUTINE",
            Self::Aggregate => "AGGREGATE",
            Self::Operator => "OPERATOR",
            Self::Trigger => "TRIGGER",
            Self::Conversion => "CONVERSION",
            Self::Statistics => "STATISTICS",
            Self::LargeObject => "LARGE OBJECT",
            Self::Extension => "EXTENSION",
            Self::Language => "LANGUAGE",
            Self::AccessMethod => "ACCESS METHOD",
            Self::TextSearchParser => "TEXT SEARCH PARSER",
            Self::TextSearchDictionary => "TEXT SEARCH DICTIONARY",
            Self::TextSearchTemplate => "TEXT SEARCH TEMPLATE",
            Self::TextSearchConfiguration => "TEXT SEARCH CONFIGURATION",
        }
    }
}

impl Writer<'_> {
    fn alter_object_action(&mut self, action: &AlterObjectAction) {
        match action {
            AlterObjectAction::Rename(name) => {
                self.push("RENAME TO ");
                self.ident(name);
            }
            AlterObjectAction::Owner(owner) => {
                self.push("OWNER TO ");
                self.principal(owner);
            }
            AlterObjectAction::Schema(schema) => {
                self.push("SET SCHEMA ");
                self.ident(schema);
            }
        }
    }

    pub(crate) fn ddl(&mut self, d: &Ddl) {
        match d {
            Ddl::SecurityLabel(spec) => {
                use crate::ast_ddl::SecurityLabelTarget;
                self.push("SECURITY LABEL");
                if let Some(provider) = &spec.provider {
                    self.push(" FOR ");
                    self.text(provider);
                }
                match &spec.target {
                    SecurityLabelTarget::Table(name) => {
                        self.push(" ON TABLE ");
                        self.name(name);
                    }
                    SecurityLabelTarget::Role(name) => {
                        self.push(" ON ROLE ");
                        self.ident(name);
                    }
                }
                self.push(" IS ");
                if let Some(label) = &spec.label {
                    self.text(label);
                } else {
                    self.push("NULL");
                }
            }
            Ddl::Comment(c) => {
                self.push("COMMENT ON ");
                self.push(c.kind.sql());
                self.push(" ");
                if let Some(ty) = &c.ty {
                    self.type_name(ty);
                } else if matches!(
                    c.kind,
                    crate::ast_comment::CommentKind::Object(ObjectKind::LargeObject)
                ) && let [oid] = c.object.name.as_slice()
                {
                    self.push(oid);
                } else {
                    self.object(&c.object);
                }
                if let Some(on) = &c.on {
                    if c.kind == crate::ast_comment::CommentKind::DomainConstraint {
                        self.push(" ON DOMAIN ");
                    } else {
                        self.push(" ON ");
                    }
                    self.name(on);
                }
                self.push(" IS ");
                if let Some(text) = &c.text {
                    self.text(text);
                } else {
                    self.push("NULL");
                }
            }
            Ddl::CreateDatabase(spec) => {
                self.push("CREATE DATABASE ");
                self.ident(&spec.name);
                if let Some(owner) = &spec.owner {
                    self.push(" OWNER = ");
                    self.ident(owner);
                }
                if let Some(template) = &spec.template {
                    self.push(" TEMPLATE = ");
                    self.ident(template);
                }
                if let Some(encoding) = &spec.encoding {
                    self.push(" ENCODING = ");
                    self.text(encoding);
                }
                if let Some(lc_collate) = &spec.lc_collate {
                    self.push(" LC_COLLATE = ");
                    self.text(lc_collate);
                }
                if let Some(lc_ctype) = &spec.lc_ctype {
                    self.push(" LC_CTYPE = ");
                    self.text(lc_ctype);
                }
                if let Some(tablespace) = &spec.tablespace {
                    self.push(" TABLESPACE = ");
                    self.ident(tablespace);
                }
                if let Some(limit) = spec.connection_limit {
                    self.push(&format!(" CONNECTION LIMIT = {limit}"));
                }
                if let Some(strategy) = &spec.strategy {
                    self.push(" STRATEGY = ");
                    self.ident(strategy);
                }
            }
            Ddl::DropDatabase(spec) => {
                self.push("DROP DATABASE ");
                self.if_exists(spec.if_exists);
                self.ident(&spec.name);
                if spec.force {
                    self.push(" WITH (FORCE)");
                }
            }
            Ddl::CreatePublication(name, scope, options) => {
                self.push("CREATE PUBLICATION ");
                self.ident(name);
                if !matches!(
                    scope,
                    PublicationScope::Empty | PublicationScope::Invalid(_)
                ) {
                    self.push(" FOR ");
                    self.publication_scope(scope);
                }
                self.reloptions(options);
            }
            Ddl::AlterPublication(spec) => {
                use crate::ast_ddl::AlterPublicationAction as A;
                self.push("ALTER PUBLICATION ");
                self.ident(&spec.name);
                match &spec.action {
                    A::SetOptions(options) => {
                        self.push(" SET ");
                        self.reloption_list(options);
                    }
                    A::Add(scope) => {
                        self.push(" ADD ");
                        if let PublicationScope::Objects { schemas, tables } = scope {
                            self.pub_objects(schemas, tables);
                        }
                    }
                    A::Set(scope) => {
                        self.push(" SET ");
                        self.publication_scope(scope);
                    }
                    A::Drop(scope) => {
                        self.push(" DROP ");
                        if let PublicationScope::Objects { schemas, tables } = scope {
                            self.pub_objects(schemas, tables);
                        }
                    }
                    A::Owner(owner) => {
                        self.push(" OWNER TO ");
                        self.principal(owner);
                    }
                    A::Rename(new_name) => {
                        self.push(" RENAME TO ");
                        self.ident(new_name);
                    }
                    A::Reset => {
                        self.push(" RESET");
                    }
                }
            }
            Ddl::DropPublication(guard, names, cascade) => {
                self.push("DROP PUBLICATION ");
                self.if_exists(*guard);
                self.list(names, |w, name| w.ident(name));
                self.cascade(*cascade);
            }
            Ddl::Schema(spec) => {
                self.push("CREATE SCHEMA ");
                self.if_absent(spec.if_not_exists);
                if let Some(name) = &spec.name {
                    self.ident(name);
                    if spec.owner.is_some() {
                        self.push(" ");
                    }
                }
                if let Some(owner) = &spec.owner {
                    self.push("AUTHORIZATION ");
                    self.principal(owner);
                }
                for element in &spec.elements {
                    self.push(" ");
                    self.ddl(&element.ddl);
                }
            }
            Ddl::CreateCollation(name, guard, options) => {
                self.push("CREATE COLLATION ");
                self.if_absent(*guard);
                self.name(name);
                self.push(" (");
                self.list(options, |w, (key, value)| {
                    w.ident(key);
                    w.push(" = ");
                    w.text(value);
                });
                self.push(")");
            }
            Ddl::DropCollation(names, guard, cascade) => {
                self.push("DROP COLLATION ");
                self.if_exists(*guard);
                self.list(names, |w, name| w.name(name));
                self.cascade(*cascade);
            }
            Ddl::CreateDomain(name, base, collation, constraints) => {
                self.push("CREATE DOMAIN ");
                self.name(name);
                self.push(" AS ");
                self.type_name(base);
                if let Some(coll) = collation {
                    self.push(" COLLATE ");
                    self.name(coll);
                }
                for constraint in constraints {
                    self.push(" ");
                    self.constraint(constraint);
                }
            }
            Ddl::AlterDomain(name, action) => {
                self.push("ALTER DOMAIN ");
                self.name(name);
                match action.as_ref() {
                    DomainAction::AddCheck(label, expr, not_valid) => {
                        self.push(" ADD ");
                        if let Some(label) = label {
                            self.push("CONSTRAINT ");
                            self.ident(label);
                            self.push(" ");
                        }
                        self.push("CHECK (");
                        self.expr(expr);
                        self.push(")");
                        if *not_valid {
                            self.push(" NOT VALID");
                        }
                    }
                    DomainAction::AddNotNull(label) => {
                        self.push(" ADD ");
                        if let Some(label) = label {
                            self.push("CONSTRAINT ");
                            self.ident(label);
                            self.push(" ");
                        }
                        self.push("NOT NULL");
                    }
                    DomainAction::SetNotNull => self.push(" SET NOT NULL"),
                    DomainAction::DropNotNull => self.push(" DROP NOT NULL"),
                    DomainAction::SetDefault(expr) => {
                        self.push(" SET DEFAULT (");
                        self.expr(expr);
                        self.push(")");
                    }
                    DomainAction::DropDefault => self.push(" DROP DEFAULT"),
                    DomainAction::DropConstraint {
                        name,
                        if_exists,
                        cascade,
                    } => {
                        self.push(" DROP CONSTRAINT ");
                        self.if_exists(*if_exists);
                        self.ident(name);
                        self.cascade(*cascade);
                    }
                    DomainAction::Validate(label) => {
                        self.push(" VALIDATE CONSTRAINT ");
                        self.ident(label);
                    }
                    DomainAction::Owner(owner) => {
                        self.push(" OWNER TO ");
                        self.principal(owner);
                    }
                    DomainAction::Rename(new) => {
                        self.push(" RENAME TO ");
                        self.ident(new);
                    }
                    DomainAction::RenameConstraint(old, new) => {
                        self.push(" RENAME CONSTRAINT ");
                        self.ident(old);
                        self.push(" TO ");
                        self.ident(new);
                    }
                    DomainAction::Schema(schema) => {
                        self.push(" SET SCHEMA ");
                        self.ident(schema);
                    }
                }
            }
            Ddl::CreateOperator(spec) => {
                self.push("CREATE OPERATOR ");
                self.operator_name(&spec.name);
                self.push(" (FUNCTION = ");
                self.name(&spec.function);
                if let Some(left) = &spec.args.0 {
                    self.push(", LEFTARG = ");
                    self.type_name(left);
                }
                if let Some(right) = &spec.args.1 {
                    self.push(", RIGHTARG = ");
                    self.type_name(right);
                }
                for (clause, reference) in [
                    (", COMMUTATOR = ", &spec.commutator),
                    (", NEGATOR = ", &spec.negator),
                ] {
                    if let Some(reference) = reference {
                        self.push(clause);
                        self.operator_name(reference);
                    }
                }
                if spec.hashes {
                    self.push(", HASHES");
                }
                if spec.merges {
                    self.push(", MERGES");
                }
                if let Some(restrict) = &spec.restrict {
                    self.push(", RESTRICT = ");
                    self.name(restrict);
                }
                if let Some(join) = &spec.join {
                    self.push(", JOIN = ");
                    self.name(join);
                }
                self.push(")");
            }
            Ddl::AlterOperator(spec) => {
                self.push("ALTER OPERATOR ");
                self.operator_name(&spec.name);
                self.push(" (");
                if let Some(left) = &spec.args.0 {
                    self.type_name(left);
                } else {
                    self.push("NONE");
                }
                self.push(", ");
                self.type_name(&spec.args.1);
                self.push(") SET (");
                self.list(&spec.options, |w, (attr, value)| {
                    w.ident(attr);
                    w.push(" = ");
                    match value {
                        AlterOperatorValue::None => w.push("NONE"),
                        AlterOperatorValue::Bool(b) => w.push(if *b { "true" } else { "false" }),
                        AlterOperatorValue::Name(name) => w.name(name),
                        AlterOperatorValue::Operator(op) => w.operator_name(op),
                    }
                });
                self.push(")");
            }
            Ddl::CreateOperatorClass(spec) => {
                self.push("CREATE OPERATOR CLASS ");
                self.name(&spec.name);
                if spec.default {
                    self.push(" DEFAULT");
                }
                self.push(" FOR TYPE ");
                self.type_name(&spec.input);
                self.push(" USING ");
                self.ident(&spec.method);
                if let Some(family) = &spec.family {
                    self.push(" FAMILY ");
                    self.name(family);
                }
                self.push(" AS ");
                self.list(&spec.entries, |w, entry| match entry {
                    OperatorClassEntry::Operator(n, operator, args) => {
                        w.push(&format!("OPERATOR {n} "));
                        w.operator_name(operator);
                        if let Some((left, right)) = args {
                            w.push(" (");
                            w.type_name(left);
                            w.push(", ");
                            w.type_name(right);
                            w.push(")");
                        }
                    }
                    OperatorClassEntry::Function(n, object) => {
                        w.push(&format!("FUNCTION {n} "));
                        w.object(object);
                    }
                    OperatorClassEntry::Storage(ty) => {
                        w.push("STORAGE ");
                        w.type_name(ty);
                    }
                });
            }
            Ddl::AlterOperatorMeta { name, args, action } => {
                self.push("ALTER OPERATOR ");
                self.operator_name(name);
                self.push(" (");
                match &args.0 {
                    Some(left) => self.type_name(left),
                    None => self.push("NONE"),
                }
                self.push(", ");
                self.type_name(&args.1);
                self.push(") ");
                self.alter_object_action(action);
            }
            Ddl::CreateOperatorFamily { name, method } => {
                self.push("CREATE OPERATOR FAMILY ");
                self.name(name);
                self.push(" USING ");
                self.ident(method);
            }
            Ddl::AlterOperatorClass {
                name,
                method,
                action,
            } => {
                self.push("ALTER OPERATOR CLASS ");
                self.name(name);
                self.push(" USING ");
                self.ident(method);
                self.push(" ");
                self.alter_object_action(action);
            }
            Ddl::AlterOperatorFamily {
                name,
                method,
                action,
            } => {
                self.push("ALTER OPERATOR FAMILY ");
                self.name(name);
                self.push(" USING ");
                self.ident(method);
                match action {
                    AlterOpFamilyAction::Add(entries) => {
                        self.push(" ADD ");
                        self.list(entries, |w, entry| match entry {
                            OpFamilyAddEntry::Operator {
                                strategy,
                                operator,
                                args,
                                order_by,
                            } => {
                                w.push(&format!("OPERATOR {strategy} "));
                                w.operator_name(operator);
                                if let Some((left, right)) = args {
                                    w.push(" (");
                                    w.type_name(left);
                                    w.push(", ");
                                    w.type_name(right);
                                    w.push(")");
                                }
                                if let Some(fam) = order_by {
                                    w.push(" FOR ORDER BY ");
                                    w.name(fam);
                                }
                            }
                            OpFamilyAddEntry::Function {
                                strategy,
                                types,
                                function,
                            } => {
                                w.push(&format!("FUNCTION {strategy} "));
                                if let Some(tys) = types {
                                    w.push("(");
                                    w.list(tys, Writer::type_name);
                                    w.push(") ");
                                }
                                w.object(function);
                            }
                            OpFamilyAddEntry::Storage(ty) => {
                                w.push("STORAGE ");
                                w.type_name(ty);
                            }
                        });
                    }
                    AlterOpFamilyAction::Drop(entries) => {
                        self.push(" DROP ");
                        self.list(entries, |w, entry| match entry {
                            OpFamilyDropEntry::Operator(strategy, tys) => {
                                w.push(&format!("OPERATOR {strategy} ("));
                                w.list(tys, Writer::type_name);
                                w.push(")");
                            }
                            OpFamilyDropEntry::Function(strategy, tys) => {
                                w.push(&format!("FUNCTION {strategy} ("));
                                w.list(tys, Writer::type_name);
                                w.push(")");
                            }
                        });
                    }
                    AlterOpFamilyAction::Meta(act) => {
                        self.push(" ");
                        self.alter_object_action(act);
                    }
                }
            }
            Ddl::CreateLanguage {
                replace,
                trusted,
                name,
                handler,
            } => {
                self.push(if *replace {
                    "CREATE OR REPLACE "
                } else {
                    "CREATE "
                });
                if *trusted {
                    self.push("TRUSTED ");
                }
                self.push("LANGUAGE ");
                self.ident(name);
                if let Some(h) = handler {
                    self.push(" HANDLER ");
                    self.name(h);
                }
            }
            Ddl::AlterGeneric { kind, name, action } => {
                self.push("ALTER ");
                self.push(kind.sql());
                self.push(" ");
                self.name(name);
                self.push(" ");
                self.alter_object_action(action);
            }
            Ddl::DropOperatorClass(guard, name, method, cascade) => {
                self.push("DROP OPERATOR CLASS ");
                if *guard {
                    self.push("IF EXISTS ");
                }
                self.name(name);
                self.push(" USING ");
                self.ident(method);
                self.cascade(*cascade);
            }
            Ddl::DropOperatorFamily(guard, name, method, cascade) => {
                self.push("DROP OPERATOR FAMILY ");
                if *guard {
                    self.push("IF EXISTS ");
                }
                self.name(name);
                self.push(" USING ");
                self.ident(method);
                self.cascade(*cascade);
            }
            Ddl::CreateAggregate(spec) => {
                self.push(if spec.replace {
                    "CREATE OR REPLACE AGGREGATE "
                } else {
                    "CREATE AGGREGATE "
                });
                self.name(&spec.name);
                if let Some(args) = &spec.args {
                    self.push(" (");
                    if args.is_empty() {
                        self.push("*");
                    } else {
                        self.list(args, Writer::type_name);
                    }
                    self.push(")");
                }
                self.push(" (");
                self.list(&spec.options, |w, (k, v)| {
                    w.ident(k);
                    if !v.is_empty() {
                        w.push(" = ");
                        w.text(v);
                    }
                });
                self.push(")");
            }
            Ddl::AlterAggregate(spec) => {
                self.push("ALTER AGGREGATE ");
                self.name(&spec.name);
                self.push(" (");
                if spec.args.is_empty() {
                    self.push("*");
                } else {
                    self.list(&spec.args, Writer::type_name);
                }
                self.push(") ");
                self.alter_object_action(&spec.action);
            }
            Ddl::CreateConversion {
                default,
                name,
                source,
                dest,
                function,
            } => {
                self.push(if *default {
                    "CREATE DEFAULT CONVERSION "
                } else {
                    "CREATE CONVERSION "
                });
                self.name(name);
                self.push(" FOR ");
                self.text(source);
                self.push(" TO ");
                self.text(dest);
                self.push(" FROM ");
                self.name(function);
            }
            Ddl::CreateTextSearch {
                kind,
                name,
                options,
            } => {
                self.push("CREATE ");
                self.push(kind.sql());
                self.push(" ");
                self.name(name);
                self.push(" (");
                self.list(options, |w, opt| {
                    w.ident(&opt.name);
                    if let Some(v) = &opt.value {
                        w.push(" = ");
                        if opt.numeric {
                            w.push(v);
                        } else {
                            w.text(v);
                        }
                    }
                });
                self.push(")");
            }
            Ddl::AlterTextSearchDictionary { name, options } => {
                self.push("ALTER TEXT SEARCH DICTIONARY ");
                self.name(name);
                self.push(" (");
                self.list(options, |w, opt| {
                    w.ident(&opt.name);
                    if let Some(v) = &opt.value {
                        w.push(" = ");
                        if opt.numeric {
                            w.push(v);
                        } else {
                            w.text(v);
                        }
                    }
                });
                self.push(")");
            }
            Ddl::AlterTextSearchConfiguration { name, action } => {
                self.push("ALTER TEXT SEARCH CONFIGURATION ");
                self.name(name);
                match action {
                    AlterTsConfigAction::AddMapping { tokens, dicts } => {
                        self.push(" ADD MAPPING FOR ");
                        self.list(tokens, |w, t| w.ident(t));
                        self.push(" WITH ");
                        self.list(dicts, |w, d| w.name(d));
                    }
                    AlterTsConfigAction::AlterMapping { tokens, dicts } => {
                        self.push(" ALTER MAPPING");
                        if !tokens.is_empty() {
                            self.push(" FOR ");
                            self.list(tokens, |w, t| w.ident(t));
                        }
                        self.push(" WITH ");
                        self.list(dicts, |w, d| w.name(d));
                    }
                    AlterTsConfigAction::ReplaceMapping { tokens, old, new } => {
                        self.push(" ALTER MAPPING");
                        if !tokens.is_empty() {
                            self.push(" FOR ");
                            self.list(tokens, |w, t| w.ident(t));
                        }
                        self.push(" REPLACE ");
                        self.name(old);
                        self.push(" WITH ");
                        self.name(new);
                    }
                    AlterTsConfigAction::DropMapping { if_exists, tokens } => {
                        self.push(" DROP MAPPING ");
                        if *if_exists {
                            self.push("IF EXISTS ");
                        }
                        self.push("FOR ");
                        self.list(tokens, |w, t| w.ident(t));
                    }
                }
            }
            Ddl::DropOperator(spec) => {
                self.push("DROP OPERATOR ");
                if spec.if_exists {
                    self.push("IF EXISTS ");
                }
                self.list(&spec.objects, |w, (op, (left, right))| {
                    w.operator_name(op);
                    w.push(" (");
                    if let Some(left) = left {
                        w.type_name(left);
                    } else {
                        w.push("NONE");
                    }
                    w.push(", ");
                    w.type_name(right);
                    w.push(")");
                });
                self.cascade(spec.cascade);
            }
            Ddl::CreateBinaryCast(pair, context) => {
                self.push("CREATE CAST (");
                self.type_name(&pair.0);
                self.push(" AS ");
                self.type_name(&pair.1);
                self.push(") WITHOUT FUNCTION");
                match context {
                    crate::ast_ddl::CastContext::Explicit => {}
                    crate::ast_ddl::CastContext::Assignment => self.push(" AS ASSIGNMENT"),
                    crate::ast_ddl::CastContext::Implicit => self.push(" AS IMPLICIT"),
                }
            }
            Ddl::CreateInoutCast(pair, context) => {
                self.push("CREATE CAST (");
                self.type_name(&pair.0);
                self.push(" AS ");
                self.type_name(&pair.1);
                self.push(") WITH INOUT");
                match context {
                    crate::ast_ddl::CastContext::Explicit => {}
                    crate::ast_ddl::CastContext::Assignment => self.push(" AS ASSIGNMENT"),
                    crate::ast_ddl::CastContext::Implicit => self.push(" AS IMPLICIT"),
                }
            }
            Ddl::CreateFunctionCast(pair, routine, context) => {
                self.push("CREATE CAST (");
                self.type_name(&pair.0);
                self.push(" AS ");
                self.type_name(&pair.1);
                self.push(") WITH FUNCTION ");
                self.object(routine);
                match context {
                    crate::ast_ddl::CastContext::Explicit => {}
                    crate::ast_ddl::CastContext::Assignment => self.push(" AS ASSIGNMENT"),
                    crate::ast_ddl::CastContext::Implicit => self.push(" AS IMPLICIT"),
                }
            }
            Ddl::DropCast(pair, guard) => {
                self.push("DROP CAST ");
                if *guard {
                    self.push("IF EXISTS ");
                }
                self.push("(");
                self.type_name(&pair.0);
                self.push(" AS ");
                self.type_name(&pair.1);
                self.push(")");
            }
            Ddl::CreateShellType(name) => {
                self.push("CREATE TYPE ");
                self.name(name);
            }
            Ddl::DefineBaseType(name, options) => {
                self.push("CREATE TYPE ");
                self.name(name);
                self.push(" (");
                self.list(options, |w, (key, value)| {
                    w.ident(key);
                    w.push(" = ");
                    base_type_option_value(w, key, value);
                });
                self.push(")");
            }
            Ddl::CreateComposite(name, columns) => {
                self.push("CREATE TYPE ");
                self.name(name);
                self.push(" AS (");
                self.list(columns, Self::column);
                self.push(")");
            }
            Ddl::AlterComposite(name, actions) => {
                self.push("ALTER TYPE ");
                self.name(name);
                for (i, action) in actions.iter().enumerate() {
                    if i > 0 {
                        self.push(",");
                    }
                    match action {
                        CompositeAction::Add(column, cascade) => {
                            self.push(" ADD ATTRIBUTE ");
                            self.column(column);
                            if *cascade {
                                self.push(" CASCADE");
                            }
                        }
                        CompositeAction::Drop {
                            name: label,
                            if_exists,
                            cascade,
                        } => {
                            self.push(" DROP ATTRIBUTE ");
                            if *if_exists {
                                self.push("IF EXISTS ");
                            }
                            self.ident(label);
                            if *cascade {
                                self.push(" CASCADE");
                            }
                        }
                        CompositeAction::Type {
                            name: label,
                            ty,
                            cascade,
                        } => {
                            self.push(" ALTER ATTRIBUTE ");
                            self.ident(label);
                            self.push(" TYPE ");
                            self.type_name(ty);
                            if *cascade {
                                self.push(" CASCADE");
                            }
                        }
                        CompositeAction::Rename { old, new, cascade } => {
                            self.push(" RENAME ATTRIBUTE ");
                            self.ident(old);
                            self.push(" TO ");
                            self.ident(new);
                            if *cascade {
                                self.push(" CASCADE");
                            }
                        }
                    }
                }
            }
            Ddl::CreateRange(range) => self.create_range(range),
            Ddl::CreateEnum(name, labels) => {
                self.push("CREATE TYPE ");
                self.name(name);
                self.push(" AS ENUM (");
                self.list(labels, |w, label| w.text(label));
                self.push(")");
            }
            Ddl::RenameType(name, new) => {
                self.push("ALTER TYPE ");
                self.name(name);
                self.push(" RENAME TO ");
                self.ident(new);
            }
            Ddl::AlterTypeOwner(name, owner) => {
                self.push("ALTER TYPE ");
                self.name(name);
                self.push(" OWNER TO ");
                self.principal(owner);
            }
            Ddl::AlterTypeSet(name, options) => {
                self.push("ALTER TYPE ");
                self.name(name);
                self.push(" SET (");
                self.list(options, |w, (key, value)| {
                    w.ident(key);
                    w.push(" = ");
                    base_type_option_value(w, key, value);
                });
                self.push(")");
            }
            Ddl::AlterTypeSchema(name, schema) => {
                self.push("ALTER TYPE ");
                self.name(name);
                self.push(" SET SCHEMA ");
                self.ident(schema);
            }
            Ddl::AlterViewOwner {
                materialized,
                if_exists,
                name,
                owner,
            } => {
                self.push(if *materialized {
                    "ALTER MATERIALIZED VIEW "
                } else {
                    "ALTER VIEW "
                });
                self.if_exists(*if_exists);
                self.name(name);
                self.push(" OWNER TO ");
                self.principal(owner);
            }
            Ddl::AlterViewOptions {
                if_exists,
                name,
                set,
                reset,
            } => {
                self.push("ALTER VIEW ");
                self.if_exists(*if_exists);
                self.name(name);
                if !set.is_empty() {
                    self.push(" SET ");
                    self.reloption_list(set);
                } else {
                    self.push(" RESET (");
                    self.list(reset, |w, opt| w.name(opt));
                    self.push(")");
                }
            }
            Ddl::AlterViewColumnDefault {
                if_exists,
                name,
                column,
                default,
            } => {
                self.push("ALTER VIEW ");
                self.if_exists(*if_exists);
                self.name(name);
                self.push(" ALTER COLUMN ");
                self.ident(column);
                if let Some(expr) = default {
                    self.push(" SET DEFAULT ");
                    self.expr(expr);
                } else {
                    self.push(" DROP DEFAULT");
                }
            }
            Ddl::AlterViewRenameColumn {
                if_exists,
                name,
                from,
                to,
            } => {
                self.push("ALTER VIEW ");
                self.if_exists(*if_exists);
                self.name(name);
                self.push(" RENAME COLUMN ");
                self.ident(from);
                self.push(" TO ");
                self.ident(to);
            }
            Ddl::AlterLargeObjectOwner { oid, owner } => {
                self.push("ALTER LARGE OBJECT ");
                self.push(oid);
                self.push(" OWNER TO ");
                self.principal(owner);
            }
            Ddl::RenameEnumValue(name, old, new) => {
                self.push("ALTER TYPE ");
                self.name(name);
                self.push(" RENAME VALUE ");
                self.text(old);
                self.push(" TO ");
                self.text(new);
            }
            Ddl::AddEnumValue(name, guard, label, neighbor) => {
                self.push("ALTER TYPE ");
                self.name(name);
                self.push(" ADD VALUE ");
                self.if_absent(*guard);
                self.text(label);
                if let Some((after, neighbor)) = neighbor {
                    self.push(if *after { " AFTER " } else { " BEFORE " });
                    self.text(neighbor);
                }
            }
            Ddl::Table(t) => self.create_table(t),
            Ddl::AlterTable(t) => {
                self.push(if t.materialized {
                    "ALTER MATERIALIZED VIEW "
                } else if t.foreign {
                    "ALTER FOREIGN TABLE "
                } else {
                    "ALTER TABLE "
                });
                self.if_exists(t.if_exists);
                if t.only {
                    self.push("ONLY ");
                }
                self.name(&t.name);
                self.push(" ");
                self.list(&t.actions, Self::alter_action);
            }
            Ddl::CreateSequence(s) => {
                self.push(if s.temporary {
                    "CREATE TEMPORARY SEQUENCE "
                } else if s.unlogged {
                    "CREATE UNLOGGED SEQUENCE "
                } else {
                    "CREATE SEQUENCE "
                });
                self.if_absent(s.if_not_exists);
                self.name(&s.name);
                self.sequence_options(&s.options);
            }
            Ddl::AlterSequence(s) => {
                self.push("ALTER SEQUENCE ");
                self.if_exists(s.if_exists);
                self.name(&s.name);
                if let Some(logged) = s.logged {
                    self.push(if logged {
                        " SET LOGGED"
                    } else {
                        " SET UNLOGGED"
                    });
                } else if let Some(owner) = &s.owner {
                    self.push(" OWNER TO ");
                    self.principal(owner);
                } else if let Some(schema) = &s.schema {
                    self.push(" SET SCHEMA ");
                    self.ident(schema);
                }
                self.sequence_options(&s.options);
            }
            Ddl::Index(i) => self.create_index(i),
            Ddl::Cluster(table, index) => {
                self.push("CLUSTER");
                if let Some(table) = table {
                    self.push(" ");
                    self.name(table);
                    if let Some(index) = index {
                        self.push(" USING ");
                        self.ident(index);
                    }
                }
            }
            Ddl::Repack(repack) => {
                self.push("REPACK");
                if !repack.options.is_empty() {
                    self.push(" (");
                    self.list(&repack.options, |w, opt| {
                        w.push(&opt.name.to_ascii_uppercase());
                        if let Some(val) = &opt.value {
                            w.push(" ");
                            w.expr(val);
                        }
                    });
                    self.push(")");
                }
                if let Some(table) = &repack.table {
                    self.push(" ");
                    self.name(table);
                    self.columns(&repack.columns);
                }
                if let Some(using_index) = &repack.using_index {
                    self.push(" USING INDEX");
                    if let Some(idx) = using_index {
                        self.push(" ");
                        self.ident(idx);
                    }
                }
            }
            Ddl::AttachIndexPartition(parent, child) => {
                self.push("ALTER INDEX ");
                self.name(parent);
                self.push(" ATTACH PARTITION ");
                self.name(child);
            }
            Ddl::IndexStatistics(name, column, target, _) => {
                self.push("ALTER INDEX ");
                self.name(name);
                self.push(&format!(" ALTER COLUMN {column} SET STATISTICS {target}"));
            }
            Ddl::RenameIndex(name, new, guard) => {
                self.push("ALTER INDEX ");
                self.if_exists(*guard);
                self.name(name);
                self.push(" RENAME TO ");
                self.ident(new);
            }
            Ddl::AlterIndex(name, options) => {
                self.push("ALTER INDEX ");
                self.name(name);
                self.push(" SET ");
                self.reloption_list(options);
            }
            Ddl::AlterIndexTablespace(name, space) => {
                self.push("ALTER INDEX ");
                self.name(name);
                self.push(" SET TABLESPACE ");
                self.ident(space);
            }
            Ddl::AlterAllInTablespace {
                kind,
                tablespace,
                owned_by,
                target,
                nowait,
            } => {
                self.push("ALTER ");
                self.push(kind.sql());
                self.push(" ALL IN TABLESPACE ");
                self.ident(tablespace);
                if !owned_by.is_empty() {
                    self.push(" OWNED BY ");
                    self.list(owned_by, Self::principal);
                }
                self.push(" SET TABLESPACE ");
                self.ident(target);
                if *nowait {
                    self.push(" NOWAIT");
                }
            }
            Ddl::ReindexSpec(spec) => {
                self.push("REINDEX ");
                let mut opts = Vec::new();
                if let Some(ts) = &spec.tablespace {
                    opts.push(format!("TABLESPACE {ts}"));
                }
                if spec.concurrently {
                    opts.push("CONCURRENTLY".into());
                }
                if spec.verbose {
                    opts.push("VERBOSE".into());
                }
                if !opts.is_empty() {
                    self.push("(");
                    self.push(&opts.join(", "));
                    self.push(") ");
                }
                self.push(spec.kind);
                self.push(" ");
                self.name(&spec.name);
            }
            Ddl::ReindexSchema(name, concurrently) => {
                self.push("REINDEX SCHEMA ");
                if *concurrently {
                    self.push("CONCURRENTLY ");
                }
                self.ident(name);
            }
            Ddl::Reindex(name, concurrently) => {
                self.push("REINDEX INDEX ");
                if *concurrently {
                    self.push("CONCURRENTLY ");
                }
                self.name(name);
            }
            Ddl::ReindexTable(name, concurrently) => {
                self.push("REINDEX TABLE ");
                if *concurrently {
                    self.push("CONCURRENTLY ");
                }
                self.name(name);
            }
            Ddl::View(replace, n, c, options, q, temporary) => {
                self.create_prefix(
                    *replace,
                    if *temporary {
                        "TEMPORARY VIEW "
                    } else {
                        "VIEW "
                    },
                );
                self.name(n);
                self.columns(c);
                self.reloptions(options);
                self.push(" AS ");
                self.query(q);
            }
            Ddl::MaterializedView(
                name,
                columns,
                query,
                no_data,
                if_not_exists,
                method,
                options,
            ) => {
                self.push("CREATE MATERIALIZED VIEW ");
                if *if_not_exists {
                    self.push("IF NOT EXISTS ");
                }
                self.name(name);
                self.columns(columns);
                if let Some(method) = method {
                    self.push(" USING ");
                    self.ident(method);
                }
                self.reloptions(options);
                self.push(" AS ");
                self.query(query);
                if *no_data {
                    self.push(" WITH NO DATA");
                }
            }
            Ddl::RefreshMaterializedView(name, concurrently, no_data) => {
                self.push("REFRESH MATERIALIZED VIEW ");
                if *concurrently {
                    self.push("CONCURRENTLY ");
                }
                self.name(name);
                if *no_data {
                    self.push(" WITH NO DATA");
                }
            }
            Ddl::Role(r) => self.role(r),
            Ddl::Grant(g) => self.grant(g),
            Ddl::AlterDefaultPrivileges(dp) => self.default_privileges(dp),
            Ddl::Policy(p) => self.policy(p),
            Ddl::AlterPolicy(p) => self.alter_policy(p),
            Ddl::Rule(rule) => {
                self.create_prefix(rule.replace, "RULE ");
                self.ident(&rule.name);
                self.push(" AS ON ");
                self.push(rule.event);
                self.push(" TO ");
                self.name(&rule.table);
                self.predicate(" WHERE ", rule.predicate.as_ref());
                self.push(if rule.instead {
                    " DO INSTEAD "
                } else {
                    " DO ALSO "
                });
                match rule.actions.as_slice() {
                    [] => self.push("NOTHING"),
                    [action] => self.statement(action),
                    list => {
                        self.push("(");
                        for (i, action) in list.iter().enumerate() {
                            if i > 0 {
                                self.push("; ");
                            }
                            self.statement(action);
                        }
                        self.push(")");
                    }
                }
            }
            Ddl::Function(f) => self.function(f),
            Ddl::AlterFunction(object, action)
            | Ddl::AlterProcedure(object, action)
            | Ddl::AlterRoutine(object, action) => {
                self.push(match d {
                    Ddl::AlterProcedure(..) => "ALTER PROCEDURE ",
                    Ddl::AlterRoutine(..) => "ALTER ROUTINE ",
                    _ => "ALTER FUNCTION ",
                });
                self.object(object);
                match action {
                    FunctionAction::Owner(role) => {
                        self.push(" OWNER TO ");
                        self.principal(role);
                    }
                    FunctionAction::Schema(schema) => {
                        self.push(" SET SCHEMA ");
                        self.ident(schema);
                    }
                    FunctionAction::Rename(name) => {
                        self.push(" RENAME TO ");
                        self.ident(name);
                    }
                    FunctionAction::Attributes(attrs, opts) => {
                        for (attr, _) in attrs {
                            self.push(" ");
                            self.push(attr);
                        }
                        self.function_options(opts);
                    }
                    FunctionAction::Settings(changes) => {
                        for change in changes {
                            self.setting_change(change);
                        }
                    }
                }
            }
            Ddl::CreateStatistics(spec) => {
                self.push("CREATE STATISTICS ");
                self.if_absent(spec.if_not_exists);
                if let Some(name) = &spec.name {
                    self.name(name);
                    self.push(" ");
                }
                if !spec.kinds.is_empty() {
                    self.push("(");
                    self.list(&spec.kinds, |w, k| w.ident(k));
                    self.push(") ");
                }
                self.push("ON ");
                self.list(&spec.exprs, |w, e| w.expr(e));
                self.push(" FROM ");
                self.name(&spec.table);
            }
            Ddl::AlterStatisticsTarget {
                if_exists,
                name,
                target,
            } => {
                self.push("ALTER STATISTICS ");
                if *if_exists {
                    self.push("IF EXISTS ");
                }
                self.name(name);
                self.push(" SET STATISTICS ");
                self.push(&target.to_string());
            }
            Ddl::CreateUserMapping {
                if_not_exists,
                user,
                server,
                options,
            } => {
                self.push("CREATE USER MAPPING ");
                self.if_absent(*if_not_exists);
                self.push("FOR ");
                self.principal(user);
                self.push(" SERVER ");
                self.ident(server);
                self.generic_options(options, false);
            }
            Ddl::AlterUserMapping {
                user,
                server,
                options,
            } => {
                self.push("ALTER USER MAPPING FOR ");
                self.principal(user);
                self.push(" SERVER ");
                self.ident(server);
                self.generic_options(options, true);
            }
            Ddl::DropUserMapping {
                if_exists,
                user,
                server,
            } => {
                self.push("DROP USER MAPPING ");
                if *if_exists {
                    self.push("IF EXISTS ");
                }
                self.push("FOR ");
                self.principal(user);
                self.push(" SERVER ");
                self.ident(server);
            }
            Ddl::CreateTransform {
                replace,
                ty,
                language,
            } => {
                self.push("CREATE ");
                if *replace {
                    self.push("OR REPLACE ");
                }
                self.push("TRANSFORM FOR ");
                self.type_name(ty);
                self.push(" LANGUAGE ");
                self.ident(language);
                self.push(" ()");
            }
            Ddl::CreateSubscription(spec) => {
                self.push("CREATE SUBSCRIPTION ");
                self.ident(&spec.name);
                match &spec.source {
                    crate::ast_ddl::SubscriptionSource::Connection(conn) => {
                        self.push(" CONNECTION ");
                        self.text(conn);
                    }
                    crate::ast_ddl::SubscriptionSource::Server(srv) => {
                        self.push(" SERVER ");
                        self.ident(srv);
                    }
                }
                self.push(" PUBLICATION ");
                self.list(&spec.publications, |w, p| w.ident(p));
                self.reloptions(&spec.options);
            }
            Ddl::AlterSubscription(spec) => {
                use crate::ast_ddl::AlterSubscriptionAction as A;
                self.push("ALTER SUBSCRIPTION ");
                self.ident(&spec.name);
                match &spec.action {
                    A::Connection(conn) => {
                        self.push(" CONNECTION ");
                        self.text(conn);
                    }
                    A::Server(srv) => {
                        self.push(" SERVER ");
                        self.ident(srv);
                    }
                    A::SetPublication(pubs, opts) => {
                        self.push(" SET PUBLICATION ");
                        self.list(pubs, |w, p| w.ident(p));
                        self.reloptions(opts);
                    }
                    A::AddPublication(pubs, opts) => {
                        self.push(" ADD PUBLICATION ");
                        self.list(pubs, |w, p| w.ident(p));
                        self.reloptions(opts);
                    }
                    A::DropPublication(pubs, opts) => {
                        self.push(" DROP PUBLICATION ");
                        self.list(pubs, |w, p| w.ident(p));
                        self.reloptions(opts);
                    }
                    A::RefreshPublication(opts) => {
                        self.push(" REFRESH PUBLICATION");
                        self.reloptions(opts);
                    }
                    A::Enable => self.push(" ENABLE"),
                    A::Disable => self.push(" DISABLE"),
                    A::Set(opts) => {
                        self.push(" SET ");
                        self.reloption_list(opts);
                    }
                    A::Skip(opts) => {
                        self.push(" SKIP ");
                        self.reloption_list(opts);
                    }
                    A::Rename(new_name) => {
                        self.push(" RENAME TO ");
                        self.ident(new_name);
                    }
                    A::Owner(role) => {
                        self.push(" OWNER TO ");
                        self.principal(role);
                    }
                }
            }
            Ddl::DropSubscription { if_exists, name } => {
                self.push("DROP SUBSCRIPTION ");
                if *if_exists {
                    self.push("IF EXISTS ");
                }
                self.ident(name);
            }
            Ddl::AlterForeignDataWrapperConnection { name, function } => {
                self.push("ALTER FOREIGN DATA WRAPPER ");
                self.ident(name);
                if let Some(fn_name) = function {
                    self.push(" CONNECTION ");
                    self.name(fn_name);
                } else {
                    self.push(" NO CONNECTION");
                }
            }
            Ddl::AlterForeignDataWrapper {
                name,
                handler,
                validator,
                options,
            } => {
                self.push("ALTER FOREIGN DATA WRAPPER ");
                self.ident(name);
                if let Some(h) = handler {
                    match h {
                        Some(f) => {
                            self.push(" HANDLER ");
                            self.name(f);
                        }
                        None => self.push(" NO HANDLER"),
                    }
                }
                if let Some(v) = validator {
                    match v {
                        Some(f) => {
                            self.push(" VALIDATOR ");
                            self.name(f);
                        }
                        None => self.push(" NO VALIDATOR"),
                    }
                }
                self.generic_options(options, true);
            }
            Ddl::AlterForeignServer {
                name,
                version,
                options,
            } => {
                self.push("ALTER SERVER ");
                self.ident(name);
                if let Some(ver) = version {
                    self.push(" VERSION ");
                    self.text(ver);
                }
                self.generic_options(options, true);
            }
            Ddl::CreateAccessMethod(spec) => {
                self.push("CREATE ACCESS METHOD ");
                self.ident(&spec.name);
                self.push(match spec.kind {
                    crate::ast_ddl::AccessMethodKind::Index => " TYPE INDEX HANDLER ",
                    crate::ast_ddl::AccessMethodKind::Table => " TYPE TABLE HANDLER ",
                });
                self.name(&spec.handler);
            }
            Ddl::CreateForeignDataWrapper {
                name,
                handler,
                validator,
                options,
            } => {
                self.push("CREATE FOREIGN DATA WRAPPER ");
                self.ident(name);
                if let Some(f) = handler {
                    self.push(" HANDLER ");
                    self.name(f);
                }
                if let Some(f) = validator {
                    self.push(" VALIDATOR ");
                    self.name(f);
                }
                self.generic_options(options, false);
            }
            Ddl::CreateForeignServer {
                if_not_exists,
                name,
                server_type,
                version,
                wrapper,
                options,
            } => {
                self.push("CREATE SERVER ");
                self.if_absent(*if_not_exists);
                self.ident(name);
                if let Some(st) = server_type {
                    self.push(" TYPE ");
                    self.text(st);
                }
                if let Some(ver) = version {
                    self.push(" VERSION ");
                    self.text(ver);
                }
                self.push(" FOREIGN DATA WRAPPER ");
                self.ident(wrapper);
                self.generic_options(options, false);
            }
            Ddl::CreateForeignTable(spec) => {
                self.push("CREATE FOREIGN TABLE ");
                self.if_absent(spec.if_not_exists);
                self.name(&spec.name);
                self.push(" (");
                self.list(&spec.columns, |w, c| w.column(c));
                for (i, (src, opts)) in spec.likes.iter().enumerate() {
                    if !spec.columns.is_empty() || i > 0 {
                        self.push(", ");
                    }
                    self.push("LIKE ");
                    self.name(src);
                    for (inc, opt) in opts {
                        self.push(if *inc { " INCLUDING " } else { " EXCLUDING " });
                        self.push(&opt.to_ascii_uppercase());
                    }
                }
                self.push(") SERVER ");
                self.ident(&spec.server);
                self.generic_options(&spec.options, false);
            }
            Ddl::ImportForeignSchema {
                remote_schema,
                server,
                local_schema,
                options,
            } => {
                self.push("IMPORT FOREIGN SCHEMA ");
                self.ident(remote_schema);
                self.push(" FROM SERVER ");
                self.ident(server);
                self.push(" INTO ");
                self.ident(local_schema);
                self.generic_options(options, false);
            }
            Ddl::Trigger(t) => self.trigger(t),
            Ddl::RenameTrigger {
                name,
                table,
                new_name,
            } => {
                self.push("ALTER TRIGGER ");
                self.ident(name);
                self.push(" ON ");
                self.name(table);
                self.push(" RENAME TO ");
                self.ident(new_name);
            }
            Ddl::RenameRule {
                name,
                table,
                new_name,
            } => {
                self.push("ALTER RULE ");
                self.ident(name);
                self.push(" ON ");
                self.name(table);
                self.push(" RENAME TO ");
                self.ident(new_name);
            }
            Ddl::CreateEventTrigger(spec) => {
                self.push("CREATE EVENT TRIGGER ");
                self.ident(&spec.name);
                self.push(" ON ");
                self.ident(&spec.event);
                if !spec.filters.is_empty() {
                    self.push(" WHEN ");
                    for (i, (var, vals)) in spec.filters.iter().enumerate() {
                        if i > 0 {
                            self.push(" AND ");
                        }
                        self.ident(var);
                        self.push(" IN (");
                        self.list(vals, |w, v| w.text(v));
                        self.push(")");
                    }
                }
                self.push(" EXECUTE FUNCTION ");
                self.name(&spec.function);
                self.push("()");
            }
            Ddl::AlterIndexColumnSet(name) => {
                self.push("ALTER INDEX ");
                self.name(name);
            }
            Ddl::AlterEventTrigger(name, action) => {
                self.push("ALTER EVENT TRIGGER ");
                self.ident(name);
                match action {
                    EventTriggerAction::Mode(mode) => self.push(match mode {
                        EventTriggerMode::Origin => " ENABLE",
                        EventTriggerMode::Replica => " ENABLE REPLICA",
                        EventTriggerMode::Always => " ENABLE ALWAYS",
                        EventTriggerMode::Disabled => " DISABLE",
                    }),
                    EventTriggerAction::Owner(principal) => {
                        self.push(" OWNER TO ");
                        self.principal(principal);
                    }
                    EventTriggerAction::Rename(new_name) => {
                        self.push(" RENAME TO ");
                        self.ident(new_name);
                    }
                }
            }
            Ddl::DropEventTrigger(name, guard) => {
                self.push("DROP EVENT TRIGGER ");
                if *guard {
                    self.push("IF EXISTS ");
                }
                self.ident(name);
            }
            Ddl::Drop(d) => self.drop_objects(d),
            Ddl::DropOwned(roles, behavior) => {
                self.push("DROP OWNED BY ");
                self.list(roles, |w, role| w.principal(role));
                self.cascade(*behavior);
            }
            Ddl::Truncate(names, identity, cascade) => {
                self.push("TRUNCATE TABLE ");
                self.list(names, |w, target| {
                    if target.only {
                        w.push("ONLY ");
                    }
                    w.name(&target.name);
                });
                if let Some(identity) = identity {
                    self.push(if *identity {
                        " RESTART IDENTITY"
                    } else {
                        " CONTINUE IDENTITY"
                    });
                }
                self.cascade(*cascade);
            }
            Ddl::CreateTablespace(spec) => {
                self.push("CREATE TABLESPACE ");
                self.ident(&spec.name);
                if let Some(owner) = &spec.owner {
                    self.push(" OWNER ");
                    self.ident(owner);
                }
                self.push(" LOCATION ");
                self.text(&spec.location);
                if !spec.options.is_empty() {
                    self.push(" WITH (");
                    self.list(&spec.options, |w, (namespace, name, value)| {
                        if let Some(namespace) = namespace {
                            w.ident(namespace);
                            w.push(".");
                        }
                        w.ident(name);
                        if let Some(value) = value {
                            w.push(" = ");
                            w.text(value);
                        }
                    });
                    self.push(")");
                }
            }
            Ddl::AlterSchema(name, action) => {
                self.push("ALTER SCHEMA ");
                self.ident(name);
                match action {
                    SchemaAction::Rename(new) => {
                        self.push(" RENAME TO ");
                        self.ident(new);
                    }
                    SchemaAction::Owner(owner) => {
                        self.push(" OWNER TO ");
                        self.principal(owner);
                    }
                }
            }
            Ddl::AlterDatabase(name, action) => {
                self.push("ALTER DATABASE ");
                self.ident(name);
                match action {
                    DatabaseAction::Rename(new) => {
                        self.push(" RENAME TO ");
                        self.ident(new);
                    }
                    DatabaseAction::Owner(owner) => {
                        self.push(" OWNER TO ");
                        self.principal(owner);
                    }
                    DatabaseAction::SetTablespace(space) => {
                        self.push(" SET TABLESPACE ");
                        self.ident(space);
                    }
                    DatabaseAction::ConnectionLimit(limit) => {
                        self.push(&format!(" CONNECTION LIMIT = {limit}"));
                    }
                }
            }
            Ddl::AlterTablespace(name, action) => {
                self.push("ALTER TABLESPACE ");
                self.ident(name);
                match action {
                    TablespaceAction::Set(options) => {
                        self.push(" SET ");
                        self.reloption_list(options);
                    }
                    TablespaceAction::Reset(names) => {
                        self.push(" RESET (");
                        self.list(names, |w, name| w.ident(name));
                        self.push(")");
                    }
                    TablespaceAction::Rename(new) => {
                        self.push(" RENAME TO ");
                        self.ident(new);
                    }
                    TablespaceAction::Owner(owner) => {
                        self.push(" OWNER TO ");
                        self.principal(owner);
                    }
                }
            }
            Ddl::ReassignOwned(roles, target) => {
                self.push("REASSIGN OWNED BY ");
                self.list(roles, Self::principal);
                self.push(" TO ");
                self.principal(target);
            }
            Ddl::DropTablespace(guard, name) => {
                self.push("DROP TABLESPACE ");
                self.if_exists(*guard);
                self.ident(name);
            }
        }
    }
    pub(crate) fn create_prefix(&mut self, replace: bool, suffix: &str) {
        self.push(if replace {
            "CREATE OR REPLACE "
        } else {
            "CREATE "
        });
        self.push(suffix);
    }
    fn if_absent(&mut self, guard: bool) {
        if guard {
            self.push("IF NOT EXISTS ");
        }
    }
    fn if_exists(&mut self, guard: bool) {
        if guard {
            self.push("IF EXISTS ");
        }
    }
    pub(crate) fn cascade(&mut self, option: Option<bool>) {
        if let Some(cascade) = option {
            self.push(if cascade { " CASCADE" } else { " RESTRICT" });
        }
    }
    fn create_table(&mut self, t: &CreateTable) {
        self.push("CREATE ");
        if let Some(persistence) = t.persistence {
            self.push(persistence);
            self.push(" ");
        }
        self.push("TABLE ");
        self.if_absent(t.if_not_exists);
        self.name(&t.name);
        if let Some(of) = &t.partition_of {
            self.push(" PARTITION OF ");
            self.name(&of.parent);
        } else if let Some(of_type) = &t.of_type {
            self.push(" OF ");
            self.type_name(of_type);
        }
        if (t.partition_of.is_none() && t.of_type.is_none()) || !t.elements.is_empty() {
            self.push(" (");
            self.list(&t.elements, |w, e| match e {
                TableElement::Column(c) => w.column(c),
                TableElement::PartitionColumn(name, constraints) => {
                    w.ident(name);
                    for constraint in constraints {
                        w.push(" ");
                        w.constraint(constraint);
                    }
                }
                TableElement::Constraint(c) => w.constraint(c),
                TableElement::Like(source, options) => {
                    w.push("LIKE ");
                    w.name(source);
                    for (include, option) in options {
                        w.push(if *include {
                            " INCLUDING "
                        } else {
                            " EXCLUDING "
                        });
                        w.push(option);
                    }
                }
            });
            self.push(")");
        }
        if let Some(of) = &t.partition_of {
            self.partition_bound(&of.bound);
        }
        if !t.inherits.is_empty() {
            self.push(" INHERITS (");
            self.list(&t.inherits, |w, n| w.name(n));
            self.push(")");
        }
        if let Some((method, exprs)) = &t.partition {
            self.push(" PARTITION BY ");
            self.push(method);
            self.push(" (");
            self.list(exprs, |w, key| {
                w.expr(&key.expr);
                if let Some(class) = &key.class {
                    w.push(" ");
                    w.name(class);
                }
            });
            self.push(")");
        }
        if let Some(method) = &t.method {
            self.push(" USING ");
            self.ident(method);
        }
        self.reloptions(&t.options);
        if t.on_commit_drop {
            self.push(" ON COMMIT DROP");
        } else if t.on_commit_delete_rows {
            self.push(" ON COMMIT DELETE ROWS");
        } else if t.on_commit_explicit {
            self.push(" ON COMMIT PRESERVE ROWS");
        }
        if let Some(name) = &t.tablespace {
            self.push(" TABLESPACE ");
            self.ident(name);
        }
    }
    fn partition_bound(&mut self, bound: &PartitionBound) {
        match bound {
            PartitionBound::Default => self.push(" DEFAULT"),
            PartitionBound::List(values) => {
                self.push(" FOR VALUES IN (");
                self.list(values, Self::expr);
                self.push(")");
            }
            PartitionBound::Range(from, to, ..) => {
                self.push(" FOR VALUES FROM (");
                self.list(from, Self::expr);
                self.push(") TO (");
                self.list(to, Self::expr);
                self.push(")");
            }
            PartitionBound::Hash(modulus, remainder) => {
                self.push(&format!(
                    " FOR VALUES WITH (MODULUS {modulus}, REMAINDER {remainder})"
                ));
            }
        }
    }

    fn publication_scope(&mut self, scope: &PublicationScope) {
        match scope {
            PublicationScope::Empty | PublicationScope::Invalid(_) => {}
            PublicationScope::AllTables(excluded)
            | PublicationScope::AllTablesAndSequences(excluded) => {
                self.push("ALL TABLES");
                if !excluded.is_empty() {
                    self.push(" EXCEPT (TABLE ");
                    self.list(excluded, |w, (name, only)| {
                        if *only {
                            w.push("ONLY ");
                        }
                        w.name(name);
                    });
                    self.push(")");
                }
                if matches!(scope, PublicationScope::AllTablesAndSequences(_)) {
                    self.push(", ALL SEQUENCES");
                }
            }
            PublicationScope::AllSequences => self.push("ALL SEQUENCES"),
            PublicationScope::Objects { schemas, tables } => self.pub_objects(schemas, tables),
        }
    }
    fn pub_objects(&mut self, schemas: &[Option<Ident>], tables: &[PublicationTable]) {
        if !schemas.is_empty() {
            self.push("TABLES IN SCHEMA ");
            self.list(schemas, |w, schema| match schema {
                Some(name) => w.ident(name),
                None => w.push("CURRENT_SCHEMA"),
            });
            if !tables.is_empty() {
                self.push(", ");
            }
        }
        if !tables.is_empty() {
            self.push("TABLE ");
            self.list(tables, |w, t| {
                if t.only {
                    w.push("ONLY ");
                }
                w.name(&t.name);
                if !t.columns.is_empty() {
                    w.push(" (");
                    w.list(&t.columns, |w, c| w.ident(c));
                    w.push(")");
                }
                if let Some(filter) = &t.filter {
                    w.push(" WHERE (");
                    w.expr(filter);
                    w.push(")");
                }
            });
        }
    }
    pub(super) fn generic_options(
        &mut self,
        options: &[crate::ast_ddl::GenericOption],
        show_action: bool,
    ) {
        use crate::ast_ddl::GenericOptionAction as A;
        if options.is_empty() {
            return;
        }
        self.push(" OPTIONS (");
        self.list(options, |w, opt| {
            if show_action {
                match opt.action {
                    A::Add => w.push("ADD "),
                    A::Set => w.push("SET "),
                    A::Drop => w.push("DROP "),
                }
            }
            w.ident(&opt.name);
            if let Some(val) = &opt.value {
                w.push(" ");
                w.text(val);
            }
        });
        self.push(")");
    }

    fn reloptions(&mut self, options: &[RelOption]) {
        if !options.is_empty() {
            self.push(" WITH ");
            self.reloption_list(options);
        }
    }
    fn reloption_list(&mut self, options: &[RelOption]) {
        self.push("(");
        self.list(options, |w, o| {
            if let Some(namespace) = &o.namespace {
                w.ident(namespace);
                w.push(".");
            }
            w.ident(&o.name);
            if let Some(value) = &o.value {
                w.push(" = ");
                w.text(value);
            }
        });
        self.push(")");
    }
    fn column(&mut self, c: &Column) {
        self.ident(&c.name);
        self.push(" ");
        self.type_name(&c.ty);
        if let Some(storage) = &c.storage {
            self.push(" STORAGE ");
            self.push(storage);
        }
        if let Some(compression) = &c.compression {
            self.push(" COMPRESSION ");
            self.push(compression);
        }
        if let Some(collation) = &c.collation {
            self.push(" COLLATE ");
            self.name(collation);
        }
        for constraint in &c.constraints {
            self.push(" ");
            self.constraint(constraint);
        }
    }
    fn temporal_columns(&mut self, cols: &[Ident], prefix: bool, suffix: bool) {
        if let Some((last, rest)) = cols.split_last() {
            self.push(" (");
            for col in rest {
                self.ident(col);
                self.push(", ");
            }
            if prefix {
                self.push("PERIOD ");
            }
            self.ident(last);
            if suffix {
                self.push(" WITHOUT OVERLAPS");
            }
            self.push(")");
        }
    }
    fn constraint(&mut self, c: &Constraint) {
        if let Some(n) = &c.name {
            self.push("CONSTRAINT ");
            self.ident(n);
            self.push(" ");
        }
        match &c.kind {
            ConstraintKind::Null(not) => self.push(if *not { "NOT NULL" } else { "NULL" }),
            ConstraintKind::NullNoInherit => self.push("NOT NULL NO INHERIT"),
            ConstraintKind::TableNotNull(col, no_inherit) => {
                self.push("NOT NULL ");
                self.ident(col);
                if *no_inherit {
                    self.push(" NO INHERIT");
                }
            }
            ConstraintKind::Default(e) => {
                self.push("DEFAULT (");
                self.expr(e);
                self.push(")");
            }
            ConstraintKind::Identity(identity) => self.identity(identity),
            ConstraintKind::GeneratedStored(expr) => {
                self.push("GENERATED ALWAYS AS (");
                self.expr(expr);
                self.push(") STORED");
            }
            ConstraintKind::GeneratedVirtual(expr) => {
                self.push("GENERATED ALWAYS AS (");
                self.expr(expr);
                self.push(") VIRTUAL");
            }
            ConstraintKind::Primary(cols) => {
                self.push("PRIMARY KEY");
                self.temporal_columns(cols, false, c.without_overlaps);
            }
            ConstraintKind::Unique(cols) => {
                self.push("UNIQUE");
                if c.nulls_not_distinct {
                    self.push(" NULLS NOT DISTINCT");
                }
                self.temporal_columns(cols, false, c.without_overlaps);
            }
            ConstraintKind::Exclude(method, keys, filter) => {
                self.push("EXCLUDE USING ");
                self.ident(method);
                self.push(" (");
                for (i, elem) in keys.iter().enumerate() {
                    if i != 0 {
                        self.push(", ");
                    }
                    if let crate::ast_expr::Expr::Name(parts) = &elem.expr
                        && parts.len() == 1
                    {
                        self.ident(&parts[0]);
                    } else {
                        self.push("(");
                        self.expr(&elem.expr);
                        self.push(")");
                    }
                    self.push(" WITH ");
                    self.push(&elem.operator);
                }
                self.push(")");
                if let Some(pred) = filter {
                    self.push(" WHERE (");
                    self.expr(pred);
                    self.push(")");
                }
            }
            ConstraintKind::Check(e, attrs) => {
                self.push("CHECK (");
                self.expr(e);
                self.push(")");
                if attrs.no_inherit {
                    self.push(" NO INHERIT");
                }
                if let Some(enforced) = attrs.enforcement {
                    self.push(if enforced {
                        " ENFORCED"
                    } else {
                        " NOT ENFORCED"
                    });
                }
            }
            ConstraintKind::Foreign(columns, r) => {
                if !columns.is_empty() {
                    self.push("FOREIGN KEY");
                    self.temporal_columns(columns, r.period, false);
                    self.push(" ");
                }
                self.push("REFERENCES ");
                self.name(&r.table);
                self.temporal_columns(&r.columns, r.referenced_period, false);
                if let Some(m) = r.match_kind {
                    self.push(" MATCH ");
                    self.push(m);
                }
                if let Some(a) = r.delete {
                    self.push(" ON DELETE ");
                    self.push(a);
                    if !r.delete_columns.is_empty() {
                        self.push(" ");
                        self.columns(&r.delete_columns);
                    }
                }
                if let Some(a) = r.update {
                    self.push(" ON UPDATE ");
                    self.push(a);
                }
                if r.deferrable {
                    self.push(" DEFERRABLE");
                }
                if r.initially_deferred {
                    self.push(" INITIALLY DEFERRED");
                }
                if !r.enforced {
                    self.push(" NOT ENFORCED");
                }
            }
        }
        if !c.include.is_empty() {
            self.push(" INCLUDE");
            self.columns(&c.include);
        }
        if matches!(
            c.kind,
            ConstraintKind::Primary(_) | ConstraintKind::Unique(_) | ConstraintKind::Exclude(..)
        ) {
            if let Some(ts) = &c.tablespace {
                self.push(" USING INDEX TABLESPACE ");
                self.ident(ts);
            }
            if c.deferrable {
                self.push(" DEFERRABLE");
            }
            if c.initially_deferred {
                self.push(" INITIALLY DEFERRED");
            }
        }
    }
    fn create_index(&mut self, i: &CreateIndex) {
        self.push(if i.unique {
            "CREATE UNIQUE INDEX "
        } else {
            "CREATE INDEX "
        });
        if i.concurrently {
            self.push("CONCURRENTLY ");
        }
        self.if_absent(i.if_not_exists);
        if let Some(n) = &i.name {
            self.ident(n);
            self.push(" ");
        }
        self.push("ON ");
        if i.only {
            self.push("ONLY ");
        }
        self.name(&i.table);
        if let Some(m) = &i.method {
            self.push(" USING ");
            self.ident(m);
        }
        self.push(" (");
        for (n, key) in i.keys.iter().enumerate() {
            if n != 0 {
                self.push(", ");
            }
            self.push("(");
            self.expr(&key.expr);
            self.push(")");
            if let Some(opclass) = i.opclasses.get(n).and_then(Option::as_ref) {
                self.push(" ");
                self.name(opclass);
                if let Some(opts) = i.opclass_options.get(n)
                    && !opts.is_empty()
                {
                    self.push(" ");
                    self.reloption_list(opts);
                }
            }
            self.order_modifiers(key);
        }
        self.push(")");
        if !i.include.is_empty() {
            self.push(" INCLUDE");
            self.columns(&i.include);
        }
        if i.nulls_not_distinct {
            self.push(" NULLS NOT DISTINCT");
        }
        self.reloptions(&i.options);
        if let Some(ts) = &i.tablespace {
            self.push(" TABLESPACE ");
            self.ident(ts);
        }
        self.predicate(" WHERE ", i.filter.as_ref());
    }
    fn drop_objects(&mut self, d: &DropObjects) {
        self.push("DROP ");
        self.push(d.kind.sql());
        self.push(" ");
        if d.concurrently {
            self.push("CONCURRENTLY ");
        }
        self.if_exists(d.if_exists);
        self.list(&d.objects, Self::object);
        if let Some(on) = &d.on {
            self.push(" ON ");
            self.name(on);
        }
        self.cascade(d.cascade);
    }
    pub(crate) fn object(&mut self, o: &Object) {
        self.name(&o.name);
        if let Some(types) = &o.signature {
            self.push("(");
            for (i, ty) in types.iter().enumerate() {
                if i > 0 {
                    self.push(", ");
                }
                if let Some(Some(mode)) = o.arg_modes.get(i) {
                    self.push(mode);
                    self.push(" ");
                }
                self.type_name(ty);
            }
            self.push(")");
        }
    }
}

fn base_type_option_value(w: &mut Writer, key: &str, value: &crate::ast::TypeName) {
    if matches!(key, "default" | "category") && value.name.len() == 1 {
        w.text(&value.name[0]);
    } else if value.name.len() == 1 && value.name[0].parse::<i64>().is_ok() {
        w.push(&value.name[0]);
    } else {
        w.type_name(value);
    }
}
