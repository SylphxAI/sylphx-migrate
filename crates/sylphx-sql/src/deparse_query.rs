//! SQL serialization for queries and joins.

use crate::ast_expr::Expr;
use crate::{
    ast_ctas::{CreateTableAs, QueryTable},
    ast_query::*,
    deparse::Writer,
};

impl Writer<'_> {
    pub(crate) fn query(&mut self, q: &Query) {
        self.query_with_into(q, None);
    }
    pub(crate) fn create_table_as(&mut self, spec: &CreateTableAs) {
        if spec.select_into {
            self.query_with_into(&spec.query, Some(&spec.table));
        } else {
            self.create_table_as_prefix(&spec.table, spec.if_not_exists);
            self.query(&spec.query);
            if spec.no_data {
                self.push(" WITH NO DATA");
            }
        }
    }
    pub(crate) fn create_table_as_prefix(&mut self, table: &QueryTable, if_not_exists: bool) {
        self.push("CREATE ");
        if let Some(kind) = table.persistence {
            self.push(kind);
            self.push(" ");
        }
        self.push("TABLE ");
        if if_not_exists {
            self.push("IF NOT EXISTS ");
        }
        self.name(&table.name);
        self.columns(&table.columns);
        if let Some(method) = &table.method {
            self.push(" USING ");
            self.ident(method);
        }
        self.push(" AS ");
    }
    fn query_with_into(&mut self, q: &Query, into: Option<&QueryTable>) {
        if let Some(with) = &q.with {
            self.with(with);
        }
        self.set_expr(&q.body, into);
        self.order_by(&q.order);
        if let Some(limit) = &q.limit {
            match limit {
                Limit::All => self.push(" LIMIT ALL"),
                Limit::Count(e) => {
                    self.push(" LIMIT ");
                    self.expr(e);
                }
                Limit::WithTies(e) => {
                    self.push(" FETCH FIRST ");
                    self.expr(e);
                    self.push(" ROWS WITH TIES");
                }
            }
        }
        self.predicate(" OFFSET ", q.offset.as_ref());
        for lock in &q.locks {
            self.push(" FOR ");
            self.push(lock.strength);
            if !lock.tables.is_empty() {
                self.push(" OF ");
                self.list(&lock.tables, |w, n| w.name(n));
            }
            if let Some(wait) = lock.wait {
                self.push(" ");
                self.push(wait);
            }
        }
    }
    fn set_expr(&mut self, s: &SetExpr, into: Option<&QueryTable>) {
        match s {
            SetExpr::Select(s) => self.select(s, into),
            SetExpr::Values(rows) => {
                self.push("VALUES ");
                self.list(rows, |w, row| {
                    w.push("(");
                    w.list(row, Self::expr);
                    w.push(")");
                });
            }
            SetExpr::Nested(q) => {
                self.push("(");
                self.query(q);
                self.push(")");
            }
            SetExpr::Table(n) => {
                self.push("TABLE ");
                self.name(n);
            }
            SetExpr::Op(left, op, all, right) => {
                self.set_expr(left, into);
                self.push(match op {
                    SetOperator::Union => " UNION",
                    SetOperator::Except => " EXCEPT",
                    SetOperator::Intersect => " INTERSECT",
                });
                if *all {
                    self.push(" ALL");
                }
                self.push(" ");
                self.set_expr(right, None);
            }
        }
    }
    fn select(&mut self, s: &Select, into: Option<&QueryTable>) {
        self.push("SELECT");
        if let Some(distinct) = &s.distinct {
            self.push(" DISTINCT");
            if !distinct.is_empty() {
                self.push(" ON (");
                self.list(distinct, Self::expr);
                self.push(")");
            }
        }
        if !s.items.is_empty() {
            self.push(" ");
            self.list(&s.items, Self::item);
        }
        if let Some(target) = into {
            self.push(" INTO ");
            if let Some(kind) = target.persistence {
                self.push(kind);
                self.push(" ");
            }
            self.push("TABLE ");
            self.name(&target.name);
        }
        self.relations(" FROM ", &s.from);
        self.predicate(" WHERE ", s.filter.as_ref());
        if !s.group.is_empty() {
            self.push(" GROUP BY ");
            if s.group.distinct {
                self.push("DISTINCT ");
            }
            if s.group.sets.is_empty() {
                self.list(&s.group.keys, Self::expr);
            } else {
                self.list(&s.group.sets, |w, g| w.grouping(g, &s.group.keys));
            }
        }
        self.predicate(" HAVING ", s.having.as_ref());
        if !s.windows.is_empty() {
            self.push(" WINDOW ");
            self.list(&s.windows, |w, (n, spec)| {
                w.ident(n);
                w.push(" AS ");
                w.window(spec);
            });
        }
    }
    fn grouping(&mut self, g: &Grouping, keys: &SelectKeys) {
        let (name, items) = match g {
            Grouping::Key(i) => return self.expr(&keys[*i]),
            Grouping::Product(items) => ("", items),
            Grouping::Sets(items) => ("GROUPING SETS ", items),
            Grouping::Rollup(items) => ("ROLLUP ", items),
            Grouping::Cube(items) => ("CUBE ", items),
        };
        self.push(name);
        self.push("(");
        self.list(items, |w, g| w.grouping(g, keys));
        self.push(")");
    }
    pub(crate) fn order_by(&mut self, items: &[Order]) {
        if !items.is_empty() {
            self.push(" ORDER BY ");
            self.list(items, Self::order);
        }
    }
    pub(crate) fn order(&mut self, o: &Order) {
        self.expr(&o.expr);
        self.order_modifiers(o);
    }
    pub(crate) fn order_modifiers(&mut self, o: &Order) {
        if let Some(op) = &o.using {
            self.push(" USING ");
            self.operator_name(op);
        }
        if let Some(desc) = o.descending {
            self.push(if desc { " DESC" } else { " ASC" });
        }
        if let Some(first) = o.nulls_first {
            self.push(if first { " NULLS FIRST" } else { " NULLS LAST" });
        }
    }
    pub(crate) fn relations(&mut self, prefix: &str, refs: &[TableRef]) {
        if !refs.is_empty() {
            self.push(prefix);
            self.list(refs, Self::table_ref);
        }
    }
    fn table_ref(&mut self, r: &TableRef) {
        self.factor(&r.first);
        for join in &r.joins {
            if join.condition == JoinCondition::Natural {
                self.push(" NATURAL");
            }
            self.push(" ");
            self.push(join.kind);
            self.push(" JOIN ");
            self.factor(&join.right);
            match &join.condition {
                JoinCondition::None | JoinCondition::Natural => {}
                JoinCondition::On(e) => {
                    self.push(" ON ");
                    self.expr(e);
                }
                JoinCondition::Using(columns) => {
                    self.push(" USING");
                    self.columns(columns);
                    if let Some(alias) = &join.using_alias {
                        self.push(" AS ");
                        self.ident(alias);
                    }
                }
            }
        }
    }
    // FROM accepts CAST(... AS ...), but not a postfix :: cast.
    fn table_function(&mut self, expr: &Expr) {
        if let Expr::Cast(value, ty) = expr {
            self.push("CAST(");
            self.expr(value);
            self.push(" AS ");
            self.type_name(ty);
            self.push(")");
        } else {
            self.expr(expr);
        }
    }
    fn factor(&mut self, f: &Factor) {
        if f.lateral {
            self.push("LATERAL ");
        }
        match &f.source {
            Relation::Table(name, only) => {
                if *only {
                    self.push("ONLY ");
                }
                self.name(name);
            }
            Relation::Query(q) => {
                self.push("(");
                self.query(q);
                self.push(")");
            }
            Relation::Group(r) => {
                self.push("(");
                self.table_ref(r);
                self.push(")");
            }
            Relation::Function(e) => self.table_function(e),
            Relation::RowsFrom {
                functions,
                ordinality,
            } => {
                self.push("ROWS FROM (");
                self.list(functions, |w, f| {
                    w.table_function(&f.function);
                    if !f.columns.is_empty() {
                        w.push(" AS (");
                        w.list(&f.columns, |w, (name, ty)| {
                            w.ident(name);
                            w.push(" ");
                            w.type_name(ty);
                        });
                        w.push(")");
                    }
                });
                self.push(")");
                if *ordinality {
                    self.push(" WITH ORDINALITY");
                }
            }
            Relation::XmlTable(xt) => self.xml_table(xt),
            Relation::JsonTable(jt) => {
                self.push("JSON_TABLE(");
                self.expr(&jt.context_item);
                self.push(", ");
                self.expr(&jt.path);
                if let Some(name) = &jt.path_name {
                    self.push(" AS ");
                    self.ident(name);
                }
                if !jt.passing.is_empty() {
                    self.push(" PASSING ");
                    self.list(&jt.passing, |w, (e, id)| {
                        w.expr(e);
                        w.push(" AS ");
                        w.ident(id);
                    });
                }
                self.push(" COLUMNS (");
                self.list(&jt.columns, Self::json_table_column);
                self.push(")");
                if jt.error_on_error {
                    self.push(" ERROR ON ERROR");
                }
                self.push(")");
            }
        }
        if let Some(alias) = &f.alias {
            self.push(" AS ");
            self.ident(alias);
            self.columns(&f.columns);
        }
        if let Some(ts) = &f.tablesample {
            self.push(" TABLESAMPLE ");
            self.name(&ts.method);
            self.push("(");
            self.list(&ts.args, Self::expr);
            self.push(")");
            if let Some(seed) = &ts.repeatable {
                self.push(" REPEATABLE (");
                self.expr(seed);
                self.push(")");
            }
        }
    }

    fn xml_table(&mut self, xt: &XmlTable) {
        self.push("XMLTABLE(");
        if !xt.namespaces.is_empty() {
            self.push("XMLNAMESPACES(");
            self.list(&xt.namespaces, |w, (uri, prefix)| {
                if prefix.is_none() {
                    w.push("DEFAULT ");
                }
                w.xml_operand(uri);
                if let Some(prefix) = prefix {
                    w.push(" AS ");
                    w.ident(prefix);
                }
            });
            self.push("), ");
        }
        self.xml_operand(&xt.row);
        self.push(" PASSING");
        self.xml_passing(xt.before);
        self.push(" ");
        self.xml_operand(&xt.document);
        self.xml_passing(xt.after);
        self.push(" COLUMNS ");
        self.list(&xt.columns, |w, col| match col {
            XmlTableColumn::Ordinality(name) => {
                w.ident(name);
                w.push(" FOR ORDINALITY");
            }
            XmlTableColumn::Value {
                name,
                ty,
                path,
                default,
                nullable,
            } => {
                w.ident(name);
                w.push(" ");
                w.type_name(ty);
                if let Some(path) = path {
                    w.push(" PATH ");
                    w.xml_operand(path);
                }
                if let Some(default) = default {
                    w.push(" DEFAULT ");
                    w.xml_operand(default);
                }
                if let Some(nullable) = nullable {
                    w.push(if *nullable { " NULL" } else { " NOT NULL" });
                }
            }
        });
        self.push(")");
    }

    fn xml_passing(&mut self, mode: Option<XmlPassing>) {
        match mode {
            Some(XmlPassing::Ref) => self.push(" BY REF"),
            Some(XmlPassing::Value) => self.push(" BY VALUE"),
            None => (),
        }
    }

    // Preserve grouping required by c_expr and b_expr even when the
    // normal expression writer would omit the outer parentheses.
    fn xml_operand(&mut self, e: &Expr) {
        if matches!(e, Expr::Literal(_) | Expr::Name(_) | Expr::Parameter(_)) {
            self.expr(e);
        } else {
            self.push("(");
            self.expr(e);
            self.push(")");
        }
    }

    fn json_table_column(&mut self, col: &crate::ast_query::JsonTableColumn) {
        use crate::ast_query::JsonTableColumn;
        match col {
            JsonTableColumn::Ordinality(name) => {
                self.ident(name);
                self.push(" FOR ORDINALITY");
            }
            JsonTableColumn::Regular {
                name,
                ty,
                exists,
                format_json,
                path,
                wrapper,
                quotes,
                on_empty,
                on_error,
                ..
            } => {
                self.ident(name);
                self.push(" ");
                self.type_name(ty);
                if *exists {
                    self.push(" EXISTS");
                }
                if *format_json {
                    self.push(" FORMAT JSON");
                }
                if let Some(p) = path {
                    self.push(" PATH ");
                    self.text(p);
                }
                match wrapper {
                    crate::ast_expr::JsonWrapper::Without => {}
                    crate::ast_expr::JsonWrapper::Conditional => {
                        self.push(" WITH CONDITIONAL WRAPPER")
                    }
                    crate::ast_expr::JsonWrapper::Unconditional => {
                        self.push(" WITH UNCONDITIONAL WRAPPER")
                    }
                }
                if *quotes == crate::ast_expr::JsonQuotes::Omit {
                    self.push(" OMIT QUOTES");
                }
                self.json_behavior("ON EMPTY", on_empty);
                self.json_behavior("ON ERROR", on_error);
            }
            JsonTableColumn::Nested {
                path,
                path_name,
                columns,
            } => {
                self.push("NESTED PATH ");
                self.text(path);
                if let Some(name) = path_name {
                    self.push(" AS ");
                    self.ident(name);
                }
                self.push(" COLUMNS (");
                self.list(columns, Self::json_table_column);
                self.push(")");
            }
        }
    }
}
