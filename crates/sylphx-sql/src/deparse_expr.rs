//! Expression serialization with PostgreSQL operator precedence.

use crate::{
    ast_expr::*,
    deparse::Writer,
    parser_expr::{AT, CMP, COLLATE, CUSTOM, IS, PREDICATE, binary_precedence, unary_precedence},
};
use std::fmt::Write;

impl Writer<'_> {
    pub(crate) fn expr(&mut self, expr: &Expr) {
        self.expr_at(expr, 0);
    }
    fn xml_named_values(&mut self, values: &[crate::ast::Item]) {
        self.list(values, |w, item| {
            w.expr(&item.expr);
            if let Some(name) = &item.alias {
                w.push(" AS ");
                w.ident(name);
            }
        });
    }
    fn expr_at(&mut self, expr: &Expr, minimum: u8) {
        let prec = match expr {
            Expr::Call(c) if c.special && c.name.as_slice() == ["timezone"] => AT,
            Expr::Binary(_, op, right) if similar_pattern(op, right).is_some() => PREDICATE,
            Expr::Collate(..) => COLLATE,
            Expr::Unary(op, _) => unary_precedence(op),
            Expr::Binary(_, op, _) => binary_precedence(op),
            Expr::CustomOperator(..) => CUSTOM,
            Expr::QuantifiedArray(_, op, _) | Expr::QuantifiedQuery(_, op, _) => {
                if op.operator.explicit {
                    CUSTOM
                } else {
                    binary_precedence(&op.operator.symbol)
                }
            }
            Expr::Is(..) | Expr::DistinctFrom(..) => IS,
            Expr::Between(..) | Expr::BetweenSymmetric(..) | Expr::Like(..) | Expr::In(..) => {
                PREDICATE
            }
            _ => u8::MAX,
        };
        let brackets = prec < minimum;
        if brackets {
            self.push("(");
        }
        match expr {
            Expr::Literal(l) => self.literal(l),
            Expr::TypedLiteral(value, ty) => {
                let trailing = ty.name.as_slice() == ["interval"] && ty.suffix.is_some();
                if trailing {
                    self.push("interval");
                } else {
                    self.type_name(ty);
                }
                self.push(" ");
                self.text(value);
                if trailing {
                    self.interval_suffix(ty);
                }
            }
            Expr::Name(n) => self.name(n),
            Expr::Star(n) => {
                if !n.is_empty() {
                    self.name(n);
                    self.push(".");
                }
                self.push("*");
            }
            Expr::Parameter(n) => {
                write!(self.0, "${n}").expect("writing to a String");
            }
            Expr::Special(keyword, precision) => {
                self.push(&keyword.as_str().to_ascii_uppercase());
                if let Some(n) = precision {
                    self.push("(");
                    self.push(n);
                    self.push(")");
                }
            }
            Expr::Default => self.push("DEFAULT"),
            Expr::Unary(op, e) => {
                self.push(op);
                self.push(" ");
                self.expr_at(e, prec + 1);
            }
            Expr::Binary(l, op, r) => {
                if let Some([pattern, escape @ ..]) = similar_pattern(op, r) {
                    self.expr_at(l, PREDICATE);
                    self.push(if op == "!~" {
                        " NOT SIMILAR TO "
                    } else {
                        " SIMILAR TO "
                    });
                    let escape = match escape {
                        [escape] => Some(escape),
                        _ => None,
                    };
                    self.pattern_with_escape(pattern, escape);
                } else {
                    self.infix_left(l, prec);
                    self.push(" ");
                    self.push(op);
                    self.push(" ");
                    self.expr_at(r, prec + 1);
                }
            }
            Expr::CustomOperator(l, op, r) => {
                if let Some(l) = l {
                    self.infix_left(l, prec);
                    self.push(" ");
                }
                self.operator_name(op);
                self.push(" ");
                self.expr_at(r, prec + 1);
            }
            Expr::QuantifiedArray(left, op, _) | Expr::QuantifiedQuery(left, op, _) => {
                self.infix_left(left, prec);
                self.push(" ");
                self.operator_name(&op.operator);
                self.push(if op.all { " ALL (" } else { " ANY (" });
                match expr {
                    Expr::QuantifiedArray(_, _, array) => self.expr(array),
                    Expr::QuantifiedQuery(_, _, q) => self.query(&q.query),
                    _ => unreachable!(),
                }
                self.push(")");
            }
            Expr::Cast(e, t) => {
                self.push("CAST(");
                self.expr(e);
                self.push(" AS ");
                self.type_name(t);
                self.push(")");
            }
            Expr::Collate(e, collation) => {
                self.expr_at(e, COLLATE);
                self.push(" COLLATE ");
                self.name(collation);
            }
            Expr::Subscript(e, index) => {
                // PostgreSQL requires parentheses around a general expression before a subscript.
                self.push("(");
                self.expr(e);
                self.push(")[");
                self.expr(index);
                self.push("]");
            }
            Expr::ArraySubscript(e, items) => {
                self.push("(");
                self.expr(e);
                self.push(")");
                for item in items {
                    self.push("[");
                    if let Some(lo) = &item.lower {
                        self.expr(lo);
                    }
                    if item.is_slice {
                        self.push(":");
                        if let Some(hi) = &item.upper {
                            self.expr(hi);
                        }
                    }
                    self.push("]");
                }
            }
            Expr::Field(e, field) => {
                self.push("(");
                self.expr(e);
                self.push(").");
                if field == "*" {
                    self.push("*");
                } else {
                    self.ident(field);
                }
            }
            Expr::Case(c) => {
                self.push("CASE");
                self.predicate(" ", c.operand.as_ref());
                for (cond, value) in &c.branches {
                    self.push(" WHEN ");
                    self.expr(cond);
                    self.push(" THEN ");
                    self.expr(value);
                }
                self.predicate(" ELSE ", c.fallback.as_ref());
                self.push(" END");
            }
            Expr::Is(e, not, test) => {
                self.expr_at(e, IS);
                self.push(if *not { " IS NOT " } else { " IS " });
                self.push(test);
            }
            Expr::DistinctFrom(l, not, r) => {
                self.expr_at(l, IS);
                self.push(if *not {
                    " IS NOT DISTINCT FROM "
                } else {
                    " IS DISTINCT FROM "
                });
                self.expr_at(r, IS + 1);
            }
            Expr::In(e, not, v) => {
                self.expr_at(e, PREDICATE);
                self.push(if *not { " NOT IN (" } else { " IN (" });
                match v.as_ref() {
                    InList::List(items) => self.list(items, Self::expr),
                    InList::Query(q) => self.query(&q.query),
                }
                self.push(")");
            }
            Expr::Between(e, not, l, r) | Expr::BetweenSymmetric(e, not, l, r) => {
                self.expr_at(e, PREDICATE);
                self.push(if *not { " NOT BETWEEN " } else { " BETWEEN " });
                if matches!(expr, Expr::BetweenSymmetric(..)) {
                    self.push("SYMMETRIC ");
                }
                self.expr_at(l, IS + 1);
                self.push(" AND ");
                self.expr_at(r, PREDICATE + 1);
            }
            Expr::Overlaps(left, right) => {
                self.expr(left);
                self.push(" OVERLAPS ");
                self.expr(right);
            }
            Expr::Variadic(value) => self.expr(&value.expr), // The call emits VARIADIC before an optional argument name.
            Expr::Like(e, not, insensitive, pattern, escape) => {
                self.expr_at(e, PREDICATE);
                if *not {
                    self.push(" NOT");
                }
                self.push(if *insensitive { " ILIKE " } else { " LIKE " });
                self.pattern_with_escape(pattern, escape.as_deref());
            }
            Expr::Exists(q)
            | Expr::Subquery(Sublink { query: q, .. })
            | Expr::ArraySubquery(q, _) => {
                match expr {
                    Expr::Exists(_) => self.push("EXISTS "),
                    Expr::ArraySubquery(..) => self.push("ARRAY"),
                    _ => {}
                }
                self.push("(");
                self.query(q);
                self.push(")");
            }
            Expr::Call(c) if prec == AT => match c.args.as_slice() {
                [source] => {
                    self.expr_at(source, AT);
                    self.push(" AT LOCAL");
                }
                [zone, source] => {
                    self.expr_at(source, AT);
                    self.push(" AT TIME ZONE ");
                    self.expr_at(zone, AT + 1);
                }
                _ => unreachable!("invalid timezone syntax arity"),
            },
            Expr::Call(call) => self.call(call),
            Expr::XmlParse {
                form,
                value,
                whitespace,
            } => {
                self.push(match form {
                    XmlOption::Document => "XMLPARSE(DOCUMENT ",
                    XmlOption::Content => "XMLPARSE(CONTENT ",
                });
                self.expr(value);
                self.push(match whitespace {
                    Some(XmlWhitespace::Preserve) => " PRESERVE WHITESPACE)",
                    Some(XmlWhitespace::Strip) => " STRIP WHITESPACE)",
                    None => ")",
                });
            }
            Expr::XmlForest(values) => {
                self.push("XMLFOREST(");
                self.xml_named_values(values);
                self.push(")");
            }
            Expr::XmlElement(element) => {
                self.push("XMLELEMENT(NAME ");
                self.ident(&element.name);
                if !element.attributes.is_empty() {
                    self.push(", XMLATTRIBUTES(");
                    self.xml_named_values(&element.attributes);
                    self.push(")");
                }
                for value in &element.content {
                    self.push(", ");
                    self.expr(value);
                }
                self.push(")");
            }
            Expr::JsonSql(js) => {
                self.push(match js.kind {
                    JsonSqlKind::Exists => "JSON_EXISTS(",
                    JsonSqlKind::Value => "JSON_VALUE(",
                    JsonSqlKind::Query => "JSON_QUERY(",
                });
                self.expr(&js.context_item);
                self.push(", ");
                self.expr(&js.path);
                if let Some(name) = &js.path_name {
                    self.push(" AS ");
                    self.ident(name);
                }
                if !js.passing.is_empty() {
                    self.push(" PASSING ");
                    self.list(&js.passing, |w, (e, id)| {
                        w.expr(e);
                        w.push(" AS ");
                        w.ident(id);
                    });
                }
                if let Some(ty) = &js.returning {
                    self.push(" RETURNING ");
                    self.type_name(ty);
                    if js.returning_format_json {
                        self.push(" FORMAT JSON");
                    }
                }
                match js.wrapper {
                    JsonWrapper::Without => {}
                    JsonWrapper::Conditional => self.push(" WITH CONDITIONAL WRAPPER"),
                    JsonWrapper::Unconditional => self.push(" WITH UNCONDITIONAL WRAPPER"),
                }
                if js.quotes == JsonQuotes::Omit {
                    self.push(" OMIT QUOTES");
                }
                self.json_behavior("ON EMPTY", &js.on_empty);
                self.json_behavior("ON ERROR", &js.on_error);
                self.push(")");
            }
            Expr::Array(list) => {
                self.push("ARRAY");
                self.array(list);
            }
            Expr::Row(list) => {
                self.push("ROW(");
                self.list(list, Self::expr);
                self.push(")");
            }
        }
        if brackets {
            self.push(")");
        }
    }
    fn infix_left(&mut self, left: &Expr, prec: u8) {
        self.expr_at(left, prec + u8::from(prec == CMP));
    }
    pub(crate) fn operator_name(&mut self, op: &OperatorName) {
        if op.explicit {
            self.push("OPERATOR(");
        }
        if let Some(schema) = &op.schema {
            self.ident(schema);
            self.push(".");
        }
        self.push(&op.symbol);
        if op.explicit {
            self.push(")");
        }
    }
    pub(crate) fn json_behavior(&mut self, clause: &str, b: &JsonBehavior) {
        match b {
            JsonBehavior::DefaultBehavior => return,
            JsonBehavior::Null => self.push(" NULL "),
            JsonBehavior::Error => self.push(" ERROR "),
            JsonBehavior::EmptyArray => self.push(" EMPTY ARRAY "),
            JsonBehavior::EmptyObject => self.push(" EMPTY OBJECT "),
            JsonBehavior::True => self.push(" TRUE "),
            JsonBehavior::False => self.push(" FALSE "),
            JsonBehavior::Unknown => self.push(" UNKNOWN "),
            JsonBehavior::Default(e) => {
                self.push(" DEFAULT ");
                self.expr(e);
                self.push(" ");
            }
        }
        self.push(clause);
    }
    fn pattern_with_escape(&mut self, pattern: &Expr, escape: Option<&Expr>) {
        self.expr_at(pattern, PREDICATE + 1);
        if let Some(escape) = escape {
            self.push(" ESCAPE ");
            self.expr_at(escape, PREDICATE + 1);
        }
    }
    fn array(&mut self, list: &[Expr]) {
        self.push("[");
        // ARRAY[...] permits bare bracketed subarrays only in the nested-list form.
        let nested = list.iter().all(|e| matches!(e, Expr::Array(_)));
        self.list(list, |w, e| match e {
            Expr::Array(items) if nested => w.array(items),
            _ => w.expr(e),
        });
        self.push("]");
    }
    fn literal(&mut self, l: &Literal) {
        match l {
            Literal::Null => self.push("NULL"),
            Literal::Boolean(v) => self.push(if *v { "TRUE" } else { "FALSE" }),
            Literal::Integer(n) | Literal::Numeric(n) => self.push(n),
            Literal::Text(s) => self.text(s),
            Literal::Bits(s) | Literal::Hex(s) => {
                self.push(if matches!(l, Literal::Bits(_)) {
                    "B"
                } else {
                    "X"
                });
                self.push("'");
                self.push(s);
                self.push("'");
            }
        }
    }
    fn call(&mut self, c: &Call) {
        if c.special && c.name.as_slice() == ["extract"] {
            let [Expr::Literal(Literal::Text(field)), source] = &c.args[..] else {
                unreachable!("EXTRACT has a field and a source");
            };
            self.push("EXTRACT(");
            self.text(field);
            self.push(" FROM ");
            self.expr(source);
            self.push(")");
            return;
        }
        if c.special && c.name.as_slice() == ["overlay"] {
            self.push("OVERLAY(");
            self.expr(&c.args[0]);
            self.push(" PLACING ");
            self.expr(&c.args[1]);
            self.push(" FROM ");
            self.expr(&c.args[2]);
            if let [_, _, _, count] = &c.args[..] {
                self.push(" FOR ");
                self.expr(count);
            }
            self.push(")");
            return;
        }
        if c.special && c.name.as_slice() == ["substring"] {
            self.push("SUBSTRING(");
            self.expr(&c.args[0]);
            self.push(" FROM ");
            self.expr(&c.args[1]);
            if let [_, _, count] = &c.args[..] {
                self.push(" FOR ");
                self.expr(count);
            }
            self.push(")");
            return;
        }
        if c.special && c.name.as_slice() == ["position"] {
            self.push("POSITION((");
            self.expr(&c.args[1]);
            self.push(") IN (");
            self.expr(&c.args[0]);
            self.push("))");
            return;
        }
        if c.special && matches!(c.name[0].as_str(), "btrim" | "ltrim" | "rtrim") {
            self.push(match c.name[0].as_str() {
                "ltrim" => "TRIM(LEADING ",
                "rtrim" => "TRIM(TRAILING ",
                _ => "TRIM(BOTH ",
            });
            self.push("FROM ");
            self.list(&c.args, Self::expr);
            self.push(")");
            return;
        }
        if c.special
            && matches!(
                c.name.as_slice(),
                [n] if matches!(
                    n.as_str(),
                    "json"
                        | "json_scalar"
                        | "json_serialize"
                        | "json_object"
                        | "json_array"
                        | "json_arrayagg"
                        | "json_objectagg"
                )
            )
        {
            self.deparse_json_ctor(c);
            return;
        }
        if c.special {
            self.push(&c.name[0].to_ascii_uppercase());
        } else {
            self.name(&c.name);
        }
        self.push("(");
        if c.distinct {
            self.push("DISTINCT ");
        }
        let positional = c.args.len() - c.arg_names.len();
        for (i, arg) in c.args.iter().enumerate() {
            if i != 0 {
                self.push(", ");
            }
            if matches!(arg, Expr::Variadic(_)) {
                self.push("VARIADIC ");
            }
            if i >= positional {
                self.ident(&c.arg_names[i - positional]);
                self.push(" => ");
            }
            self.expr(arg);
        }
        if !c.within_group {
            self.order_by(&c.order);
        }
        self.push(")");
        if c.within_group {
            self.push(" WITHIN GROUP (ORDER BY ");
            self.list(&c.order, Self::order);
            self.push(")");
        }
        if let Some(filter) = &c.filter {
            self.push(" FILTER (WHERE ");
            self.expr(filter);
            self.push(")");
        }
        if let Some(treatment) = c.null_treatment {
            self.push(match treatment {
                NullTreatment::Respect => " RESPECT NULLS",
                NullTreatment::Ignore => " IGNORE NULLS",
            });
        }
        if let Some(over) = &c.over {
            self.push(" OVER ");
            match over {
                Over::Named(n) => self.ident(n),
                Over::Spec(w) => self.window(w),
            }
        }
    }
    pub(crate) fn window(&mut self, w: &Window) {
        self.push("(");
        if let Some(name) = &w.inherit {
            self.ident(name);
            self.push(" ");
        }
        if !w.partition.is_empty() {
            self.push("PARTITION BY ");
            self.list(&w.partition, Self::expr);
        }
        self.order_by(&w.order);
        if let Some(f) = &w.frame {
            self.push(" ");
            self.push(f.unit);
            self.push(" ");
            if f.end.is_some() {
                self.push("BETWEEN ");
            }
            self.bound(&f.start);
            if let Some(end) = &f.end {
                self.push(" AND ");
                self.bound(end);
            }
            if let Some(exclusion) = f.exclusion {
                self.push(" EXCLUDE ");
                self.push(exclusion);
            }
        }
        self.push(")");
    }
    fn bound(&mut self, b: &Bound) {
        let following = match b {
            Bound::Current => {
                self.push("CURRENT ROW");
                return;
            }
            Bound::Unbounded(following) => {
                self.push("UNBOUNDED");
                following
            }
            Bound::Offset(e, following) => {
                self.expr(e);
                following
            }
        };
        self.push(if *following {
            " FOLLOWING"
        } else {
            " PRECEDING"
        });
    }

    fn deparse_json_ctor(&mut self, c: &Call) {
        let meta = match c.args.first() {
            Some(Expr::Literal(Literal::Text(s))) => &**s,
            _ => "",
        };
        let get = |key: &str| -> &str {
            meta.split(';')
                .find_map(|p| p.strip_prefix(key).and_then(|rest| rest.strip_prefix('=')))
                .unwrap_or("")
        };
        let has_ret = get("ret") == "1";
        let end = if has_ret {
            c.args.len().saturating_sub(1)
        } else {
            c.args.len()
        };
        let body = if c.args.len() > 1 {
            &c.args[1..end]
        } else {
            &[]
        };
        let name = c.name[0].as_str();
        self.push(&name.to_ascii_uppercase());
        self.push("(");
        match name {
            "json" | "json_scalar" | "json_serialize" => {
                if let Some(expr) = body.first() {
                    self.expr(expr);
                }
                if get("fmt") != "0" && !get("fmt").is_empty() {
                    self.push(" FORMAT JSON");
                    if get("enc") == "1" {
                        self.push(" ENCODING UTF8");
                    }
                }
                match get("uniq") {
                    "1" => self.push(" WITH UNIQUE KEYS"),
                    "2" => self.push(" WITHOUT UNIQUE KEYS"),
                    _ => {}
                }
            }
            "json_object" => {
                let vf: Vec<&str> = get("vf").split(',').collect();
                for (i, pair) in body.as_chunks::<2>().0.iter().enumerate() {
                    if i > 0 {
                        self.push(", ");
                    }
                    self.expr(&pair[0]);
                    self.push(" : ");
                    self.expr(&pair[1]);
                    if let Some(spec) = vf.get(i) {
                        let mut parts = spec.split(':');
                        if parts.next().unwrap_or("0") != "0" {
                            self.push(" FORMAT JSON");
                            if parts.next() == Some("1") {
                                self.push(" ENCODING UTF8");
                            }
                        }
                    }
                }
                if get("absent") == "1" {
                    self.push(" ABSENT ON NULL");
                }
                match get("uniq") {
                    "1" => self.push(" WITH UNIQUE"),
                    "2" => self.push(" WITHOUT UNIQUE"),
                    _ => {}
                }
            }
            "json_array" => {
                let vf: Vec<&str> = get("vf").split(',').collect();
                if get("subq") == "1" {
                    if let Some(Expr::ArraySubquery(q, _)) = body.first() {
                        self.query(q);
                    }
                    if let Some(spec) = vf.first() {
                        let mut parts = spec.split(':');
                        if parts.next().unwrap_or("0") != "0" {
                            self.push(" FORMAT JSON");
                            if parts.next() == Some("1") {
                                self.push(" ENCODING UTF8");
                            }
                        }
                    }
                } else {
                    for (i, item) in body.iter().enumerate() {
                        if i > 0 {
                            self.push(", ");
                        }
                        self.expr(item);
                        if let Some(spec) = vf.get(i) {
                            let mut parts = spec.split(':');
                            if parts.next().unwrap_or("0") != "0" {
                                self.push(" FORMAT JSON");
                                if parts.next() == Some("1") {
                                    self.push(" ENCODING UTF8");
                                }
                            }
                        }
                    }
                    if get("absent") == "0" {
                        self.push(" NULL ON NULL");
                    }
                }
            }
            "json_arrayagg" => {
                if let Some(expr) = body.first() {
                    self.expr(expr);
                }
                if get("fmt") != "0" && !get("fmt").is_empty() {
                    self.push(" FORMAT JSON");
                    if get("enc") == "1" {
                        self.push(" ENCODING UTF8");
                    }
                }
                self.order_by(&c.order);
                if get("absent") == "0" {
                    self.push(" NULL ON NULL");
                }
            }
            "json_objectagg" => {
                if body.len() >= 2 {
                    self.expr(&body[0]);
                    self.push(" : ");
                    self.expr(&body[1]);
                }
                if get("fmt") != "0" && !get("fmt").is_empty() {
                    self.push(" FORMAT JSON");
                    if get("enc") == "1" {
                        self.push(" ENCODING UTF8");
                    }
                }
                if get("absent") == "1" {
                    self.push(" ABSENT ON NULL");
                }
                match get("uniq") {
                    "1" => self.push(" WITH UNIQUE"),
                    "2" => self.push(" WITHOUT UNIQUE"),
                    _ => {}
                }
            }
            _ => {}
        }
        if has_ret && let Some(Expr::Cast(_, ty)) = c.args.last() {
            if !body.is_empty()
                || get("absent") == "1"
                || (matches!(name, "json_array" | "json_arrayagg") && get("absent") == "0")
                || matches!(get("uniq"), "1" | "2")
            {
                self.push(" ");
            }
            self.push("RETURNING ");
            self.type_name(ty);
            if get("rfmt") != "0" && !get("rfmt").is_empty() {
                self.push(" FORMAT JSON");
                if get("renc") == "1" {
                    self.push(" ENCODING UTF8");
                }
            }
        }
        self.push(")");
        if let Some(filter) = &c.filter {
            self.push(" FILTER (WHERE ");
            self.expr(filter);
            self.push(")");
        }
        if let Some(over) = &c.over {
            self.push(" OVER ");
            match over {
                Over::Named(name) => self.ident(name),
                Over::Spec(spec) => self.window(spec),
            }
        }
    }
}

fn similar_pattern<'a>(op: &str, right: &'a Expr) -> Option<&'a [Expr]> {
    match right {
        Expr::Call(c)
            if matches!(op, "~" | "!~")
                && c.special
                && c.name.as_slice() == ["similar_to_escape"] =>
        {
            Some(&c.args)
        }
        _ => None,
    }
}
