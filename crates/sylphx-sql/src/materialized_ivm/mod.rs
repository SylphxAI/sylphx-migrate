//! Lower positional materialized-view keys for incremental aggregation.
//!
//! The full SELECT evaluator binds ordinals against the projection, but the
//! incremental compiler evaluates keys directly on signed input rows. A literal
//! there is a constant, not an input slot, and cannot match the projected key.
use crate::{
    ast_expr::{Expr, Literal},
    ast_query::{Query, SetExpr},
};

/// Resolve only simple column projections. Never duplicate arbitrary expressions
/// (especially volatile calls), guess alias bindings, or count through stars.
pub(crate) fn resolve_group_keys(query: &mut Query) {
    let SetExpr::Select(select) = &mut query.body else {
        return;
    };
    let keys = &mut select.group;
    if keys.keys.is_empty() || !keys.sets.is_empty() || select.having.is_some() {
        return;
    }
    let items = &select.items;
    let mut aggregate = false;
    for item in items.as_slice() {
        match &item.expr {
            Expr::Name(_) => {}
            Expr::Call(call)
                if matches!(call.name.last().map(String::as_str), Some("count" | "sum"))
                    && !call.distinct
                    && call.filter.is_none()
                    && call.over.is_none() =>
            {
                aggregate = true
            }
            _ => return,
        }
    }
    if !aggregate {
        return;
    }
    // Validate the entire key before changing the AST. Invalid positions and
    // references to aggregate outputs must retain normal binder diagnostics.
    let column = |n: &str| {
        let slot = n.parse::<usize>().ok()?.checked_sub(1)?;
        match &items.get(slot)?.expr {
            Expr::Name(name) => Some(name),
            _ => None,
        }
    };
    for key in &keys.keys {
        match key {
            Expr::Name(_) => {}
            Expr::Literal(Literal::Integer(n)) if column(n).is_some() => {}
            _ => return,
        }
    }
    for key in keys.keys.edit_expressions() {
        if let Expr::Literal(Literal::Integer(n)) = key {
            *key = Expr::Name(column(n).expect("validated group ordinal").clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{ast::Statement, ast_ddl::Ddl, ast_query::Query, parser::parse_sql};

    fn query(sql: &str) -> Box<Query> {
        match parse_sql(sql).unwrap().pop().unwrap() {
            Statement::Query(q) => q,
            Statement::Ddl(ddl) => match *ddl {
                Ddl::MaterializedView(_, _, q, ..) => q,
                _ => panic!("expected materialized view"),
            },
            _ => panic!("expected query"),
        }
    }

    #[test]
    fn composite_keys_match_explicit_delta_plan_inputs() {
        for aggregate in ["count(*)", "count(t.v)", "sum(t.v)", "count(*), sum(t.v)"] {
            let select = format!("SELECT t.b AS bucket, t.a, {aggregate} FROM t GROUP BY");
            for (positions, names) in [("2,1", "t.a,t.b"), ("1,2", "t.b,t.a"), ("t.a,1", "t.a,t.b")]
            {
                assert_eq!(
                    query(&format!(
                        "CREATE MATERIALIZED VIEW m WITH (ivm='eager') AS {select} {positions}"
                    )),
                    query(&format!("{select} {names}"))
                );
            }
        }
    }

    #[test]
    fn binder_dependent_keys_keep_original_ordinals() {
        for select in [
            "SELECT k, sum(v) FROM t GROUP BY 1, 0",
            "SELECT k, sum(v) FROM t GROUP BY 1, 3",
            "SELECT k, sum(v) FROM t GROUP BY 1, 2",
            "SELECT k, *, count(*) FROM t GROUP BY 1",
            "SELECT random(), count(*) FROM t GROUP BY 1",
            "SELECT k, count(DISTINCT v) FROM t GROUP BY 1",
        ] {
            assert_eq!(
                query(&format!("CREATE MATERIALIZED VIEW m AS {select}")),
                query(select)
            );
        }
    }
}
