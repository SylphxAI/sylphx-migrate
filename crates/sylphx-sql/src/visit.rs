//! Visit query expressions in place without dropping their source coordinates.
use crate::{
    Statement,
    ast_expr::{Bound, Expr, InList, JsonBehavior, Over, Window},
    ast_query::{JoinCondition, JsonTableColumn, Query, Relation, SetExpr, TableRef},
};

/// Visit each expression in a query (including nested read queries), parent first.
/// Non-query CTE statements have their own execution and binding rules.
pub fn query_expressions<E>(
    query: &mut Query,
    visit: &mut dyn FnMut(&mut Expr) -> Result<(), E>,
) -> Result<(), E> {
    if let Some(with) = &mut query.with {
        for cte in &mut with.ctes {
            if let Statement::Query(q) = &mut cte.statement {
                query_expressions(q, visit)?;
            }
            if let Some(cycle) = &mut cte.cycle
                && let Some((val, def)) = &mut cycle.mark
            {
                each([val, def], visit)?;
            }
        }
    }
    body(&mut query.body, visit)?;
    for key in &mut query.order {
        scalar_expression(&mut key.expr, visit)?;
    }
    if let Some(limit) = &mut query.limit
        && let Some(limit) = limit.expr_mut()
    {
        scalar_expression(limit, visit)?;
    }
    each(&mut query.offset, visit)
}

type Visitor<'a, E> = dyn FnMut(&mut Expr) -> Result<(), E> + 'a;

fn body<E>(body: &mut SetExpr, visit: &mut Visitor<'_, E>) -> Result<(), E> {
    match body {
        SetExpr::Select(select) => {
            each(
                select
                    .items
                    .edit_expressions()
                    .iter_mut()
                    .map(|i| &mut i.expr),
                visit,
            )?;
            for source in &mut select.from {
                table(source, visit)?;
            }
            each(&mut select.filter, visit)?;
            each(&mut select.having, visit)?;
            each(select.group.keys.edit_expressions(), visit)?;
            if let Some(keys) = &mut select.distinct {
                each(keys.edit_expressions(), visit)?;
            }
            for (_, spec) in &mut select.windows {
                window(spec, visit)?;
            }
            Ok(())
        }
        SetExpr::Values(rows) => each(rows.iter_mut().flatten(), visit),
        SetExpr::Nested(q) => query_expressions(q, visit),
        SetExpr::Op(left, _, _, right) => {
            self::body(left, visit)?;
            self::body(right, visit)
        }
        SetExpr::Table(_) => Ok(()),
    }
}

fn table<E>(source: &mut TableRef, visit: &mut Visitor<'_, E>) -> Result<(), E> {
    for factor in
        std::iter::once(&mut source.first).chain(source.joins.iter_mut().map(|j| &mut j.right))
    {
        match &mut factor.source {
            Relation::Table(..) => (),
            Relation::Query(q) => query_expressions(q, visit)?,
            Relation::Group(t) => table(t, visit)?,
            Relation::Function(e) => scalar_expression(e, visit)?,
            Relation::RowsFrom { functions, .. } => {
                each(functions.iter_mut().map(|f| &mut f.function), visit)?
            }
            Relation::XmlTable(xt) => {
                each(xt.namespaces.iter_mut().map(|(uri, _)| uri), visit)?;
                each([&mut xt.row, &mut xt.document], visit)?;
                for col in &mut xt.columns {
                    if let crate::ast_query::XmlTableColumn::Value { path, default, .. } = col {
                        each(path.as_deref_mut(), visit)?;
                        each(default.as_deref_mut(), visit)?;
                    }
                }
            }
            Relation::JsonTable(jt) => {
                each([&mut jt.context_item, &mut jt.path], visit)?;
                each(jt.passing.iter_mut().map(|(arg, _)| arg), visit)?;
                walk_jt_cols(&mut jt.columns, visit)?;
            }
        }
    }
    for join in &mut source.joins {
        if let JoinCondition::On(e) = &mut join.condition {
            scalar_expression(e, visit)?;
        }
    }
    Ok(())
}

fn walk_jt_cols<E>(cols: &mut [JsonTableColumn], visit: &mut Visitor<'_, E>) -> Result<(), E> {
    for col in cols {
        match col {
            JsonTableColumn::Ordinality(_) => (),
            JsonTableColumn::Regular {
                on_empty, on_error, ..
            } => json_defaults(on_empty, on_error, visit)?,
            JsonTableColumn::Nested { columns, .. } => walk_jt_cols(columns, visit)?,
        }
    }
    Ok(())
}

fn json_defaults<E>(
    on_empty: &mut JsonBehavior,
    on_error: &mut JsonBehavior,
    visit: &mut Visitor<'_, E>,
) -> Result<(), E> {
    for behavior in [on_empty, on_error] {
        if let JsonBehavior::Default(e) = behavior {
            scalar_expression(e, visit)?;
        }
    }
    Ok(())
}

fn each<'a, E>(
    values: impl IntoIterator<Item = &'a mut Expr>,
    visit: &mut Visitor<'_, E>,
) -> Result<(), E> {
    for e in values {
        scalar_expression(e, visit)?;
    }
    Ok(())
}

fn window<E>(spec: &mut Window, visit: &mut Visitor<'_, E>) -> Result<(), E> {
    each(
        spec.partition
            .iter_mut()
            .chain(spec.order.iter_mut().map(|o| &mut o.expr)),
        visit,
    )?;
    if let Some(frame) = &mut spec.frame {
        for bound in std::iter::once(&mut frame.start).chain(&mut frame.end) {
            if let Bound::Offset(e, _) = bound {
                scalar_expression(e, visit)?;
            }
        }
    }
    Ok(())
}

/// Visit a scalar expression and all its descendants in place, parent first.
pub fn scalar_expression<E>(
    expr: &mut Expr,
    visit: &mut dyn FnMut(&mut Expr) -> Result<(), E>,
) -> Result<(), E> {
    visit(expr)?;
    use Expr::*;
    match expr {
        Name(_) | Star(_) | Literal(_) | TypedLiteral(..) | Parameter(_) | Special(..)
        | Default => Ok(()),
        XmlParse { value, .. } => scalar_expression(value, visit),
        XmlForest(values) => each(values.iter_mut().map(|item| &mut item.expr), visit),
        XmlElement(element) => each(
            element
                .attributes
                .iter_mut()
                .map(|item| &mut item.expr)
                .chain(&mut element.content),
            visit,
        ),
        Array(items) | Row(items) => each(items, visit),
        Unary(_, arg) | Cast(arg, _) | Collate(arg, _) | Is(arg, ..) | Field(arg, _) => {
            scalar_expression(arg, visit)
        }
        ArraySubscript(base, items) => {
            scalar_expression(base, visit)?;
            for item in items {
                each(
                    item.lower.as_mut().into_iter().chain(item.upper.as_mut()),
                    visit,
                )?;
            }
            Ok(())
        }
        Subscript(l, r)
        | Binary(l, _, r)
        | DistinctFrom(l, _, r)
        | QuantifiedArray(l, _, r)
        | Overlaps(l, r) => each([l.as_mut(), r.as_mut()], visit),
        QuantifiedQuery(l, _, rhs) => {
            scalar_expression(l, visit)?;
            query_expressions(&mut rhs.query, visit)
        }
        CustomOperator(left, _, right) => each(
            left.iter_mut().map(Box::as_mut).chain([right.as_mut()]),
            visit,
        ),
        Between(arg, _, l, r) | BetweenSymmetric(arg, _, l, r) => {
            each([arg.as_mut(), l.as_mut(), r.as_mut()], visit)
        }
        Like(arg, _, _, pat, escape) => each(
            [arg.as_mut(), pat.as_mut()]
                .into_iter()
                .chain(escape.as_deref_mut()),
            visit,
        ),
        Case(case) => each(
            case.operand
                .iter_mut()
                .chain(case.branches.iter_mut().flat_map(|(w, t)| [w, t]))
                .chain(case.fallback.iter_mut()),
            visit,
        ),
        In(arg, _, list) => {
            scalar_expression(arg, visit)?;
            match list.as_mut() {
                InList::List(items) => each(items, visit),
                InList::Query(q) => query_expressions(&mut q.query, visit),
            }
        }
        Call(call) => {
            each(
                call.args
                    .iter_mut()
                    .chain(call.order.iter_mut().map(|o| &mut o.expr))
                    .chain(&mut call.filter),
                visit,
            )?;
            if let Some(Over::Spec(spec)) = &mut call.over {
                window(spec, visit)?;
            }
            Ok(())
        }
        JsonSql(js) => {
            each([&mut js.context_item, &mut js.path], visit)?;
            each(js.passing.iter_mut().map(|(arg, _)| arg), visit)?;
            json_defaults(&mut js.on_empty, &mut js.on_error, visit)
        }
        Exists(q) | ArraySubquery(q, _) => query_expressions(q, visit),
        Subquery(q) => query_expressions(&mut q.query, visit),
        Variadic(arg) => scalar_expression(&mut arg.expr, visit),
    }
}
