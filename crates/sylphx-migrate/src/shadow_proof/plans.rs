//! Compare planner estimates, never EXPLAIN ANALYZE. Capture both JSON plans
//! in the deterministic proof so a failed gate can be audited offline.
use super::*;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Explain {
    #[serde(rename = "Plan")]
    plan: Node,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(rename = "Node Type")]
    node_type: String,
    #[serde(rename = "Total Cost")]
    total_cost: f64,
    #[serde(rename = "Relation Name")]
    relation_name: Option<String>,
    schema: Option<String>,
    alias: Option<String>,
    #[serde(default)]
    plans: Vec<Node>,
}

type Target<'a> = (&'a str, &'a str, &'a str);
impl Node {
    fn seq_scans<'a>(
        &'a self,
        scans: &mut BTreeMap<Target<'a>, usize>,
    ) -> Result<(), ShadowDriverError> {
        if self.node_type == "Seq Scan" {
            *scans
                .entry((
                    self.schema
                        .as_deref()
                        .ok_or_else(|| ShadowDriverError::new("missing schema"))?,
                    self.relation_name
                        .as_deref()
                        .ok_or_else(|| ShadowDriverError::new("missing relation"))?,
                    self.alias
                        .as_deref()
                        .ok_or_else(|| ShadowDriverError::new("missing alias"))?,
                ))
                .or_default() += 1;
        }
        for child in &self.plans {
            child.seq_scans(scans)?;
        }
        Ok(())
    }
}

fn parse(plan: &str) -> Result<Node, ShadowDriverError> {
    let [root]: [Explain; 1] = serde_json::from_str(plan)
        .map_err(|_| ShadowDriverError::new("invalid PostgreSQL EXPLAIN JSON"))?;
    Ok(root.plan)
}

pub(super) fn capture(
    session: &mut dyn ShadowSession,
    probe: &str,
) -> Result<String, ShadowDriverError> {
    let statements = split_sql_statements(probe)?;
    let [sql] = statements.as_slice() else {
        return Err(ShadowDriverError::new("expected one workload probe"));
    };
    let mut query = sql.as_str();
    if is_explain(query)? {
        query = query[7..].trim_start();
    }
    if !query.split_ascii_whitespace().next().is_some_and(|word| {
        word.eq_ignore_ascii_case("select") || word.eq_ignore_ascii_case("with")
    }) {
        return Err(ShadowDriverError::new(
            "plan gate requires SELECT or WITH, optionally prefixed by plain EXPLAIN",
        ));
    }
    let out = session.execute(&format!("EXPLAIN (VERBOSE, FORMAT JSON) {query}"))?;
    let [row] = out.rows.as_slice() else {
        return Err(ShadowDriverError::new("missing EXPLAIN row"));
    };
    let [Some(plan)] = row.as_slice() else {
        return Err(ShadowDriverError::new("missing EXPLAIN plan"));
    };
    parse(plan)?;
    Ok(plan.clone())
}

pub(super) fn is_explain(sql: &str) -> Result<bool, ShadowDriverError> {
    let statements = split_sql_statements(sql)?;
    let [body] = statements.as_slice() else {
        return Err(ShadowDriverError::new("expected one workload probe"));
    };
    Ok(body
        .get(..7)
        .is_some_and(|word| word.eq_ignore_ascii_case("explain")))
}

pub(super) fn check(before: &str, after: &str) -> Result<(), ShadowDriverError> {
    let (before, after) = (parse(before)?, parse(after)?);
    let (mut old, mut new) = (BTreeMap::new(), BTreeMap::new());
    before.seq_scans(&mut old)?;
    after.seq_scans(&mut new)?;
    for (name, count) in new {
        if count > old.get(&name).copied().unwrap_or_default() {
            return Err(ShadowDriverError::new(format!(
                "plan regression: new Seq Scan on {name:?}"
            )));
        }
    }
    if after.total_cost > 2.0 * before.total_cost {
        return Err(ShadowDriverError::new(format!(
            "plan regression: Total Cost {} -> {} exceeds 2x",
            before.total_cost, after.total_cost
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn comments_cannot_hide_explain() {
        assert!(is_explain("/* probe */ -- test\n ; EXPLAIN SELECT 1").unwrap());
        assert!(is_explain("SELECT 1; EXPLAIN SELECT 2").is_err());
        assert!(!is_explain("SELECT 'EXPLAIN'").unwrap());
    }
    #[test]
    fn exchanged_scans_are_not_equivalent() {
        let plan = |schema: &str, alias: &str| {
            format!(
                r#"[{{"Plan":{{"Node Type":"Seq Scan","Total Cost":100,"Schema":"{schema}","Relation Name":"items","Alias":"{alias}"}}}}]"#
            )
        };
        assert!(check(&plan("a", "x"), &plan("b", "x")).is_err());
        assert!(check(&plan("a", "x"), &plan("a", "y")).is_err());
    }
    #[test]
    fn cost_threshold_and_invalid_evidence() {
        let plan = |cost| format!(r#"[{{"Plan":{{"Node Type":"Result","Total Cost":{cost}}}}}]"#);
        assert!(check(&plan(5), &plan(10)).is_ok());
        assert!(check(&plan(5), &plan(11)).is_err());
        assert!(check(&plan(5), "[]").is_err());
    }
}
