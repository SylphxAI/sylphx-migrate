//! Single integration test harness for the data-sql crate.

use sylphx_pg_error::SqlState;
use sylphx_sql::{Statement, deparse, deparse_sql, parse_sql};

#[track_caller]
fn roundtrip(sql: &str) -> Vec<Statement> {
    let original =
        parse_sql(sql).unwrap_or_else(|err| panic!("{sql}: {err} {:?}", err.diagnostics()));
    let canonical = deparse_sql(&original);
    let second = parse_sql(&canonical)
        .unwrap_or_else(|err| panic!("{canonical}: {err} {:?}", err.diagnostics()));
    assert_eq!(second, original, "{sql}\n{canonical}");
    assert_eq!(deparse_sql(&second), canonical);
    original
}

#[track_caller]
fn one(sql: &str) -> Statement {
    let [statement] = parse_sql(sql).unwrap().try_into().unwrap();
    let round_trip = parse_sql(&deparse(&statement)).unwrap();
    assert_eq!(round_trip, std::slice::from_ref(&statement), "{sql}");
    statement
}

#[track_caller]
fn reject(cases: &[&str]) {
    for sql in cases {
        let error = parse_sql(sql).expect_err(sql);
        assert_eq!(error.code, SqlState::SYNTAX_ERROR, "{sql}: {error}");
    }
}

#[path = "cases/assignment_targets.rs"]
mod assignment_targets;
#[path = "cases/cluster_grammar.rs"]
mod cluster_grammar;
#[path = "cases/comment_grammar.rs"]
mod comment_grammar;
#[path = "cases/conformance.rs"]
mod conformance;
#[path = "cases/constraint_validation.rs"]
mod constraint_validation;
#[path = "cases/create_schema.rs"]
mod create_schema;
#[path = "cases/create_table_options.rs"]
mod create_table_options;
#[path = "cases/ctas.rs"]
mod ctas;
#[path = "cases/cte_cycle.rs"]
mod cte_cycle;
#[path = "cases/database_grammar.rs"]
mod database_grammar;
#[path = "cases/deparse_expr_shape.rs"]
mod deparse_expr_shape;
#[path = "cases/do_grammar.rs"]
mod do_grammar;
#[path = "cases/enum_grammar.rs"]
mod enum_grammar;
#[path = "cases/function_options.rs"]
mod function_options;
#[path = "cases/grouping.rs"]
mod grouping;
#[path = "cases/lateral_functions.rs"]
mod lateral_functions;
#[path = "cases/lexer_unit.rs"]
mod lexer_unit;
#[path = "cases/maintenance.rs"]
mod maintenance;
#[path = "cases/merge.rs"]
mod merge;
#[path = "cases/multi_assignment.rs"]
mod multi_assignment;
#[path = "cases/multiexpr.rs"]
mod multiexpr;
#[path = "cases/nested_derived_table.rs"]
mod nested_derived_table;
#[path = "cases/notify_grammar.rs"]
mod notify_grammar;
#[path = "cases/partial_indexes.rs"]
mod partial_indexes;
#[path = "cases/pg19_core_grammar.rs"]
mod pg19_core_grammar;
#[path = "cases/prepared.rs"]
mod prepared;
#[path = "cases/qualified_operator.rs"]
mod qualified_operator;
#[path = "cases/security_label_grammar.rs"]
mod security_label_grammar;
#[path = "cases/sequence_grammar.rs"]
mod sequence_grammar;
#[path = "cases/similar.rs"]
mod similar;
#[path = "cases/tablespace_grammar.rs"]
mod tablespace_grammar;
#[path = "cases/typed_literals.rs"]
mod typed_literals;
#[path = "cases/window_frames.rs"]
mod window_frames;
#[path = "cases/xml_constructors.rs"]
mod xml_constructors;
#[path = "cases/xmltable.rs"]
mod xmltable;
