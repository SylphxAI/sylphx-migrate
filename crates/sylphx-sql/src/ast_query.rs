//! Queries, clauses and relation expressions.

use crate::{
    ast::{Ident, Item, Name, Statement, TypeName},
    ast_expr::{Expr, Window},
};
use std::num::NonZeroU32;

/// Query expression and its outer clauses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Query {
    /// Common table expressions.
    pub with: Option<With>,
    /// SELECT, VALUES or set-operation body.
    pub body: SetExpr,
    /// Query ordering.
    pub order: Vec<Order>,
    /// LIMIT count or ALL.
    pub limit: Option<Limit>,
    /// OFFSET expression.
    pub offset: Option<Expr>,
    /// Row-locking clauses.
    pub locks: Vec<Lock>,
}

/// WITH clause.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct With {
    /// Whether recursion was enabled.
    pub recursive: bool,
    /// Common table expressions in source order.
    pub ctes: Vec<Cte>,
}

/// Named common table expression.
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct Cte {
    /// Name visible to the enclosing query.
    pub name: Ident,
    /// Optional 1-based character position of the CTE name.
    pub pos: Option<NonZeroU32>,
    /// Optional 1-based character position of the OFFSET expression in the CTE query.
    pub offset_pos: Option<NonZeroU32>,
    /// Optional output column names.
    pub columns: Vec<Ident>,
    /// MATERIALIZED (true), NOT MATERIALIZED (false), or unspecified.
    pub materialized: Option<bool>,
    /// Query or data-changing statement.
    pub statement: Statement,
    /// Optional SQL:1999 / PG14+ SEARCH clause on a recursive CTE.
    pub search: Option<CteSearch>,
    /// Optional SQL:1999 / PG14+ CYCLE clause on a recursive CTE.
    pub cycle: Option<CteCycle>,
}

impl PartialEq for Cte {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.columns == other.columns
            && self.materialized == other.materialized
            && self.statement == other.statement
            && self.search == other.search
            && self.cycle == other.cycle
    }
}

/// Recursive CTE traversal ordering clause (`SEARCH {BREADTH|DEPTH} FIRST BY ... SET ...`).
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct CteSearch {
    /// Optional 1-based character position of the SEARCH keyword.
    pub pos: Option<NonZeroU32>,
    /// True for `DEPTH FIRST`, false for `BREADTH FIRST`.
    pub depth_first: bool,
    /// Sort column names evaluated at each recursion step.
    pub by: Vec<Ident>,
    /// Generated ordering column name.
    pub set: Ident,
}

impl PartialEq for CteSearch {
    fn eq(&self, other: &Self) -> bool {
        self.depth_first == other.depth_first && self.by == other.by && self.set == other.set
    }
}

/// Recursive CTE cycle detection clause (`CYCLE ... SET ... [TO ... DEFAULT ...] USING ...`).
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct CteCycle {
    /// Optional 1-based character position of the CYCLE keyword.
    pub pos: Option<NonZeroU32>,
    /// Column names checked along ancestor paths.
    pub columns: Vec<Ident>,
    /// Generated cycle marker column name.
    pub set: Ident,
    /// Optional `(cycle_mark_value, cycle_mark_default)` expressions.
    pub mark: Option<(Expr, Expr)>,
    /// Optional 1-based character position of the DEFAULT expression.
    pub default_pos: Option<NonZeroU32>,
    /// Generated path array column name.
    pub using: Ident,
}

impl PartialEq for CteCycle {
    fn eq(&self, other: &Self) -> bool {
        self.columns == other.columns
            && self.set == other.set
            && self.mark == other.mark
            && self.using == other.using
    }
}

/// Query body, before outer ordering and limiting clauses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SetExpr {
    /// SELECT specification.
    Select(Box<Select>),
    /// VALUES rows.
    Values(Vec<Vec<Expr>>),
    /// Parenthesized query.
    Nested(Box<Query>),
    /// Set operation with two inputs.
    Op(Box<SetExpr>, SetOperator, bool, Box<SetExpr>),
    /// TABLE name shorthand.
    Table(TableName),
}

/// A name used as a table source and its original token position, if parsed.
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct TableName {
    parts: Name,
    position: Option<std::num::NonZeroU32>,
}

impl TableName {
    pub(crate) fn located(parts: Name, position: std::num::NonZeroU32) -> Self {
        Self {
            parts,
            position: Some(position),
        }
    }

    /// One-based Unicode character offset of the first identifier.
    pub fn position(&self) -> Option<std::num::NonZeroU32> {
        self.position
    }
}

impl From<Name> for TableName {
    fn from(parts: Name) -> Self {
        Self {
            parts,
            position: None,
        }
    }
}

impl std::ops::Deref for TableName {
    type Target = [Ident];
    fn deref(&self) -> &[Ident] {
        &self.parts
    }
}

impl PartialEq for TableName {
    fn eq(&self, other: &Self) -> bool {
        self.parts == other.parts
    }
}

/// SQL set operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetOperator {
    /// UNION.
    Union,
    /// INTERSECT (stronger binding than UNION and EXCEPT).
    Intersect,
    /// EXCEPT.
    Except,
}

/// SELECT specification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Select {
    /// No duplicate elimination, DISTINCT, or DISTINCT ON (nonempty list).
    pub distinct: Option<SelectKeys>,
    /// Projected expressions.
    pub items: SelectItems,
    /// FROM relations and joins.
    pub from: Vec<TableRef>,
    /// WHERE predicate.
    pub filter: Option<Expr>,
    /// GROUP BY clause.
    pub group: GroupBy,
    /// HAVING predicate.
    pub having: Option<Expr>,
    /// WINDOW names and definitions.
    pub windows: Vec<(Ident, Window)>,
}

/// GROUP BY keys and optional grouping-set syntax referring to them by index.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GroupBy {
    /// Expressions in source order, including keys inside grouping sets.
    pub keys: SelectKeys,
    /// Empty for an ordinary GROUP BY clause.
    pub sets: Vec<Grouping>,
    /// Remove duplicate grouping sets (not duplicate output rows).
    pub distinct: bool,
}

impl GroupBy {
    /// Whether GROUP BY was omitted.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.sets.is_empty()
    }
}

/// A grouping element. Composite groups are units inside CUBE and ROLLUP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Grouping {
    /// A key from the surrounding GROUP BY clause.
    Key(usize),
    /// A parenthesized list (possibly empty).
    Product(Vec<Self>),
    /// Alternative grouping sets.
    Sets(Vec<Self>),
    /// Successive prefixes of the supplied grouping elements.
    Rollup(Vec<Self>),
    /// All subsets of the supplied grouping elements.
    Cube(Vec<Self>),
}

/// DISTINCT ON or GROUP BY expressions with non-semantic source positions.
#[derive(Clone, Debug, Default, Eq)]
pub struct SelectKeys(Vec<Expr>, Vec<Option<std::num::NonZeroU32>>);

// Keep the two public list types and their distinct mutable access rules.
// Only the elements, not the diagnostic positions, define semantic equality.
macro_rules! positioned_list {
    ($list:ident, $elem:ty, $items:tt, $positions:tt) => {
        impl $list {
            pub(crate) fn parsed(entries: Vec<($elem, Option<NonZeroU32>)>) -> Self {
                let (items, positions) = entries.into_iter().unzip();
                Self {
                    $items: items,
                    $positions: positions,
                }
            }

            /// One-based character position of the element, if still known.
            pub fn position(&self, index: usize) -> Option<NonZeroU32> {
                self.$positions.get(index).copied().flatten()
            }

            pub(crate) fn edit_expressions(&mut self) -> &mut [$elem] {
                &mut self.$items
            }
        }

        impl PartialEq for $list {
            fn eq(&self, other: &Self) -> bool {
                self.$items == other.$items
            }
        }

        impl FromIterator<$elem> for $list {
            fn from_iter<T: IntoIterator<Item = $elem>>(items: T) -> Self {
                Self {
                    $items: items.into_iter().collect(),
                    $positions: Vec::new(),
                }
            }
        }

        impl std::ops::Deref for $list {
            type Target = [$elem];
            fn deref(&self) -> &Self::Target {
                &self.$items
            }
        }

        impl<'a> IntoIterator for &'a $list {
            type Item = &'a $elem;
            type IntoIter = std::slice::Iter<'a, $elem>;
            fn into_iter(self) -> Self::IntoIter {
                self.$items.iter()
            }
        }
    };
}

positioned_list!(SelectKeys, Expr, 0, 1);

impl<'a> IntoIterator for &'a mut SelectKeys {
    type Item = &'a mut Expr;
    type IntoIter = std::slice::IterMut<'a, Expr>;
    fn into_iter(self) -> Self::IntoIter {
        self.1.clear();
        self.0.iter_mut()
    }
}

/// SELECT targets and optional source positions.
/// Positions do not participate in AST equality or survive mutable access.
#[derive(Clone, Debug, Eq)]
pub struct SelectItems {
    items: Vec<Item>,
    positions: Vec<Option<std::num::NonZeroU32>>,
}

positioned_list!(SelectItems, Item, items, positions);

impl SelectItems {
    /// Targets in SQL order.
    pub fn as_slice(&self) -> &[Item] {
        self
    }
}

impl std::ops::DerefMut for SelectItems {
    fn deref_mut(&mut self) -> &mut [Item] {
        self.positions.clear();
        &mut self.items
    }
}

/// ORDER BY item.
#[derive(Clone, Debug, Eq)]
pub struct Order {
    /// Sort key.
    pub expr: Expr,
    /// One-based client position of the sort expression, if parsed.
    pub position: Option<std::num::NonZeroU32>,
    /// ASC (false), DESC (true), or omitted.
    pub descending: Option<bool>,
    /// NULLS FIRST (true), NULLS LAST (false), or omitted.
    pub nulls_first: Option<bool>,
    /// A `USING` operator other than `<` or `>`, which parse as ASC and DESC.
    pub using: Option<Box<crate::ast_expr::OperatorName>>,
}

impl PartialEq for Order {
    fn eq(&self, other: &Self) -> bool {
        self.expr == other.expr
            && self.descending == other.descending
            && self.nulls_first == other.nulls_first
            && self.using == other.using
    }
}

/// LIMIT value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Limit {
    /// LIMIT ALL.
    All,
    /// SQL expression for the count.
    Count(Expr),
    /// FETCH {FIRST|NEXT} count {ROW|ROWS} WITH TIES.
    WithTies(Expr),
}

impl Limit {
    /// Returns the count expression when this bound is numeric.
    pub fn expr(&self) -> Option<&Expr> {
        match self {
            Self::All => None,
            Self::Count(e) | Self::WithTies(e) => Some(e),
        }
    }

    /// Mutable access to the count expression when this bound is numeric.
    pub fn expr_mut(&mut self) -> Option<&mut Expr> {
        match self {
            Self::All => None,
            Self::Count(e) | Self::WithTies(e) => Some(e),
        }
    }
}

/// Row locking clause.
#[derive(Clone, Debug, Eq)]
pub struct Lock {
    /// Lock strength, such as `UPDATE` or `KEY SHARE`.
    pub strength: &'static str,
    /// Optional OF targets.
    pub tables: Vec<Name>,
    /// One-based character positions of each OF target, for diagnostics.
    pub table_positions: Vec<Option<std::num::NonZeroU32>>,
    /// Optional NOWAIT or SKIP LOCKED modifier.
    pub wait: Option<&'static str>,
}

impl PartialEq for Lock {
    fn eq(&self, other: &Self) -> bool {
        self.strength == other.strength && self.tables == other.tables && self.wait == other.wait
    }
}

/// A FROM item and its left-to-right join chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TableRef {
    /// Initial relation.
    pub first: Factor,
    /// Join clauses in SQL order.
    pub joins: Vec<Join>,
}

/// TABLESAMPLE clause attached to a table factor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TableSample {
    /// Sampling method name (e.g. `system`, `bernoulli`).
    pub method: TableName,
    /// Method arguments (typically a single percentage expression).
    pub args: Vec<Expr>,
    /// Optional `REPEATABLE (seed)` expression.
    pub repeatable: Option<Box<Expr>>,
}

/// A relation that can receive an alias.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Factor {
    /// Relation expression.
    pub source: Relation,
    /// Explicit or implicit alias.
    pub alias: Option<Ident>,
    /// Alias column list.
    pub columns: Vec<Ident>,
    /// Explicitly marked LATERAL.
    pub lateral: bool,
    /// Optional `TABLESAMPLE method (args) [REPEATABLE (seed)]` clause.
    pub tablesample: Option<TableSample>,
}

/// Relation expression.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Relation {
    /// Table name; boolean denotes ONLY.
    Table(TableName, bool),
    /// Derived query.
    Query(Box<Query>),
    /// Parenthesized join or table.
    Group(Box<TableRef>),
    /// Table function.
    Function(Expr),
    /// Table functions zipped across output rows, padding shorter results with NULLs.
    RowsFrom {
        /// Functions in output column order.
        functions: Vec<RowsFromFunction>,
        /// Append the one-based ordinality column.
        ordinality: bool,
    },
    /// PG 17 SQL/JSON `JSON_TABLE(...)` relation.
    JsonTable(Box<JsonTable>),
    /// SQL/XML row-generating table expression.
    XmlTable(Box<XmlTable>),
}

/// SQL/XML `XMLTABLE` FROM item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XmlTable {
    /// Namespace URIs and prefixes; `None` denotes DEFAULT.
    pub namespaces: Vec<(Expr, Option<Ident>)>,
    /// XPath selecting the rows.
    pub row: Expr,
    /// Optional passing mechanism before the document.
    pub before: Option<XmlPassing>,
    /// XML document expression.
    pub document: Expr,
    /// Optional passing mechanism after the document.
    pub after: Option<XmlPassing>,
    /// Output columns in declaration order.
    pub columns: Vec<XmlTableColumn>,
}

/// SQL/XML passing mechanism (syntactically accepted but ignored by PostgreSQL).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XmlPassing {
    /// BY REF.
    Ref,
    /// BY VALUE.
    Value,
}

/// One XMLTABLE output column.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XmlTableColumn {
    /// One-based row number.
    Ordinality(Ident),
    /// A typed value extracted from the current row.
    Value {
        /// Output name.
        name: Ident,
        /// Result type.
        ty: Box<TypeName>,
        /// Explicit relative XPath.
        path: Option<Box<Expr>>,
        /// Expression used for an empty result.
        default: Option<Box<Expr>>,
        /// Explicit NULL (`true`) or NOT NULL (`false`).
        nullable: Option<bool>,
    },
}

/// PG 17 SQL/JSON `JSON_TABLE(...)` FROM item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsonTable {
    /// Context JSONB/JSON document expression.
    pub context_item: Expr,
    /// Row-generating JSONPath expression.
    pub path: Expr,
    /// Optional AS path_name alias.
    pub path_name: Option<Ident>,
    /// PASSING argument expressions and parameter names.
    pub passing: Vec<(Expr, Ident)>,
    /// Column definitions inside `COLUMNS (...)`.
    pub columns: Vec<JsonTableColumn>,
    /// Whether `ERROR ON ERROR` was requested (`false` = `EMPTY ON ERROR`).
    pub error_on_error: bool,
}

/// One column specification inside `JSON_TABLE ... COLUMNS (...)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsonTableColumn {
    /// `name FOR ORDINALITY`
    Ordinality(Ident),
    /// Regular or `EXISTS` / `FORMAT JSON` column.
    Regular {
        /// Column name.
        name: Ident,
        /// Declared PostgreSQL column type.
        ty: TypeName,
        /// `EXISTS` column flag.
        exists: bool,
        /// `FORMAT JSON` column flag.
        format_json: bool,
        /// Explicit `WRAPPER` or `QUOTES` clause specified (forces formatted evaluation).
        explicit_format: bool,
        /// Explicit JSONPath string, or `None` to default to `'$.<name>'`.
        path: Option<String>,
        /// Wrapper behavior for `FORMAT JSON` columns.
        wrapper: crate::ast_expr::JsonWrapper,
        /// Quotes behavior for `FORMAT JSON` columns.
        quotes: crate::ast_expr::JsonQuotes,
        /// `ON EMPTY` behavior.
        on_empty: crate::ast_expr::JsonBehavior,
        /// `ON ERROR` behavior.
        on_error: crate::ast_expr::JsonBehavior,
    },
    /// `NESTED [PATH] '...' [AS path_name] COLUMNS (...)`
    Nested {
        /// Nested JSONPath expression string.
        path: String,
        /// Optional AS path_name.
        path_name: Option<Ident>,
        /// Nested columns.
        columns: Vec<JsonTableColumn>,
    },
}

/// Table function and optional output record definition within ROWS FROM.
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct RowsFromFunction {
    /// Function invocation.
    pub function: Expr,
    /// Declared record output columns, empty if inferred from the function.
    pub columns: Vec<(Ident, TypeName)>,
    /// 1-based byte offset of the first column name in `columns`, if declared.
    pub columns_position: Option<std::num::NonZeroU32>,
}

impl PartialEq for RowsFromFunction {
    fn eq(&self, other: &Self) -> bool {
        self.function == other.function && self.columns == other.columns
    }
}

/// One join in a FROM item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Join {
    /// Join type: INNER, LEFT, RIGHT, FULL or CROSS.
    pub kind: &'static str,
    /// Right operand.
    pub right: Factor,
    /// Join qualification.
    pub condition: JoinCondition,
    /// Optional alias exposing only the columns named in USING.
    pub using_alias: Option<Ident>,
}

/// Join qualification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JoinCondition {
    /// No qualification (CROSS only).
    None,
    /// NATURAL qualification.
    Natural,
    /// ON predicate.
    On(Expr),
    /// USING column list.
    Using(Vec<Ident>),
}

impl Query {
    pub(crate) fn from_body(body: SetExpr) -> Self {
        Self {
            with: None,
            body,
            order: Vec::new(),
            limit: None,
            offset: None,
            locks: Vec::new(),
        }
    }
}
