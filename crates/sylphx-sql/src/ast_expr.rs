//! Expressions and window specifications.

use crate::{
    ast::{Ident, Name, TypeName},
    ast_query::{Order, Query},
};

use std::{num::NonZeroU32, ops::Deref};

/// Decoded SQL string and optional position in its original query.
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct TextLiteral {
    value: Box<str>,
    position: Option<NonZeroU32>,
    bound: Option<Box<sylphx_pg_error::Datum>>,
}

impl TextLiteral {
    pub(crate) fn located(value: String, position: NonZeroU32) -> Self {
        Self {
            value: value.into_boxed_str(),
            position: Some(position),
            bound: None,
        }
    }

    /// Return the value of this literal if decoded during statement preparation.
    pub fn bound(&self) -> Option<&sylphx_pg_error::Datum> {
        self.bound.as_deref()
    }

    /// Retain the decoded value rather than performing type input again on execution.
    pub fn bind(&mut self, value: sylphx_pg_error::Datum) {
        self.bound = Some(Box::new(value));
    }

    /// One-based character position of the original string token, if parsed.
    pub fn position(&self) -> Option<NonZeroU32> {
        self.position
    }
}

impl Deref for TextLiteral {
    type Target = str;

    fn deref(&self) -> &str {
        &self.value
    }
}

impl PartialEq for TextLiteral {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value && self.bound == other.bound
    }
}

impl PartialEq<str> for TextLiteral {
    fn eq(&self, other: &str) -> bool {
        self.value.as_ref() == other
    }
}

impl From<String> for TextLiteral {
    fn from(value: String) -> Self {
        Self {
            value: value.into_boxed_str(),
            position: None,
            bound: None,
        }
    }
}

impl From<&str> for TextLiteral {
    fn from(value: &str) -> Self {
        Self {
            value: value.into(),
            position: None,
            bound: None,
        }
    }
}

/// Syntax literals retain numeric precision until the binder selects a type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Literal {
    /// SQL NULL.
    Null,
    /// Boolean constant.
    Boolean(bool),
    /// Integer spelling with digit separators removed.
    Integer(String),
    /// Decimal or exponent spelling with digit separators removed.
    Numeric(String),
    /// Decoded text.
    Text(TextLiteral),
    /// Binary bit-string contents.
    Bits(String),
    /// Hexadecimal bit-string contents.
    Hex(String),
}

impl Literal {
    /// Returns the shared datum for unambiguously typed text, boolean and null
    /// constants. Numeric and bit-string conversion requires type resolution.
    pub fn intrinsic_datum(&self) -> Option<sylphx_pg_error::Datum> {
        match self {
            Self::Null => Some(sylphx_pg_error::Datum::Null),
            Self::Boolean(value) => Some(sylphx_pg_error::Datum::Bool(*value)),
            Self::Text(value) => Some(sylphx_pg_error::Datum::Text(value.to_string())),
            _ => None,
        }
    }
}

/// A column name and its original source position, if parsed.
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Debug, Eq)]
pub struct ColumnName {
    parts: Name,
    position: Option<NonZeroU32>,
    slot: Option<NonZeroU32>,
}

impl ColumnName {
    pub(crate) fn located(parts: Name, position: NonZeroU32) -> Self {
        Self {
            parts,
            position: Some(position),
            slot: None,
        }
    }

    /// One-based Unicode character offset of the first identifier.
    pub fn position(&self) -> Option<NonZeroU32> {
        self.position
    }

    /// A column selected positionally by the relational binder (e.g. star expansion).
    pub fn bound(parts: Name, slot: usize) -> Self {
        Self {
            parts,
            position: None,
            slot: NonZeroU32::new(u32::try_from(slot + 1).expect("bound column slot fits u32")),
        }
    }

    /// The pre-resolved input slot, absent in parsed SQL.
    pub fn slot(&self) -> Option<usize> {
        self.slot.map(|slot| slot.get() as usize - 1)
    }

    /// Qualified name components.
    pub fn as_slice(&self) -> &[Ident] {
        &self.parts
    }
}

impl From<Name> for ColumnName {
    fn from(parts: Name) -> Self {
        Self {
            parts,
            position: None,
            slot: None,
        }
    }
}

impl Deref for ColumnName {
    type Target = [Ident];
    fn deref(&self) -> &[Ident] {
        self.as_slice()
    }
}

impl PartialEq for ColumnName {
    fn eq(&self, other: &Self) -> bool {
        self.parts == other.parts && self.slot == other.slot
    }
}

/// Required SQL/XML input form for XMLPARSE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XmlOption {
    /// A complete XML document.
    Document,
    /// XML content, possibly a fragment.
    Content,
}

/// Explicit XMLPARSE whitespace clause.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XmlWhitespace {
    /// PRESERVE WHITESPACE.
    Preserve,
    /// STRIP WHITESPACE.
    Strip,
}

/// `XMLELEMENT(NAME label [, XMLATTRIBUTES(...)] [, content ...])`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XmlElement {
    /// Element name, a PostgreSQL column label rather than a string.
    pub name: Ident,
    /// Attribute expressions with optional explicit names.
    pub attributes: Vec<crate::ast::Item>,
    /// Content expressions in source order.
    pub content: Vec<Expr>,
}

/// SQL expression prior to name and type binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Expr {
    /// Column or other name reference.
    Name(ColumnName),
    /// `*` with an optional qualifier.
    Star(Name),
    /// Literal constant.
    Literal(Literal),
    /// Decoded string with a prefix type name, e.g. `integer '42'`.
    TypedLiteral(TextLiteral, Box<TypeName>),
    /// One-based parameter index.
    Parameter(u32),
    /// SQL value function such as CURRENT_TIMESTAMP, with optional precision.
    Special(crate::token::Keyword, Option<String>),
    /// DML DEFAULT placeholder.
    Default,
    /// Prefix operator and operand.
    Unary(&'static str, Box<Expr>),
    /// Left operand, operator and right operand.
    Binary(Box<Expr>, InfixOperator, Box<Expr>),
    /// A custom-precedence infix or prefix operator, with a diagnostic location.
    CustomOperator(Option<Box<Expr>>, Box<OperatorName>, Box<Expr>),
    /// Scalar comparison to ANY or ALL elements of an array.
    QuantifiedArray(Box<Expr>, Box<QuantifiedOp>, Box<Expr>),
    /// Comparison to ANY or ALL of the rows returned by a subquery.
    QuantifiedQuery(Box<Expr>, Box<QuantifiedOp>, Sublink),
    /// Operand and destination type; CAST and `::` share the same node.
    Cast(Box<Expr>, Box<TypeName>),
    /// Operand and explicit collation name (with `COLLATE` keyword position).
    Collate(Box<Expr>, ColumnName),
    /// Array or other subscriptable operand and index (not a slice).
    Subscript(Box<Expr>, Box<Expr>),
    /// Multidimensional array subscripting and/or slicing (`a[2][1]`, `a[1:3]`).
    ArraySubscript(Box<Expr>, Vec<ArraySlice>),
    /// Composite field selection on an expression, e.g. `$1.name` or `(expr).field`.
    Field(Box<Expr>, Ident),
    /// SQL CASE.
    Case(Box<Case>),
    /// Operand, optional negation, and `NULL`/`TRUE`/`FALSE`/`UNKNOWN` test.
    Is(Box<Expr>, bool, &'static str),
    /// Null-safe comparison, negated for IS NOT DISTINCT FROM.
    DistinctFrom(Box<Expr>, bool, Box<Expr>),
    /// Operand, optional negation, and list or subquery operand.
    In(Box<Expr>, bool, Box<InList>),
    /// Operand, optional negation, lower and upper bounds.
    Between(Box<Expr>, bool, Box<Expr>, Box<Expr>),
    /// A BETWEEN predicate that matches either ordering of the bounds.
    BetweenSymmetric(Box<Expr>, bool, Box<Expr>, Box<Expr>),
    /// OVERLAPS between two pairs of datetime endpoints or start/duration values.
    Overlaps(Box<Expr>, Box<Expr>),
    /// An explicit VARIADIC final call argument (array instead of expanded elements).
    Variadic(VariadicArg),
    /// Operand, optional negation, LIKE or ILIKE, pattern, and optional escape.
    Like(Box<Expr>, bool, bool, Box<Expr>, Option<Box<Expr>>),
    /// EXISTS subquery.
    Exists(Box<Query>),
    /// Scalar subquery.
    Subquery(Sublink),
    /// Collect a one-column subquery into a PostgreSQL array.
    ArraySubquery(Box<Query>, std::num::NonZeroU32),
    /// XMLPARSE with its required input form and optional whitespace clause.
    XmlParse {
        /// DOCUMENT or CONTENT.
        form: XmlOption,
        /// Expression supplying the XML text.
        value: Box<Expr>,
        /// Omission is distinct from an explicit STRIP WHITESPACE.
        whitespace: Option<XmlWhitespace>,
    },
    /// SQL/XML element constructor with optional attributes and content.
    XmlElement(Box<XmlElement>),
    /// SQL/XML forest; each expression may have an explicit XML name.
    XmlForest(Vec<crate::ast::Item>),
    /// Function call, optionally a filtered or windowed aggregate.
    Call(Box<Call>),
    /// PG 17 SQL/JSON scalar expression (`JSON_EXISTS`, `JSON_VALUE`, `JSON_QUERY`).
    JsonSql(Box<JsonSqlExpr>),
    /// Array constructor.
    Array(Vec<Expr>),
    /// Row constructor, including tuple shorthand.
    Row(Vec<Expr>),
}

/// Source byte positions (1-based) for SQL/JSON scalar diagnostics.
/// Source coordinates do not participate in semantic AST equality.
#[derive(Clone, Copy, Debug, Eq)]
pub struct JsonSqlSpans {
    /// Position of the `JSON_EXISTS` / `JSON_VALUE` / `JSON_QUERY` keyword.
    pub keyword: std::num::NonZeroU32,
    /// Position of the path expression.
    pub path: std::num::NonZeroU32,
    /// Position of `FORMAT` in `RETURNING ... FORMAT JSON`.
    pub returning_format: Option<std::num::NonZeroU32>,
    /// Position of the `ON EMPTY` behavior keyword (`DEFAULT`, `EMPTY`, etc.).
    pub on_empty: Option<std::num::NonZeroU32>,
    /// Position of the `ON EMPTY` `DEFAULT` expression.
    pub on_empty_expr: Option<std::num::NonZeroU32>,
    /// Position of the `ON ERROR` behavior keyword (`DEFAULT`, `EMPTY`, etc.).
    pub on_error: Option<std::num::NonZeroU32>,
    /// Position of the `ON ERROR` `DEFAULT` expression.
    pub on_error_expr: Option<std::num::NonZeroU32>,
}

impl PartialEq for JsonSqlSpans {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

/// PG 17 SQL/JSON scalar expression (`JSON_EXISTS`, `JSON_VALUE`, `JSON_QUERY`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsonSqlExpr {
    /// Function kind (`EXISTS`, `VALUE`, or `QUERY`).
    pub kind: JsonSqlKind,
    /// Target JSONB/JSON document expression.
    pub context_item: Expr,
    /// JSONPath string expression.
    pub path: Expr,
    /// Optional AS path_name alias.
    pub path_name: Option<Ident>,
    /// Optional PASSING variables (`(expr, ident)` pairs).
    pub passing: Vec<(Expr, Ident)>,
    /// Optional RETURNING data type.
    pub returning: Option<Box<TypeName>>,
    /// Whether `FORMAT JSON` was specified on the `RETURNING` clause.
    pub returning_format_json: bool,
    /// Array wrapper behavior (`JSON_QUERY`).
    pub wrapper: JsonWrapper,
    /// Quotes behavior (`JSON_QUERY`).
    pub quotes: JsonQuotes,
    /// Behavior when result is empty.
    pub on_empty: JsonBehavior,
    /// Behavior on evaluation error.
    pub on_error: JsonBehavior,
    /// Source positions for PostgreSQL caret diagnostics.
    pub spans: JsonSqlSpans,
}

/// Kind of SQL/JSON scalar expression.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonSqlKind {
    /// `JSON_EXISTS`
    Exists,
    /// `JSON_VALUE`
    Value,
    /// `JSON_QUERY`
    Query,
}

/// Array wrapper behavior for `JSON_QUERY` / `JSON_TABLE`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JsonWrapper {
    /// `WITHOUT [ARRAY] WRAPPER`
    #[default]
    Without,
    /// `WITH CONDITIONAL [ARRAY] WRAPPER`
    Conditional,
    /// `WITH [UNCONDITIONAL] [ARRAY] WRAPPER`
    Unconditional,
}

/// Quote behavior for `JSON_QUERY` / `JSON_TABLE`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JsonQuotes {
    /// `KEEP QUOTES`
    #[default]
    Keep,
    /// `OMIT QUOTES`
    Omit,
}

/// `ON EMPTY` / `ON ERROR` fallback clause.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum JsonBehavior {
    /// Use PostgreSQL's default handler for the expression.
    #[default]
    DefaultBehavior,
    /// `NULL`
    Null,
    /// `ERROR`
    Error,
    /// `EMPTY` / `EMPTY ARRAY`
    EmptyArray,
    /// `EMPTY OBJECT`
    EmptyObject,
    /// `TRUE` (`JSON_EXISTS`)
    True,
    /// `FALSE` (`JSON_EXISTS`)
    False,
    /// `UNKNOWN` (`JSON_EXISTS`)
    Unknown,
    /// `DEFAULT <expr>`
    Default(Box<Expr>),
}

/// The array expression and diagnostic position of an explicit VARIADIC argument.
#[derive(Clone, Debug, Eq)]
pub struct VariadicArg {
    /// Expression following VARIADIC.
    pub expr: Box<Expr>,
    /// One-based character position of the argument expression.
    pub position: NonZeroU32,
}

impl PartialEq for VariadicArg {
    fn eq(&self, other: &Self) -> bool {
        self.expr == other.expr
    }
}

/// A bare infix operator and its one-based character position in the query.
/// The position is diagnostic metadata, not part of expression equality.
#[derive(Clone, Debug, Eq)]
pub struct InfixOperator {
    symbol: String,
    position: NonZeroU32,
}

impl InfixOperator {
    pub(crate) fn new(symbol: String, position: NonZeroU32) -> Self {
        Self { symbol, position }
    }

    /// The operator spelling, as normalized by the parser.
    pub fn as_str(&self) -> &str {
        &self.symbol
    }

    /// One-based character position of the operator token.
    pub fn position(&self) -> NonZeroU32 {
        self.position
    }
}

impl From<&str> for InfixOperator {
    fn from(symbol: &str) -> Self {
        Self::from(symbol.to_owned())
    }
}

impl From<String> for InfixOperator {
    fn from(symbol: String) -> Self {
        Self::new(symbol, NonZeroU32::MIN)
    }
}

impl Deref for InfixOperator {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for InfixOperator {
    fn eq(&self, other: &Self) -> bool {
        self.symbol == other.symbol
    }
}

impl PartialEq<str> for InfixOperator {
    fn eq(&self, other: &str) -> bool {
        self.symbol == other
    }
}

impl std::fmt::Display for InfixOperator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A custom-precedence symbolic operator, optionally written `OPERATOR(...)`.
#[derive(Clone, Debug, Eq)]
pub struct OperatorName {
    /// A schema name if explicitly specified.
    pub schema: Option<Ident>,
    /// The operator symbol.
    pub symbol: String,
    /// Whether the operator was written using `OPERATOR(...)` syntax.
    pub explicit: bool,
    /// One-based character position of the symbol or `OPERATOR` keyword.
    pub position: NonZeroU32,
}

impl PartialEq for OperatorName {
    fn eq(&self, other: &Self) -> bool {
        self.symbol == other.symbol
            && self.schema == other.schema
            && self.explicit == other.explicit
    }
}

/// The operator and quantifier in a scalar array comparison.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuantifiedOp {
    /// Comparison spelling and optional schema.
    pub operator: OperatorName,
    /// `ALL` rather than `ANY` / `SOME`.
    pub all: bool,
}

/// CASE expression branches.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Case {
    /// Optional operand for simple CASE.
    pub operand: Option<Expr>,
    /// WHEN and THEN pairs in source order.
    pub branches: Vec<(Expr, Expr)>,
    /// Optional ELSE branch.
    pub fallback: Option<Expr>,
}

/// An `IN (...)` expression list that retains the `IN` keyword's source position.
#[derive(Clone, Debug, Default)]
pub struct ExprList {
    /// Items inside `IN (...)`.
    pub items: Vec<Expr>,
    /// One-based byte offset of the `IN` keyword when parsed from SQL.
    pub position: Option<NonZeroU32>,
}

impl ExprList {
    /// Construct an expression list with a source position.
    pub fn with_position(items: Vec<Expr>, position: NonZeroU32) -> Self {
        Self {
            items,
            position: Some(position),
        }
    }

    /// Return the 1-based byte offset of the `IN` keyword, if available.
    pub fn position(&self) -> Option<NonZeroU32> {
        self.position
    }
}

impl PartialEq for ExprList {
    fn eq(&self, other: &Self) -> bool {
        self.items == other.items
    }
}

impl Eq for ExprList {}

impl std::ops::Deref for ExprList {
    type Target = [Expr];
    fn deref(&self) -> &[Expr] {
        &self.items
    }
}

impl std::ops::DerefMut for ExprList {
    fn deref_mut(&mut self) -> &mut [Expr] {
        &mut self.items
    }
}

impl From<Vec<Expr>> for ExprList {
    fn from(items: Vec<Expr>) -> Self {
        Self {
            items,
            position: None,
        }
    }
}

impl FromIterator<Expr> for ExprList {
    fn from_iter<T: IntoIterator<Item = Expr>>(iter: T) -> Self {
        Self::from(iter.into_iter().collect::<Vec<_>>())
    }
}

impl<'a> IntoIterator for &'a ExprList {
    type Item = &'a Expr;
    type IntoIter = std::slice::Iter<'a, Expr>;
    fn into_iter(self) -> Self::IntoIter {
        self.items.iter()
    }
}

impl<'a> IntoIterator for &'a mut ExprList {
    type Item = &'a mut Expr;
    type IntoIter = std::slice::IterMut<'a, Expr>;
    fn into_iter(self) -> Self::IntoIter {
        self.items.iter_mut()
    }
}

/// Right side of the IN predicate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InList {
    /// Literal expression list.
    List(ExprList),
    /// Subquery.
    Query(Sublink),
}

/// A subquery and its source occurrence. Clones retain the occurrence.
#[derive(Clone, Debug, Eq)]
pub struct Sublink {
    /// The enclosed query.
    pub query: Box<Query>,
    /// One-based offset of the IN keyword or scalar opening parenthesis.
    pub position: NonZeroU32,
}

impl PartialEq for Sublink {
    fn eq(&self, other: &Self) -> bool {
        self.query == other.query
    }
}

/// Function invocation and its optional aggregate/window clauses.
#[derive(Clone, Debug)]
pub struct Call {
    /// Qualified function name.
    pub name: Name,
    /// One-based Unicode character offset of the call in the parsed SQL.
    pub position: std::num::NonZeroU32,
    /// Whether this is special SQL syntax rather than a catalog function.
    /// EXTRACT arguments are [text field, source]; AT TIME ZONE uses the name
    /// timezone with [zone, source] arguments. AT LOCAL takes just the source.
    pub special: bool,
    /// DISTINCT argument modifier.
    pub distinct: bool,
    /// Arguments or a single star.
    pub args: Vec<Expr>,
    /// Names of trailing named arguments, in source order.
    pub arg_names: Vec<String>,
    /// Aggregate-local ordering.
    pub order: Vec<Order>,
    /// True when `order` came from `WITHIN GROUP (ORDER BY ...)`.
    pub within_group: bool,
    /// Aggregate FILTER predicate.
    pub filter: Option<Expr>,
    /// Explicit null treatment for value window functions.
    pub null_treatment: Option<NullTreatment>,
    /// Named or inline window specification.
    pub over: Option<Over>,
}

// Source coordinates are diagnostic metadata, not expression identity (GROUP BY,
// ORDER BY and deparsed expressions can refer to the same call at other offsets).
impl PartialEq for Call {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.special == other.special
            && self.distinct == other.distinct
            && self.args == other.args
            && self.arg_names == other.arg_names
            && self.order == other.order
            && self.within_group == other.within_group
            && self.filter == other.filter
            && self.null_treatment == other.null_treatment
            && self.over == other.over
    }
}

impl Eq for Call {}

impl Call {
    pub(crate) fn sql_syntax(name: &str, args: Vec<Expr>, position: NonZeroU32) -> Expr {
        Expr::Call(Self::simple(vec![name.into()], args, position, true))
    }

    pub(crate) fn simple(
        name: Name,
        args: Vec<Expr>,
        position: NonZeroU32,
        special: bool,
    ) -> Box<Self> {
        Box::new(Self {
            name,
            position,
            special,
            distinct: false,
            args,
            arg_names: Vec::new(),
            order: Vec::new(),
            within_group: false,
            filter: None,
            null_treatment: None,
            over: None,
        })
    }
}

/// Treatment of NULL arguments in window value functions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NullTreatment {
    /// Include NULL arguments (the default).
    Respect,
    /// Count only non-NULL arguments.
    Ignore,
}

/// One `[index]` or `[lower:upper]` entry inside a multidimensional or slice subscript.
#[derive(Clone, Debug, Eq)]
pub struct ArraySlice {
    /// Optional lower/single subscript expression.
    pub lower: Option<Expr>,
    /// Optional upper bound expression for slice notation `[lo:hi]`.
    pub upper: Option<Expr>,
    /// True when `:` was written (even if both bounds were omitted, e.g. `[:]`).
    pub is_slice: bool,
    /// Diagnostic position of the upper (or lower/single) subscript expression.
    pub position: Option<std::num::NonZeroU32>,
}

impl PartialEq for ArraySlice {
    fn eq(&self, other: &Self) -> bool {
        self.lower == other.lower && self.upper == other.upper && self.is_slice == other.is_slice
    }
}

/// Window reference following OVER.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Over {
    /// Reference to a WINDOW clause by name.
    Named(String),
    /// Inline window definition.
    Spec(Window),
}

/// Inside a parenthesized window specification.
#[derive(Clone, Debug, Eq)]
pub struct Window {
    /// Optional inherited window name.
    pub inherit: Option<String>,
    /// PARTITION BY expressions.
    pub partition: Vec<Expr>,
    /// Window ordering.
    pub order: Vec<Order>,
    /// Frame mode and boundaries.
    pub frame: Option<Box<Frame>>,
    /// 1-based source position of `(` or window name for diagnostics.
    pub position: Option<NonZeroU32>,
}

impl PartialEq for Window {
    fn eq(&self, other: &Self) -> bool {
        self.inherit == other.inherit
            && self.partition == other.partition
            && self.order == other.order
            && self.frame == other.frame
    }
}

/// ROWS, RANGE or GROUPS frame.
#[derive(Clone, Debug, Eq)]
pub struct Frame {
    /// `ROWS`, `RANGE` or `GROUPS`.
    pub unit: &'static str,
    /// Starting boundary.
    pub start: Bound,
    /// Ending boundary in BETWEEN syntax.
    pub end: Option<Bound>,
    /// Frame exclusion, if specified.
    pub exclusion: Option<&'static str>,
    /// 1-based source position of start boundary.
    pub start_pos: Option<NonZeroU32>,
    /// 1-based source position of end boundary.
    pub end_pos: Option<NonZeroU32>,
}

impl PartialEq for Frame {
    fn eq(&self, other: &Self) -> bool {
        self.unit == other.unit
            && self.start == other.start
            && self.end == other.end
            && self.exclusion == other.exclusion
    }
}

/// Frame boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Bound {
    /// CURRENT ROW.
    Current,
    /// UNBOUNDED PRECEDING or FOLLOWING (true for FOLLOWING).
    Unbounded(bool),
    /// Expression offset, true for FOLLOWING.
    Offset(Expr, bool),
}
