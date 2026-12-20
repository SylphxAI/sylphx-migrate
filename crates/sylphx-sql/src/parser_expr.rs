//! Pratt expressions and window definitions.

use crate::{
    ast_expr::*,
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

// PostgreSQL precedence from weakest to strongest. The Pratt loop extends
// only for operators strictly stronger than its caller's minimum.
pub(crate) const OR: u8 = 1;
pub(crate) const AND: u8 = 2;
const NOT: u8 = 3;
pub(crate) const IS: u8 = 4;
pub(crate) const CMP: u8 = 5;
pub(crate) const PREDICATE: u8 = 6;
pub(crate) const CUSTOM: u8 = 7;
pub(crate) const ADD: u8 = 8;
pub(crate) const MUL: u8 = 9;
pub(crate) const POW: u8 = 10;
pub(crate) const AT: u8 = 11;
pub(crate) const COLLATE: u8 = 12;
const SIGN: u8 = 13;
const SUBSCRIPT: u8 = 14;
const CAST: u8 = 15;

pub(crate) fn unary_precedence(op: &str) -> u8 {
    if op == "NOT" { NOT } else { SIGN }
}

pub(crate) fn binary_precedence(op: &str) -> u8 {
    match op {
        "OR" => OR,
        "AND" => AND,
        "=" | "<>" | "<" | ">" | "<=" | ">=" => CMP,
        "+" | "-" => ADD,
        "*" | "/" | "%" => MUL,
        "^" => POW,
        _ => CUSTOM,
    }
}

impl Parser<'_> {
    pub(crate) fn expr(&mut self) -> Result<Expr> {
        self.bp(0, false)
    }
    pub(crate) fn restricted_expr(&mut self) -> Result<Expr> {
        // Column defaults use PostgreSQL b_expr so NOT NULL starts a
        // column qualifier; parentheses still allow full SQL expressions.
        self.bp(0, true)
    }

    pub(crate) fn bp(&mut self, min: u8, restricted: bool) -> Result<Expr> {
        self.nested(|p| p.bp_inner(min, restricted, false))
    }

    /// SQL/XML c_expr: allow primary expressions and indirection, but
    /// operators and postfix casts must be inside parentheses.
    pub(crate) fn xml_operand(&mut self) -> Result<Expr> {
        if matches!(
            self.peek(),
            T::Plus | T::Minus | T::Op(_) | T::Star | T::Keyword(K::Operator | K::Not | K::Default)
        ) {
            return Err(self.expected("XMLTABLE expression"));
        }
        self.nested(|p| p.bp_inner(SIGN, true, true))
    }
    #[inline(never)]
    fn bp_inner(&mut self, min: u8, restricted: bool, primary_only: bool) -> Result<Expr> {
        self.expr_height = 0;
        let mut left = if self.at(&T::LParen) && self.starts_nested_query(1) {
            let position = self.position();
            Expr::Subquery(Sublink {
                query: Box::new(self.parens(Self::query)?),
                position,
            })
        } else {
            self.prefix(restricted)?
        };
        let mut left_height = self.expr_height;
        if !restricted && matches!(left, Expr::Row(_)) && self.kw(K::Overlaps) {
            if !matches!(&left, Expr::Row(items) if items.len() == 2) {
                return Err(self.expected("two fields on the left of OVERLAPS"));
            }
            left_height += 1;
            self.check_expr_height(left_height)?;
            self.expr_height = 0;
            left = Expr::Overlaps(Box::new(left), Box::new(self.overlaps_row()?));
            left_height = left_height.max(self.expr_height + 1);
            self.check_expr_height(left_height)?;
        }
        while let Some((suffix, prec)) = self.suffix(restricted) {
            if prec <= min || (primary_only && matches!(suffix, Suffix::Cast)) {
                break;
            }
            left_height += 1;
            self.check_expr_height(left_height)?;
            self.expr_height = 0;
            left = self.extend(Box::new(left), suffix, prec, restricted)?;
            left_height = left_height.max(self.expr_height + 1);
            self.check_expr_height(left_height)?;
            if matches!(left, Expr::Binary(..))
                && prec == CMP
                && matches!(self.suffix(restricted), Some((_, CMP)))
            {
                return Err(self.expected("parentheses around chained comparisons"));
            }
        }
        self.expr_height = left_height;
        Ok(left)
    }
    // A parenthesized SELECT can start a scalar expression or the left
    // operand of a larger query. Inspect its continuation without reparsing
    // the shared prefix. A cast, operator or comma stays on the scalar path.
    fn starts_nested_query(&self, n: usize) -> bool {
        self.nth(n) == &T::LParen
            && self.after_parens(n).is_some_and(|after| {
                matches!(
                    self.nth(after),
                    T::Keyword(
                        K::Union
                            | K::Intersect
                            | K::Except
                            | K::Order
                            | K::Limit
                            | K::Offset
                            | K::Fetch
                            | K::For
                    )
                )
            })
    }
    fn suffix(&self, restricted: bool) -> Option<(Suffix, u8)> {
        if self.at(&T::LBracket) {
            return Some((Suffix::Subscript, SUBSCRIPT));
        }
        if self.at(&T::Dot) {
            return Some((Suffix::Field, SUBSCRIPT));
        }
        if !restricted && self.is_kw(K::Collate) {
            return Some((Suffix::Collate, COLLATE));
        }
        if !restricted && self.is_kw(K::At) && matches!(self.nth(1), T::Keyword(K::Time | K::Local))
        {
            return Some((Suffix::TimeZone, AT));
        }
        if self.at(&T::ColonColon) {
            return Some((Suffix::Cast, CAST));
        }
        if self.is_kw(K::Is) || (!restricted && (self.is_word("isnull") || self.is_word("notnull")))
        {
            return Some((Suffix::Is, IS));
        }
        if !restricted {
            let negated = self.is_kw(K::Not);
            let next = usize::from(negated);
            match self.nth(next) {
                T::Keyword(K::Similar) if self.nth(next + 1) == &T::Keyword(K::To) => {
                    return Some((Suffix::Predicate(K::Similar, negated), PREDICATE));
                }
                T::Keyword(k @ (K::Between | K::In | K::Like | K::Ilike)) => {
                    return Some((Suffix::Predicate(*k, negated), PREDICATE));
                }
                _ if negated => return None,
                _ => {}
            }
        }
        if self.is_kw(K::Operator) {
            return Some((Suffix::Binary(None), CUSTOM));
        }
        let op = match self.peek() {
            T::Keyword(K::Or) if !restricted => "OR",
            T::Keyword(K::And) if !restricted => "AND",
            token => symbolic_operator(token)?,
        };
        Some((Suffix::Binary(Some(op.to_owned())), binary_precedence(op)))
    }

    pub(crate) fn bare_operator(&mut self, symbol: String) -> OperatorName {
        let position = self.position();
        self.skip();
        OperatorName {
            schema: None,
            symbol,
            explicit: false,
            position,
        }
    }

    pub(crate) fn explicit_operator(&mut self) -> Result<OperatorName> {
        let position = self.position();
        self.skip();
        self.parens(|p| {
            let schema = if p.can_ident() && p.nth(1) == &T::Dot {
                let schema = p.ident()?;
                p.skip();
                Some(schema)
            } else {
                None
            };
            let op = symbolic_operator(p.peek())
                .ok_or_else(|| p.expected("operator symbol"))?
                .to_owned();
            p.skip();
            Ok(OperatorName {
                schema,
                symbol: op,
                explicit: true,
                position,
            })
        })
    }

    fn quantified(&mut self) -> Option<bool> {
        let all = self.is_kw(K::All);
        if all || self.is_kw(K::Any) || self.is_kw(K::Some) {
            self.skip();
            Some(all)
        } else {
            None
        }
    }

    fn quantified_rhs(
        &mut self,
        left: Box<Expr>,
        operator: OperatorName,
        all: bool,
    ) -> Result<Expr> {
        let position = self.position();
        let rhs = self.parens(|p| {
            if p.query_starts_at(0) || p.starts_nested_query(0) {
                Ok(Expr::Subquery(Sublink {
                    query: Box::new(p.query()?),
                    position,
                }))
            } else {
                p.expr()
            }
        })?;
        let op = Box::new(QuantifiedOp { operator, all });
        Ok(match rhs {
            Expr::Subquery(query) => Expr::QuantifiedQuery(left, op, query),
            rhs => Expr::QuantifiedArray(left, op, Box::new(rhs)),
        })
    }

    #[inline(never)]
    fn extend(
        &mut self,
        left: Box<Expr>,
        suffix: Suffix,
        prec: u8,
        restricted: bool,
    ) -> Result<Expr> {
        match suffix {
            Suffix::Cast => {
                self.skip();
                Ok(Expr::Cast(left, Box::new(self.type_name()?)))
            }
            Suffix::Subscript => {
                let mut items = Vec::new();
                while self.at(&T::LBracket) {
                    self.skip();
                    let mut position = None;
                    let lower = if self.at(&T::Colon) {
                        None
                    } else {
                        position = Some(self.position());
                        Some(self.expr()?)
                    };
                    let is_slice = self.eat(&T::Colon);
                    let upper = if is_slice && !self.at(&T::RBracket) {
                        position = Some(self.position());
                        Some(self.expr()?)
                    } else {
                        None
                    };
                    self.require(&T::RBracket, "']'")?;
                    items.push(ArraySlice {
                        lower,
                        upper,
                        is_slice,
                        position,
                    });
                }
                if items.len() == 1
                    && !items[0].is_slice
                    && !matches!(items[0].lower, Some(Expr::Literal(Literal::Numeric(_))))
                {
                    let index = items.pop().expect("single item").lower.expect("index");
                    Ok(Expr::Subscript(left, Box::new(index)))
                } else {
                    Ok(Expr::ArraySubscript(left, items))
                }
            }
            Suffix::Field => {
                self.skip();
                if self.eat(&T::Star) {
                    Ok(Expr::Field(left, "*".into()))
                } else {
                    Ok(Expr::Field(left, self.label()?))
                }
            }
            Suffix::Collate => {
                let position = self.position();
                self.skip();
                Ok(Expr::Collate(
                    left,
                    ColumnName::located(self.name()?, position),
                ))
            }
            Suffix::TimeZone => {
                let position = self.position();
                self.skip();
                if self.kw(K::Local) {
                    return Ok(Call::sql_syntax("timezone", vec![*left], position));
                }
                self.need(K::Time)?;
                self.need(K::Zone)?;
                Ok(Call::sql_syntax(
                    "timezone",
                    vec![self.bp(prec, restricted)?, *left],
                    position,
                ))
            }
            Suffix::Is => {
                if self.word("isnull") {
                    return Ok(Expr::Is(left, false, "NULL"));
                }
                if self.word("notnull") {
                    return Ok(Expr::Is(left, true, "NULL"));
                }
                self.need(K::Is)?;
                let negated = self.kw(K::Not);
                if restricted && !self.is_kw(K::Distinct) {
                    return Err(self.expected("DISTINCT FROM"));
                }
                if self.is_word("normalized") || self.normalization_form().is_some() {
                    return self.normalized_predicate(*left, negated);
                }
                let test = if self.kw(K::Null) {
                    "NULL"
                } else if self.kw(K::True) {
                    "TRUE"
                } else if self.kw(K::False) {
                    "FALSE"
                } else if self.word("unknown") {
                    "UNKNOWN"
                } else if self.word("document") {
                    "DOCUMENT"
                } else if self.word("json") {
                    let kind = if self.word("object") {
                        1u8
                    } else if self.word("array") {
                        2u8
                    } else if self.word("scalar") {
                        3u8
                    } else {
                        self.word("value");
                        0u8
                    };
                    let unique = self.json_unique_keys();
                    match (kind, unique) {
                        (0, 0) => "JSON",
                        (1, 0) => "JSON OBJECT",
                        (2, 0) => "JSON ARRAY",
                        (3, 0) => "JSON SCALAR",
                        (0, 1) => "JSON WITH UNIQUE",
                        (1, 1) => "JSON OBJECT WITH UNIQUE",
                        (2, 1) => "JSON ARRAY WITH UNIQUE",
                        (3, 1) => "JSON SCALAR WITH UNIQUE",
                        (0, 2) => "JSON WITHOUT UNIQUE",
                        (1, 2) => "JSON OBJECT WITHOUT UNIQUE",
                        (2, 2) => "JSON ARRAY WITHOUT UNIQUE",
                        _ => "JSON SCALAR WITHOUT UNIQUE",
                    }
                } else if self.kw(K::Distinct) {
                    self.need(K::From)?;
                    return Ok(Expr::DistinctFrom(
                        left,
                        negated,
                        Box::new(self.bp(IS, restricted)?),
                    ));
                } else {
                    return Err(self.expected("NULL, TRUE, FALSE, UNKNOWN or DISTINCT FROM"));
                };
                Ok(Expr::Is(left, negated, test))
            }
            Suffix::Predicate(k, negated) => {
                if negated {
                    self.skip();
                }
                let position = self.position();
                self.skip();
                match k {
                    K::Similar => {
                        self.need(K::To)?;
                        let mut args = vec![self.bp(PREDICATE, restricted)?];
                        if self.kw(K::Escape) {
                            args.push(self.bp(PREDICATE, restricted)?);
                        }
                        let escape = Call::sql_syntax("similar_to_escape", args, position);
                        let op = if negated { "!~" } else { "~" };
                        Ok(Expr::Binary(
                            left,
                            InfixOperator::new(op.into(), position),
                            Box::new(escape),
                        ))
                    }
                    K::In => {
                        let list = self.parens(|p| {
                            if p.query_starts_at(0) || p.starts_nested_query(0) {
                                let query = Box::new(p.query()?);
                                Ok(InList::Query(Sublink { query, position }))
                            } else {
                                // Extra parentheses alone do not turn an IN sublink
                                // into a scalar subquery (which would require one row).
                                let first = p.expr()?;
                                if p.at(&T::RParen)
                                    && let Expr::Subquery(sub) = first
                                {
                                    return Ok(InList::Query(Sublink {
                                        query: sub.query,
                                        position,
                                    }));
                                }
                                let mut items = vec![first];
                                while p.eat(&T::Comma) {
                                    items.push(p.expr()?);
                                }
                                Ok(InList::List(ExprList::with_position(items, position)))
                            }
                        })?;
                        Ok(Expr::In(left, negated, Box::new(list)))
                    }
                    K::Between => {
                        let symmetric = self.kw(K::Symmetric);
                        if !symmetric {
                            self.word("asymmetric");
                        }
                        let lower = Box::new(self.bp(IS, true)?);
                        self.need(K::And)?;
                        let upper = Box::new(self.bp(PREDICATE, restricted)?);
                        Ok(if symmetric {
                            Expr::BetweenSymmetric(left, negated, lower, upper)
                        } else {
                            Expr::Between(left, negated, lower, upper)
                        })
                    }
                    K::Like | K::Ilike => {
                        if !restricted && let Some(all) = self.quantified() {
                            let sym = match (negated, k == K::Ilike) {
                                (false, false) => "~~",
                                (true, false) => "!~~",
                                (false, true) => "~~*",
                                (true, true) => "!~~*",
                            };
                            let op = OperatorName {
                                schema: None,
                                symbol: sym.to_owned(),
                                explicit: false,
                                position: self.position(),
                            };
                            return self.quantified_rhs(left, op, all);
                        }
                        let pattern = Box::new(self.bp(PREDICATE, restricted)?);
                        let escape = if self.kw(K::Escape) {
                            Some(Box::new(self.bp(PREDICATE, restricted)?))
                        } else {
                            None
                        };
                        Ok(Expr::Like(left, negated, k == K::Ilike, pattern, escape))
                    }
                    _ => unreachable!(),
                }
            }
            Suffix::Binary(symbol) => {
                let op = match symbol {
                    Some(symbol) => self.bare_operator(symbol),
                    None => self.explicit_operator()?,
                };
                if !restricted
                    && !matches!(prec, AND | OR)
                    && let Some(all) = self.quantified()
                {
                    return self.quantified_rhs(left, op, all);
                }
                let right = Box::new(self.bp(prec, restricted)?);
                if op.explicit || matches!(op.symbol.as_str(), "&" | "|" | "#" | "<<" | ">>") {
                    Ok(Expr::CustomOperator(Some(left), Box::new(op), right))
                } else {
                    Ok(Expr::Binary(
                        left,
                        InfixOperator::new(op.symbol, op.position),
                        right,
                    ))
                }
            }
        }
    }

    fn overlaps_row(&mut self) -> Result<Expr> {
        self.kw(K::Row);
        self.parens(|p| {
            let first = p.expr()?;
            p.require(&T::Comma, "','")?;
            let second = p.expr()?;
            Ok(Expr::Row(vec![first, second]))
        })
    }

    pub(crate) fn window(&mut self) -> Result<Window> {
        let inherit = if self.can_ident()
            && ![K::Partition, K::Order, K::Rows, K::Range, K::Groups]
                .iter()
                .any(|&k| self.is_kw(k))
        {
            Some(self.ident()?)
        } else {
            None
        };
        let partition = if self.kw(K::Partition) {
            self.need(K::By)?;
            self.list(Self::expr)?
        } else {
            vec![]
        };
        let order = self.order_by()?;
        let unit = if self.kw(K::Rows) {
            Some("ROWS")
        } else if self.kw(K::Range) {
            Some("RANGE")
        } else if self.kw(K::Groups) {
            Some("GROUPS")
        } else {
            None
        };
        let frame = if let Some(unit) = unit {
            let between = self.kw(K::Between);
            let start_pos = Some(self.position());
            let start = self.bound()?;
            let (end, end_pos) = if between {
                self.need(K::And)?;
                let pos = Some(self.position());
                (Some(self.bound()?), pos)
            } else {
                (None, None)
            };
            validate_frame_extent(&start, start_pos, end.as_ref(), end_pos)?;
            let exclusion = if self.word("exclude") {
                Some(if self.kw(K::Current) {
                    self.need(K::Row)?;
                    "CURRENT ROW"
                } else if self.kw(K::Group) {
                    "GROUP"
                } else if self.word("ties") {
                    "TIES"
                } else {
                    self.need(K::No)?;
                    self.need(K::Others)?;
                    "NO OTHERS"
                })
            } else {
                None
            };
            Some(Box::new(Frame {
                unit,
                start,
                end,
                exclusion,
                start_pos,
                end_pos,
            }))
        } else {
            None
        };
        Ok(Window {
            inherit,
            partition,
            order,
            frame,
            position: None,
        })
    }
    fn bound(&mut self) -> Result<Bound> {
        // CURRENT is also an unreserved identifier in an offset expression.
        if self.nth(1) == &T::Keyword(K::Row) && self.kw(K::Current) {
            self.need(K::Row)?;
            return Ok(Bound::Current);
        }
        let offset = if self.is_kw(K::Unbounded)
            && matches!(self.nth(1), T::Keyword(K::Preceding | K::Following))
        {
            self.skip();
            None
        } else {
            Some(self.expr()?)
        };
        let following = if self.kw(K::Following) {
            true
        } else {
            self.need(K::Preceding)?;
            false
        };
        Ok(match offset {
            Some(e) => Bound::Offset(e, following),
            None => Bound::Unbounded(following),
        })
    }
}

// PG19 gram.y: frame_extent. Compare bound categories, never offset values:
// e.g. BETWEEN 1 PRECEDING AND 2 PRECEDING is a legal (empty) frame.
fn validate_frame_extent(
    start: &Bound,
    start_pos: Option<std::num::NonZeroU32>,
    end: Option<&Bound>,
    end_pos: Option<std::num::NonZeroU32>,
) -> Result<()> {
    use Bound::{Current, Offset, Unbounded};
    use sylphx_pg_error::{PgError, PgErrorDetail, SqlState};

    let (position, message) = match (start, end) {
        (Unbounded(true), _) => (start_pos, "frame start cannot be UNBOUNDED FOLLOWING"),
        (_, Some(Unbounded(false))) => (end_pos, "frame end cannot be UNBOUNDED PRECEDING"),
        (Current, Some(Offset(_, false))) => (
            end_pos,
            "frame starting from current row cannot have preceding rows",
        ),
        // A shorthand frame ends at CURRENT ROW, with no end token to point to.
        (Offset(_, true), None | Some(Current | Offset(_, false))) => (
            end_pos.or(start_pos),
            "frame starting from following row cannot have preceding rows",
        ),
        _ => return Ok(()),
    };
    Err(
        PgError::error(SqlState::WINDOWING_ERROR, message).with_diagnostics(PgErrorDetail {
            position,
            ..Default::default()
        }),
    )
}

enum Suffix {
    Cast,
    Subscript,
    Field,
    Collate,
    TimeZone,
    Is,
    Predicate(K, bool),
    // None leaves the explicit OPERATOR(...) name for extend to parse.
    Binary(Option<String>),
}

pub(crate) fn symbolic_operator(token: &T) -> Option<&str> {
    Some(match token {
        T::Eq => "=",
        T::NotEq => "<>",
        T::Lt => "<",
        T::Gt => ">",
        T::LtEq => "<=",
        T::GtEq => ">=",
        T::Plus => "+",
        T::Minus => "-",
        T::Star => "*",
        T::Slash => "/",
        T::Percent => "%",
        T::Caret => "^",
        T::Op(op) => op,
        _ => return None,
    })
}
