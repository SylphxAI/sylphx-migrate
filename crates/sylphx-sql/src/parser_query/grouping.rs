//! PostgreSQL group_by_item and the narrower expression lists inside grouping units.

use crate::{
    ast_expr::Expr,
    ast_query::{GroupBy, Grouping, SelectKeys},
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};
use std::num::NonZeroU32;
use sylphx_pg_error::{PgError, SqlState};

type Keys = Vec<(Expr, Option<NonZeroU32>)>;

// Count before GROUP BY DISTINCT, without materializing the Cartesian product.
fn alternatives(item: &Grouping) -> usize {
    match item {
        Grouping::Key(_) | Grouping::Product(_) => 1,
        Grouping::Cube(items) => 1 << items.len(), // capped at 12 during parsing
        Grouping::Rollup(items) => items.len() + 1,
        Grouping::Sets(items) => items.iter().map(alternatives).sum(),
    }
}

impl Parser<'_> {
    pub(super) fn group_by(&mut self) -> Result<GroupBy> {
        if !self.kw(K::Group) {
            return Ok(GroupBy::default());
        }
        self.need(K::By)?;
        let distinct = self.kw(K::Distinct);
        if !distinct {
            self.kw(K::All);
        }
        let start = self.offset();
        let mut keys = Vec::new();
        let mut sets = self.list(|p| p.grouping(&mut keys))?;
        if sets.iter().all(|g| matches!(g, Grouping::Key(_))) {
            sets.clear();
        } else if sets.iter().map(alternatives).fold(1, usize::saturating_mul) > 4096 {
            let code = SqlState::STATEMENT_TOO_COMPLEX;
            let message = "too many grouping sets present (maximum 4096)";
            // PG's transformed sort/group clauses have no location. Only
            // all-empty sets retain the first grouping element's position.
            return Err(if keys.is_empty() {
                self.error_at_offset(start, code, message)
            } else {
                PgError::error(code, message)
            });
        }
        Ok(GroupBy {
            keys: SelectKeys::parsed(keys),
            sets,
            distinct,
        })
    }

    fn grouping(&mut self, keys: &mut Keys) -> Result<Grouping> {
        if self.is_kw(K::Grouping) && self.nth(1) == &T::Keyword(K::Sets) {
            self.need(K::Grouping)?;
            self.need(K::Sets)?;
            return self
                .nested(|p| p.parens(|p| p.list(|p| p.grouping(keys))))
                .map(Grouping::Sets);
        }
        if self.nth(1) == &T::LParen && (self.is_kw(K::Rollup) || self.is_kw(K::Cube)) {
            let offset = self.offset();
            let cube = self.kw(K::Cube);
            if !cube {
                self.need(K::Rollup)?;
            }
            let items = self.parens(|p| p.list(|p| p.grouping_expr(keys)))?;
            if !cube {
                return Ok(Grouping::Rollup(items));
            }
            if items.len() > 12 {
                return Err(self.error_at_offset(
                    offset,
                    SqlState::TOO_MANY_COLUMNS,
                    "CUBE is limited to 12 elements",
                ));
            }
            return Ok(Grouping::Cube(items));
        }
        if self.at(&T::LParen) && self.nth(1) == &T::RParen {
            return self.parens(|_| Ok(Grouping::Product(vec![])));
        }
        self.grouping_expr(keys)
    }

    // Only GROUPING SETS recursively accepts group_by_item. Inside a
    // composite, CUBE or ROLLUP, cube(x) and rollup(x) are ordinary calls.
    fn grouping_expr(&mut self, keys: &mut Keys) -> Result<Grouping> {
        self.nested(|p| {
            // Split implicit row constructors, not subqueries or expressions
            // with an operator following the closing parenthesis.
            if p.at(&T::LParen)
                && !p.query_starts_at(1)
                && let Some(after) = p.after_parens(0)
                && matches!(
                    p.nth(after),
                    T::Comma
                        | T::RParen
                        | T::Eof
                        | T::Semi
                        | T::Keyword(
                            K::Having
                                | K::Window
                                | K::Order
                                | K::Limit
                                | K::Offset
                                | K::For
                                | K::Fetch
                                | K::Union
                                | K::Intersect
                                | K::Except
                        )
                )
            {
                return p.parens(|p| {
                    let mut items = p.list(|p| p.grouping_expr(keys))?;
                    Ok(if items.len() == 1 {
                        items.remove(0)
                    } else {
                        Grouping::Product(items)
                    })
                });
            }
            let position = p.direct_column_start();
            let index = keys.len();
            keys.push((p.expr()?, position));
            Ok(Grouping::Key(index))
        })
    }
}
