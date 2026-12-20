use super::{K, Parser, Result, T};
use crate::ast::{CursorDirection::*, DeclareCursor, FetchCursor};

impl Parser<'_> {
    pub(super) fn declare_cursor(&mut self) -> Result<DeclareCursor> {
        let name = self.ident()?;
        let mut binary = false;
        let mut scroll = None;
        loop {
            if self.word("binary") {
                binary = true;
            } else if self.word("insensitive") || self.word("asensitive") {
                // PostgreSQL cursors are always insensitive.
            } else if self.word("scroll") {
                scroll = Some(true);
            } else if self.kw(K::No) {
                self.need_word("scroll")?;
                scroll = Some(false);
            } else {
                break;
            }
        }
        self.need_word("cursor")?;
        let hold = if self.kw(K::With) {
            self.need_word("hold")?;
            true
        } else {
            if self.word("without") {
                self.need_word("hold")?;
            }
            false
        };
        self.need(K::For)?;
        let with = self.kw(K::With).then(|| self.with_clause()).transpose()?;
        Ok(DeclareCursor {
            name,
            binary,
            scroll,
            hold,
            query: self.query_body(with)?,
        })
    }

    pub(super) fn fetch_cursor(&mut self, move_only: bool) -> Result<FetchCursor> {
        let direction = if self.word("next") {
            Forward(Some(1))
        } else if self.word("prior") {
            Backward(Some(1))
        } else if self.word("first") {
            Absolute(1)
        } else if self.word("last") {
            Absolute(-1)
        } else if self.word("absolute") {
            Absolute(self.cursor_count()?)
        } else if self.word("relative") {
            Relative(self.cursor_count()?)
        } else {
            let back = self.word("backward");
            if !back {
                self.word("forward");
            }
            let count = if self.kw(K::All) {
                None
            } else if matches!(self.peek(), T::IntLit(_) | T::Minus | T::Plus) {
                Some(self.cursor_count()?)
            } else {
                Some(1)
            };
            if back {
                Backward(count)
            } else {
                Forward(count)
            }
        };
        if !self.kw(K::From) {
            self.kw(K::In);
        }
        Ok(FetchCursor {
            name: self.ident()?,
            direction,
            move_only,
        })
    }

    fn cursor_count(&mut self) -> Result<i64> {
        let negative = self.eat(&T::Minus);
        if !negative {
            self.eat(&T::Plus);
        }
        let T::IntLit(value) = self.peek() else {
            return Err(self.expected("cursor count"));
        };
        let count = value
            .parse::<i128>()
            .ok()
            .and_then(|n| i64::try_from(if negative { -n } else { n }).ok())
            .ok_or_else(|| self.expected("64-bit cursor count"))?;
        self.skip();
        Ok(count)
    }
}
