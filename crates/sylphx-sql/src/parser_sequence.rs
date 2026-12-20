//! Sequence options shared by sequence DDL and identity column definitions.

use crate::{
    ast_ddl::{
        AlterSequence, Ddl, Identity, IdentityGeneration, IdentityOption, SequenceOption,
        SequenceOwner, SequenceOwnership, SequenceType,
    },
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    pub(crate) fn alter_sequence(&mut self) -> Result<Ddl> {
        let if_exists = self.if_exists()?;
        let name = self.name()?;
        let (logged, owner, schema, options) = if self.kw(K::Set) {
            if self.kw(K::Schema) {
                (None, None, Some(self.ident()?), vec![])
            } else {
                let logged = self.kw(K::Logged);
                if !logged {
                    self.need(K::Unlogged)?;
                }
                (Some(logged), None, None, vec![])
            }
        } else if self.kw(K::Owner) {
            self.need(K::To)?;
            (None, Some(self.principal()?), None, vec![])
        } else {
            let options = self.sequence_options(true)?;
            if options.is_empty() {
                return Err(self.expected("sequence option"));
            }
            (None, None, None, options)
        };
        Ok(Ddl::AlterSequence(Box::new(AlterSequence {
            if_exists,
            name,
            logged,
            owner,
            schema,
            options,
        })))
    }

    pub(crate) fn sequence_options(&mut self, allow_restart: bool) -> Result<Vec<SequenceOption>> {
        let mut options = Vec::new();
        while let Some(option) = self.sequence_option(allow_restart)? {
            options.push(option);
        }
        Ok(options)
    }

    fn sequence_option(&mut self, allow_restart: bool) -> Result<Option<SequenceOption>> {
        let T::Keyword(
            option @ (K::As
            | K::Increment
            | K::Minvalue
            | K::Maxvalue
            | K::Start
            | K::Cache
            | K::Cycle
            | K::No
            | K::Owned
            | K::Sequence
            | K::Restart),
        ) = self.peek()
        else {
            return Ok(None);
        };
        let option = *option;
        if option == K::Restart && !allow_restart {
            return Err(self.expected("RESTART only in ALTER SEQUENCE"));
        }
        let position = self.position();
        self.skip();
        Ok(Some(match option {
            K::As => SequenceOption::As(self.sequence_type()?),
            K::Increment => {
                self.kw(K::By);
                SequenceOption::Increment(self.sequence_integer()?)
            }
            K::Minvalue => SequenceOption::MinValue(Some(self.sequence_integer()?)),
            K::Maxvalue => SequenceOption::MaxValue(Some(self.sequence_integer()?)),
            K::Start => {
                self.kw(K::With);
                SequenceOption::Start(self.sequence_integer()?)
            }
            K::Cache => SequenceOption::Cache(self.sequence_integer()?),
            K::Cycle => SequenceOption::Cycle(true),
            K::No if self.kw(K::Minvalue) => SequenceOption::MinValue(None),
            K::No if self.kw(K::Maxvalue) => SequenceOption::MaxValue(None),
            K::No => {
                self.need(K::Cycle)?;
                SequenceOption::Cycle(false)
            }
            K::Owned => {
                self.need(K::By)?;
                let mut table = self.name()?;
                let column = table.pop().expect("name has at least one part");
                // PostgreSQL compares the decoded singleton with lowercase "none".
                let target = if !table.is_empty() {
                    SequenceOwner::Column { table, column }
                } else if column == "none" {
                    SequenceOwner::None
                } else {
                    SequenceOwner::Unqualified(column)
                };
                SequenceOption::OwnedBy(SequenceOwnership::located(target, position))
            }
            K::Sequence => {
                self.need(K::Name)?;
                SequenceOption::SequenceName(self.name()?)
            }
            K::Restart => {
                let value = if self.kw(K::With)
                    || matches!(self.peek(), T::IntLit(_) | T::Plus | T::Minus)
                {
                    Some(self.sequence_integer()?)
                } else {
                    None
                };
                SequenceOption::Restart(value)
            }
            _ => unreachable!("not a sequence option"),
        }))
    }

    pub(crate) fn identity(&mut self) -> Result<Identity> {
        let generation = self.identity_generation()?;
        self.need(K::As)?;
        self.need(K::Identity)?;
        let options = if self.at(&T::LParen) {
            self.parens(|p| {
                let options = p.sequence_options(false)?;
                if options.is_empty() {
                    return Err(p.expected("identity sequence option"));
                }
                Ok(options)
            })?
        } else {
            vec![]
        };
        Ok(Identity {
            generation,
            options,
        })
    }

    fn identity_generation(&mut self) -> Result<IdentityGeneration> {
        if self.kw(K::Always) {
            Ok(IdentityGeneration::Always)
        } else {
            self.need(K::By)?;
            self.need(K::Default)?;
            Ok(IdentityGeneration::ByDefault)
        }
    }

    pub(crate) fn starts_identity_option(&self, after_set: usize) -> bool {
        matches!(
            self.nth(after_set),
            T::Keyword(
                K::Generated
                    | K::Increment
                    | K::Minvalue
                    | K::Maxvalue
                    | K::Start
                    | K::Cache
                    | K::Cycle
                    | K::No
            )
        )
    }

    pub(crate) fn identity_options(&mut self, mut set: bool) -> Result<Vec<IdentityOption>> {
        let mut options = vec![];
        loop {
            options.push(if set {
                if self.kw(K::Generated) {
                    IdentityOption::Generation(self.identity_generation()?)
                } else {
                    let option = self
                        .sequence_option(false)?
                        .filter(|o| {
                            !matches!(
                                o,
                                SequenceOption::As(_)
                                    | SequenceOption::OwnedBy(_)
                                    | SequenceOption::SequenceName(_)
                            )
                        })
                        .ok_or_else(|| self.expected("identity sequence option"))?;
                    IdentityOption::Sequence(option)
                }
            } else {
                IdentityOption::Sequence(self.sequence_option(true)?.expect("RESTART lookahead"))
            });
            set = self.kw(K::Set);
            if !set && !self.is_kw(K::Restart) {
                break;
            }
        }
        Ok(options)
    }

    fn sequence_type(&mut self) -> Result<SequenceType> {
        if self.kw(K::Smallint) {
            return Ok(SequenceType::SmallInt);
        }
        if self.kw(K::Integer) || self.word("int") {
            return Ok(SequenceType::Integer);
        }
        if self.kw(K::Bigint) {
            return Ok(SequenceType::BigInt);
        }
        if matches!(self.peek(), T::Ident { value, .. } if value == "pg_catalog")
            && self.nth(1) == &T::Dot
        {
            self.skip();
            self.skip();
        }
        for (alias, ty) in [
            ("int2", SequenceType::SmallInt),
            ("int4", SequenceType::Integer),
            ("int8", SequenceType::BigInt),
        ] {
            if matches!(self.peek(), T::Ident { value, .. } if value == alias) {
                self.skip();
                return Ok(ty);
            }
        }
        Ok(SequenceType::Other(Box::new(self.type_name()?)))
    }

    pub(crate) fn sequence_integer(&mut self) -> Result<i64> {
        let negative = self.eat(&T::Minus);
        if !negative {
            self.eat(&T::Plus);
        }
        // Lexed integers have no sign. Use a wider intermediate so that
        // the magnitude of i64::MIN is representable before applying the sign.
        let value = match self.peek() {
            T::IntLit(digits) => digits
                .parse::<i128>()
                .ok()
                .and_then(|n| i64::try_from(if negative { -n } else { n }).ok()),
            _ => None,
        }
        .ok_or_else(|| self.expected("signed 64-bit integer"))?;
        self.skip();
        Ok(value)
    }
}
