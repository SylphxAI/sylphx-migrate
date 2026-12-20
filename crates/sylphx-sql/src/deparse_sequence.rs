//! Rendering for sequence and identity options.

use crate::{ast_ddl::*, deparse::Writer};

impl Writer<'_> {
    /// Writes an option list with a leading space for each option.
    pub(crate) fn sequence_options(&mut self, options: &[SequenceOption]) {
        for option in options {
            self.push(" ");
            self.sequence_option(option);
        }
    }

    pub(crate) fn sequence_option(&mut self, option: &SequenceOption) {
        let (prefix, value) = match option {
            SequenceOption::As(ty) => {
                match ty {
                    SequenceType::SmallInt => self.push("AS SMALLINT"),
                    SequenceType::Integer => self.push("AS INTEGER"),
                    SequenceType::BigInt => self.push("AS BIGINT"),
                    SequenceType::Other(name) => {
                        self.push("AS ");
                        self.type_name(name);
                    }
                }
                return;
            }
            SequenceOption::Increment(n) => ("INCREMENT BY", Some(n)),
            SequenceOption::MinValue(Some(n)) => ("MINVALUE", Some(n)),
            SequenceOption::MinValue(None) => ("NO MINVALUE", None),
            SequenceOption::MaxValue(Some(n)) => ("MAXVALUE", Some(n)),
            SequenceOption::MaxValue(None) => ("NO MAXVALUE", None),
            SequenceOption::Start(n) => ("START WITH", Some(n)),
            SequenceOption::Cache(n) => ("CACHE", Some(n)),
            SequenceOption::Cycle(true) => ("CYCLE", None),
            SequenceOption::Cycle(false) => ("NO CYCLE", None),
            SequenceOption::OwnedBy(owner) => {
                self.push("OWNED BY ");
                match &owner.target {
                    SequenceOwner::None => self.push("NONE"),
                    SequenceOwner::Unqualified(name) => self.ident(name),
                    SequenceOwner::Column { table, column } => {
                        self.name(table);
                        self.push(".");
                        self.ident(column);
                    }
                }
                return;
            }
            SequenceOption::SequenceName(name) => {
                self.push("SEQUENCE NAME ");
                self.name(name);
                return;
            }
            SequenceOption::Restart(Some(n)) => ("RESTART WITH", Some(n)),
            SequenceOption::Restart(None) => ("RESTART", None),
        };
        self.push(prefix);
        if let Some(n) = value {
            self.push(" ");
            self.push(&n.to_string());
        }
    }

    pub(crate) fn identity_generation(&mut self, generation: IdentityGeneration) {
        self.push(match generation {
            IdentityGeneration::Always => "ALWAYS",
            IdentityGeneration::ByDefault => "BY DEFAULT",
        });
    }

    pub(crate) fn identity(&mut self, identity: &Identity) {
        self.push("GENERATED ");
        self.identity_generation(identity.generation);
        self.push(" AS IDENTITY");
        if let Some((first, rest)) = identity.options.split_first() {
            self.push(" (");
            self.sequence_option(first);
            self.sequence_options(rest);
            self.push(")");
        }
    }
}
