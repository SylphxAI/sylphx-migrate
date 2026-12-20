//! SQL tokens and PostgreSQL 19 keyword classification.

use crate::span::Span;

mod keywords;

/// A single lexical token with its byte span in the source SQL string.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Token {
    /// Token category and decoded value.
    pub kind: TokenKind,
    /// Range in the original input.
    pub span: Span,
}

/// Lexical token kinds emitted by [`crate::lexer::Lexer`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TokenKind {
    /// Unquoted keyword or identifier; keywords are matched case-insensitively.
    Keyword(Keyword),
    /// Unquoted identifier (already ASCII-lowercased) or `"quoted"` identifier (case-preserved).
    Ident {
        /// Decoded identifier.
        value: String,
        /// Whether the identifier was delimited.
        quoted: bool,
    },
    /// Standard `'...'`, `E'...'`, `U&'...'`, or `$tag$...$tag$` string literal.
    StringLit(String),
    /// Bit string literal `B'0101'`.
    BitStringLit(String),
    /// Hex bit string literal `X'deadbeef'`.
    HexStringLit(String),
    /// Integer or non-decimal integer literal (underscores stripped for canonical form).
    IntLit(String),
    /// Fractional or scientific-notation numeric literal.
    FloatLit(String),
    /// Positional parameter `$1`, `$2`, ...
    Param(u32),
    /// Punctuation and operators.
    /// (.
    LParen,
    /// ).
    RParen,
    /// [.
    LBracket,
    /// ].
    RBracket,
    /// {.
    LBrace,
    /// }.
    RBrace,
    /// ,.
    Comma,
    /// ;.
    Semi,
    /// ..
    Dot,
    /// ...
    DotDot,
    /// :.
    Colon,
    /// ::.
    ColonColon,
    /// :=.
    ColonEq,
    /// =>.
    FatArrow,
    /// *.
    Star,
    /// +.
    Plus,
    /// -.
    Minus,
    /// /.
    Slash,
    /// %.
    Percent,
    /// ^.
    Caret,
    /// =.
    Eq,
    /// <>.
    NotEq,
    /// <.
    Lt,
    /// <=.
    LtEq,
    /// >.
    Gt,
    /// >=.
    GtEq,
    /// Any other single- or multi-character PostgreSQL operator (`||`, `->`, `->>`, `@>`, `~*`, etc.).
    Op(String),
    /// EOF.
    Eof,
}

impl TokenKind {
    /// Whether this marks the end of the input.
    pub fn is_eof(&self) -> bool {
        matches!(self, Self::Eof)
    }
}

const fn longest_keyword(spellings: &[&[u8]]) -> usize {
    let mut longest = 0;
    let mut i = 0;
    while i < spellings.len() {
        if spellings[i].len() > longest {
            longest = spellings[i].len();
        }
        i += 1;
    }
    longest
}

macro_rules! define_keywords {
    (
        $( $(#[$flag:ident])? $variant:ident => $lower:literal $( | $alias:literal )* ),* $(,)?
    ) => {
        /// PostgreSQL 19 SQL keywords.
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
        pub enum Keyword {
            $( #[doc = concat!("SQL keyword ", stringify!($variant), ".")] $variant, )*
        }

        impl Keyword {
            pub(crate) fn from_ascii_case_insensitive(s: &str) -> Option<Self> {
                const MAX: usize = longest_keyword(&[$($lower, $($alias,)*)*]);
                let mut buf = [0; MAX];
                let folded = buf.get_mut(..s.len())?;
                folded.copy_from_slice(s.as_bytes());
                folded.make_ascii_lowercase();
                Self::from_lower_bytes(folded)
            }

            /// Look up a keyword by its ASCII-lowercased spelling.
            pub fn from_lower(s: &str) -> Option<Self> {
                Self::from_lower_bytes(s.as_bytes())
            }

            fn from_lower_bytes(s: &[u8]) -> Option<Self> {
                Some(match s {
                    $( $lower $( | $alias )* => Self::$variant, )*
                    _ => return None,
                })
            }

            /// Canonical lowercase spelling for keywords when treated as identifiers.
            pub const fn as_str(self) -> &'static str {
                match std::str::from_utf8(match self {
                    $( Self::$variant => $lower as &[u8], )*
                }) {
                    Ok(spelling) => spelling,
                    Err(_) => panic!("keyword spelling is not UTF-8"),
                }
            }

            /// True for PostgreSQL fully-reserved keywords that cannot be used as unquoted column/table names.
            pub const fn is_reserved(self) -> bool {
                match self {
                    $( Self::$variant => define_keywords!(@is_res $( $flag )?), )*
                }
            }

            /// True if this keyword cannot be used as an implicit alias.
            pub const fn stops_implicit_alias(self) -> bool {
                match self {
                    $( Self::$variant => define_keywords!(@is_stop $( $flag )?), )*
                }
            }
        }
    };
    (@is_res res) => { true };
    (@is_res $( $_:ident )?) => { false };
    (@is_stop res) => { true };
    (@is_stop stop) => { true };
    (@is_stop) => { false };
}

keywords::declare!(define_keywords);
