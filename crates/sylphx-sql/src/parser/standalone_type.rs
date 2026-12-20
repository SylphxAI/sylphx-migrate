use super::{Result, T, TypeName, parser_with_notices};

/// Parses exactly one SQL type declaration, with no statement or trailing tokens.
///
/// This performs syntax analysis only; type names and modifiers are not resolved.
pub fn parse_type_name(text: &str) -> Result<TypeName> {
    let (mut p, _) = parser_with_notices(text, super::SyntaxMessage::Redacted)?;
    let ty = p.type_name()?;
    p.require(&T::Eof, "end of type name")?;
    Ok(ty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_sql_type_grammar_and_requires_complete_input() {
        let ty = parse_type_name(" CHARACTER varying(4) /* test */").unwrap();
        assert_eq!(ty.name, ["varchar"]);
        assert_eq!(ty.modifiers.len(), 1);
        let ty = parse_type_name("\"pg_catalog\".text[5][]").unwrap();
        assert_eq!(ty.name, ["pg_catalog", "text"]);
        assert_eq!(ty.array, [Some("5".into()), None]);
        assert_eq!(parse_type_name("text ARRAY").unwrap().array, [None]);
        for invalid in ["", "text;", "int4 junk", "varchar(", "SELECT 1"] {
            assert_eq!(parse_type_name(invalid).unwrap_err().code.as_str(), "42601");
        }
    }
}
