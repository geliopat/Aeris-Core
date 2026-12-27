//! Strategy token splitting — parity with the reduced `@file`/`$file`
//! config mode of `nfqws.c` (`config_from_file` + `wordexp` with
//! `WRDE_NOCMD`) @ `b2be05b5b98`.
//!
//! Reference semantics: the config file content is read, `\n`/`\r`/`\t`
//! are replaced with spaces, then `wordexp(WRDE_NOCMD)` splits the
//! result into words (quote-aware, globbing and variable expansion
//! active, command substitution disabled). A fake argv[0] is
//! prepended so getopt skips the first word.
//!
//! Aeris divergence (lib.rs note 4): the tokenizer is quote-aware
//! whitespace splitting only — no globbing, no variable expansion, no
//! backslash escapes (the pinned reference strategies do not use
//! them). The fake argv[0] quirk is neutralized: every token of the
//! file is parsed.

use crate::error::DpiError;

/// Split config-file text into tokens: whitespace-separated, with
/// `"` and `'` quoting (a quoted run is one token even across
/// whitespace; adjacent quoted and unquoted runs concatenate, e.g.
/// `--name="My Profile"` and `--na"me"=x` behave like wordexp quote
/// removal). `\n`/`\r`/`\t` count as whitespace (parity: the
/// reference pre-replaces them with spaces).
pub fn tokenize_config(text: &str) -> Result<Vec<String>, DpiError> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            // wordexp whitespace class after the reference's \n\r\t
            // pre-replacement (space is the remaining separator).
            ' ' | '\n' | '\r' | '\t' => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            '"' | '\'' => {
                has_token = true;
                let quote = c;
                let mut closed = false;
                for qc in chars.by_ref() {
                    if qc == quote {
                        closed = true;
                        break;
                    }
                    current.push(qc);
                }
                // unterminated quote: the reference wordexp fails on
                // it; Aeris reports it as a typed error.
                if !closed {
                    return Err(DpiError::UnterminatedQuote);
                }
            }
            _ => {
                has_token = true;
                current.push(c);
            }
        }
    }
    if has_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Detect and resolve the `@file`/`$file` first-argument config mode
/// (parity `argv[1][0] == '@' || argv[1][0] == '$'`). Returns the
/// replacement token list, or `None` when the first token is not a
/// config-file reference. Parity: the mode triggers on the FIRST
/// argument only and replaces the whole token list (remaining
/// arguments are ignored by the reference — `argv` is overwritten).
pub fn resolve_config_file(tokens: &[String]) -> Result<Option<Vec<String>>, DpiError> {
    let Some(first) = tokens.first() else {
        return Ok(None);
    };
    let Some(path) = first.strip_prefix('@').or_else(|| first.strip_prefix('$')) else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(path).map_err(|source| DpiError::ConfigFileRead {
        path: path.to_owned(),
        source,
    })?;
    Ok(Some(tokenize_config(&text)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitespace_split() {
        let t = tokenize_config("--name=x --filter-tcp=443").unwrap();
        assert_eq!(
            t,
            vec!["--name=x".to_string(), "--filter-tcp=443".to_string()]
        );
        // \n\r\t are whitespace (parity pre-replacement)
        let t = tokenize_config("--a\r\n\t--b").unwrap();
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn quotes_are_removed_and_group() {
        let t = tokenize_config(r#"--hostlist="list general.txt" --name=x"#).unwrap();
        assert_eq!(
            t,
            vec![
                "--hostlist=list general.txt".to_string(),
                "--name=x".to_string()
            ]
        );
        // single quotes
        let t = tokenize_config("--x='a b'").unwrap();
        assert_eq!(t, vec!["--x=a b".to_string()]);
        // adjacent quoted run concatenates
        let t = tokenize_config(r#"--na"me"=v"#).unwrap();
        assert_eq!(t, vec!["--name=v".to_string()]);
        // empty quoted token is a token
        let t = tokenize_config("--x=''").unwrap();
        assert_eq!(t, vec!["--x=".to_string()]);
    }

    #[test]
    fn empty_and_blank_input() {
        assert!(tokenize_config("").unwrap().is_empty());
        assert!(tokenize_config("   \n\t ").unwrap().is_empty());
    }
}
