//! Injection-safe SQL identifier validation and dialect-aware quoting.

use core::fmt;

use forge_foundation::{ForgeError, Result};
use serde::{Deserialize, Serialize};

use crate::ERR_DATA_INVALID_IDENTIFIER;
use crate::query::SqlDialect;

/// Maximum permitted length (in ASCII bytes) for a SQL [`Identifier`].
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// A validated, injection-safe SQL identifier (table or column name).
///
/// [`Identifier::new`] strictly accepts only non-empty ASCII strings matching
/// `[A-Za-z_][A-Za-z0-9_]*` up to [`MAX_IDENTIFIER_LEN`] (128) bytes. Quotes,
/// whitespace, semicolons, SQL comment tokens (`--`, `/*`), NUL bytes, leading
/// digits, and non-ASCII characters are rejected with [`ERR_DATA_INVALID_IDENTIFIER`]
/// before any SQL text can be built.
///
/// # Examples
///
/// ```
/// use forge_data::{Identifier, SqlDialect};
///
/// let table = Identifier::new("user_accounts")?;
/// assert_eq!(table.as_str(), "user_accounts");
/// assert_eq!(table.quote(SqlDialect::Postgres), "\"user_accounts\"");
/// assert_eq!(table.quote(SqlDialect::SqlServer), "[user_accounts]");
///
/// assert!(Identifier::new("users; DROP TABLE users--").is_err());
/// # Ok::<(), forge_foundation::ForgeError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Identifier(String);

impl Identifier {
    /// Validates and constructs an injection-safe SQL [`Identifier`].
    ///
    /// # Errors
    ///
    /// Returns [`ERR_DATA_INVALID_IDENTIFIER`] (with [`forge_foundation::ErrorDomain::Foundation`])
    /// if `name` is empty, longer than [`MAX_IDENTIFIER_LEN`], does not start with
    /// an ASCII letter or `_`, or contains any character outside `[A-Za-z0-9_]`.
    pub fn new(name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        let bytes = name.as_bytes();

        if bytes.is_empty() {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_IDENTIFIER,
                "SQL identifier must not be empty",
            ));
        }

        if bytes.len() > MAX_IDENTIFIER_LEN {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_IDENTIFIER,
                format!("SQL identifier exceeds maximum length of {MAX_IDENTIFIER_LEN} characters"),
            ));
        }

        let first = bytes[0];
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_IDENTIFIER,
                "SQL identifier must start with an ASCII letter or underscore",
            )
            .with_context(sanitize_for_context(&name)));
        }

        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(ForgeError::new(
                ERR_DATA_INVALID_IDENTIFIER,
                "SQL identifier may contain only ASCII letters, digits, and underscores",
            )
            .with_context(sanitize_for_context(&name)));
        }

        Ok(Self(name))
    }

    /// Returns the validated identifier string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Formats this validated identifier with dialect-appropriate quoting.
    pub fn quote(&self, dialect: SqlDialect) -> String {
        match dialect {
            SqlDialect::Ansi | SqlDialect::Postgres | SqlDialect::Sqlite => {
                format!("\"{}\"", self.0)
            }
            SqlDialect::SqlServer => format!("[{}]", self.0),
        }
    }
}

fn sanitize_for_context(raw: &str) -> String {
    raw.chars()
        .take(64)
        .map(|ch| if ch.is_control() { '?' } else { ch })
        .collect()
}

impl AsRef<str> for Identifier {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<&str> for Identifier {
    type Error = ForgeError;

    fn try_from(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl TryFrom<String> for Identifier {
    type Error = ForgeError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use forge_foundation::ErrorDomain;

    use super::*;

    #[test]
    fn accepts_valid_ascii_identifiers() -> Result<()> {
        for valid in [
            "a",
            "_",
            "_forge_migrations",
            "users",
            "UserAccounts_2026",
            "col_0",
            &"a".repeat(MAX_IDENTIFIER_LEN),
        ] {
            let ident = Identifier::new(valid)?;
            assert_eq!(ident.as_str(), valid);
        }
        Ok(())
    }

    #[test]
    fn rejects_sql_injection_attempts_and_invalid_names() {
        let malicious_inputs = [
            "",
            "users; DROP TABLE users--",
            "col' OR '1'='1",
            "users/*comment*/",
            "a b",
            "users\0admin",
            "\"users\"",
            "`users`",
            "[users]",
            "users--comment",
            "users;DELETE",
            "1leading_digit",
            "table.column",
            "schema/table",
            "user-name",
            "us\u{00e9}rs",
            "users\nDROP TABLE x",
        ];

        for bad in malicious_inputs {
            let res = Identifier::new(bad);
            assert!(res.is_err(), "expected rejection for input: {bad:?}");
            if let Err(err) = res {
                assert_eq!(err.domain(), ErrorDomain::Foundation);
                assert_eq!(err.code(), ERR_DATA_INVALID_IDENTIFIER);
            }
        }

        let too_long = "x".repeat(MAX_IDENTIFIER_LEN + 1);
        let long_res = Identifier::new(too_long);
        assert!(long_res.is_err());
        if let Err(err) = long_res {
            assert_eq!(err.domain(), ErrorDomain::Foundation);
            assert_eq!(err.code(), ERR_DATA_INVALID_IDENTIFIER);
        }
    }

    #[test]
    fn quotes_identifiers_per_dialect() -> Result<()> {
        let ident = Identifier::new("orders")?;
        assert_eq!(ident.quote(SqlDialect::Ansi), "\"orders\"");
        assert_eq!(ident.quote(SqlDialect::Postgres), "\"orders\"");
        assert_eq!(ident.quote(SqlDialect::Sqlite), "\"orders\"");
        assert_eq!(ident.quote(SqlDialect::SqlServer), "[orders]");
        Ok(())
    }
}
