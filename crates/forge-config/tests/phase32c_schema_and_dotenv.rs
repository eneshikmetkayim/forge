//! Phase 32C integration tests for `forge-config`:
//! - Declarative `ConfigSchema` + `ConfigFieldRule` single-pass multi-error
//!   validation with guaranteed zero secret-value leakage.
//! - Pure-safe `.env` parser (`parse_dotenv`) handling comments, `export`,
//!   single/double-quoted escapes, inline comments, and exact 1-based line
//!   error diagnostics.

#![forbid(unsafe_code)]

use forge_config::{
    ConfigBuilder, ConfigFieldRule, ConfigSchema, DotEnvError, ERR_CONFIG_SCHEMA_VALIDATION,
    REDACTED_VALUE, parse_dotenv,
};
use forge_foundation::Result;

#[test]
fn config_schema_collects_all_errors_in_one_pass_and_never_echoes_secrets() -> Result<()> {
    let secret_placeholder = "placeholder-confidential-98765";
    let cfg = ConfigBuilder::new()
        .add_memory([
            ("app:name", "   "),
            ("server:port", "70000"),
            ("server:tls_enabled", "maybe"),
            ("app:env", "qa"),
            ("service:endpoint", "http://insecure.local"),
            ("vault:signing_material", secret_placeholder),
        ])
        .build()?;

    let schema = ConfigSchema::new()
        .field(ConfigFieldRule::new("app:missing_id").required())
        .field(ConfigFieldRule::new("app:name").required().non_empty())
        .field(
            ConfigFieldRule::new("server:port")
                .required()
                .int_range(1, 65535),
        )
        .field(
            ConfigFieldRule::new("server:tls_enabled")
                .required()
                .bool_flag(),
        )
        .field(
            ConfigFieldRule::new("app:env")
                .required()
                .one_of(&["dev", "staging", "prod"]),
        )
        .field(
            ConfigFieldRule::new("service:endpoint")
                .required()
                .prefix("https://"),
        )
        .field(
            ConfigFieldRule::new("vault:signing_material")
                .required()
                .prefix("vault://")
                .secret(true),
        );

    let err_list = schema.validate(&cfg).err();
    assert!(err_list.is_some());
    if let Some(errors) = err_list {
        assert_eq!(errors.len(), 7);
        let fields_and_rules: Vec<(&str, &str)> = errors
            .iter()
            .map(|e| (e.field.as_str(), e.rule.as_str()))
            .collect();
        assert_eq!(
            fields_and_rules,
            vec![
                ("app:missing_id", "required"),
                ("app:name", "non_empty"),
                ("server:port", "int_range"),
                ("server:tls_enabled", "bool_flag"),
                ("app:env", "one_of"),
                ("service:endpoint", "prefix"),
                ("vault:signing_material", "prefix"),
            ]
        );

        // Secret field error MUST NOT echo the secret value anywhere.
        let secret_err = &errors[6];
        assert!(!secret_err.message.contains(secret_placeholder));
        assert!(secret_err.message.contains(REDACTED_VALUE));
    }

    // Combined ForgeError summary also masks secret value and reports ERR_CONFIG_SCHEMA_VALIDATION.
    let forge_err = schema.validate_to_forge_error(&cfg).err();
    assert!(forge_err.is_some());
    if let Some(err) = forge_err {
        assert_eq!(err.code(), ERR_CONFIG_SCHEMA_VALIDATION);
        assert!(!err.message().contains(secret_placeholder));
        assert!(err.message().contains(REDACTED_VALUE));
    }

    // Valid config passes with zero errors.
    let valid_cfg = ConfigBuilder::new()
        .add_memory([
            ("app:missing_id", "svc-01"),
            ("app:name", "forge-gateway"),
            ("server:port", "8443"),
            ("server:tls_enabled", "TRUE"),
            ("app:env", "prod"),
            ("service:endpoint", "https://api.example.test"),
            ("vault:signing_material", "vault://demo-slot"),
        ])
        .build()?;
    assert!(schema.validate(&valid_cfg).is_ok());
    Ok(())
}

#[test]
fn parse_dotenv_supports_comments_exports_quotes_escapes_and_inline_comments() {
    let sample = "\
# Leading comment
   # Indented comment

APP_NAME=forge-worker   # inline comment outside quotes
export APP_ENV=production
export   WORKERS = 8 # tabs and spaces around '='
SINGLE_LITERAL='hello # not a comment \\n literal' # trailing comment
DOUBLE_ESCAPED=\"line1\\nline2\\r\\t\\\"quoted\\\"\\\\slash # inside\" # trailing comment
EMPTY_VAL=
HASH_UNQUOTED=abc#not-comment-no-space
";

    let parsed = parse_dotenv(sample);
    assert!(parsed.is_ok());
    if let Ok(map) = parsed {
        assert_eq!(
            map.get("APP_NAME").map(String::as_str),
            Some("forge-worker")
        );
        assert_eq!(map.get("APP_ENV").map(String::as_str), Some("production"));
        assert_eq!(map.get("WORKERS").map(String::as_str), Some("8"));
        assert_eq!(
            map.get("SINGLE_LITERAL").map(String::as_str),
            Some("hello # not a comment \\n literal")
        );
        assert_eq!(
            map.get("DOUBLE_ESCAPED").map(String::as_str),
            Some("line1\nline2\r\t\"quoted\"\\slash # inside")
        );
        assert_eq!(map.get("EMPTY_VAL").map(String::as_str), Some(""));
        assert_eq!(
            map.get("HASH_UNQUOTED").map(String::as_str),
            Some("abc#not-comment-no-space")
        );

        // Validate parsed dotenv map directly with ConfigSchema.
        let schema = ConfigSchema::new()
            .field(ConfigFieldRule::new("APP_NAME").required().non_empty())
            .field(ConfigFieldRule::new("APP_ENV").required().one_of(&[
                "development",
                "staging",
                "production",
            ]))
            .field(ConfigFieldRule::new("WORKERS").required().int_range(1, 64));
        assert!(schema.validate_map(&map).is_ok());
    }
}

#[test]
fn parse_dotenv_reports_exact_1_based_line_numbers_on_syntax_errors() {
    // Missing '=' on line 3.
    let missing_eq = "A=1\n# comment\nBROKEN_LINE\nB=2\n";
    let err1 = parse_dotenv(missing_eq).err();
    assert!(matches!(err1, Some(DotEnvError { line: 3, .. })));

    // Unterminated double quote on line 2.
    let unclosed_double_quote = "OK=yes\nBAD=\"unterminated\n";
    let err2 = parse_dotenv(unclosed_double_quote).err();
    assert!(matches!(err2, Some(DotEnvError { line: 2, .. })));

    // Unterminated single quote on line 4.
    let unclosed_single_quote = "# 1\n# 2\nA=1\nBAD='missing\n";
    let err3 = parse_dotenv(unclosed_single_quote).err();
    assert!(matches!(err3, Some(DotEnvError { line: 4, .. })));

    // Invalid escape sequence on line 2.
    let bad_escape = "A=1\nB=\"bad\\qescape\"\n";
    let err4 = parse_dotenv(bad_escape).err();
    assert!(matches!(err4, Some(DotEnvError { line: 2, .. })));

    // Trailing non-comment tokens after closing quote on line 3.
    let trailing_garbage = "A=1\nB=2\nC=\"ok\" extra_token\n";
    let err5 = parse_dotenv(trailing_garbage).err();
    assert!(matches!(err5, Some(DotEnvError { line: 3, .. })));

    // Invalid key starting with digit on line 1.
    let bad_key = "1BAD=value\n";
    let err6 = parse_dotenv(bad_key).err();
    assert!(matches!(err6, Some(DotEnvError { line: 1, .. })));
}
