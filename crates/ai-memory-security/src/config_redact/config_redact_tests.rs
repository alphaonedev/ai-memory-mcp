// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #3667 in the #3711 idiom — URL-valued settings render through the
/// allowlist: a store URL keeps scheme/host/port/database, an LLM base
/// URL keeps its origin, a credential-free local URL is unchanged. The
/// query string is never shown (it is where `password=` lives), so the
/// presence half asserts the origin and the negative half the canaries.
#[test]
fn url_values_render_from_the_allowlist_3667() {
    let mut value: toml::Value = toml::from_str(
        r#"
db = "postgres://ai:DB_CANARY@db.internal:5432/ai?password=Q_CANARY&sslmode=verify-full"
[llm]
base_url = "https://svc:LLM_CANARY@llm.internal/v1?token=T_CANARY"
[embeddings]
url = "http://localhost:11434"
[federation]
peers = ["https://u:PEER_CANARY@peer.internal:8443/m"]
"#,
    )
    .expect("fixture parses");
    redact_toml_value(&mut value);
    let rendered = toml::to_string_pretty(&value).expect("render");
    for (case_idx, secret) in [
        "DB_CANARY",
        "Q_CANARY",
        "LLM_CANARY",
        "T_CANARY",
        "PEER_CANARY",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !rendered.contains(secret),
            "canary #{case_idx} leaked into the rendered config"
        );
    }
    assert!(
        rendered.contains("postgres://db.internal:5432/ai"),
        "{rendered}"
    );
    assert!(rendered.contains("https://llm.internal"), "{rendered}");
    assert!(rendered.contains("http://localhost:11434"), "{rendered}");
    assert!(
        rendered.contains("https://peer.internal:8443"),
        "{rendered}"
    );
    assert!(!rendered.contains("sslmode"), "the query is never rendered");
}

/// #6102 — a `db` value renders through the db-path funnel with or
/// without `://`; a slashless URL (`https:` / `postgres:`) in any other
/// key renders through the URL funnel; an agent id `ai:x@host` (not a
/// URL scheme) is left as written. `(toml, must_contain)`.
#[test]
fn db_and_slashless_url_values_never_render_a_credential_6102() {
    const CANARY: &str = "SLASH_CANARY";
    // F6: the exact marker, reason included.
    const REDACTED_DB_PATH: &str = "<redacted-db-path: '@' or '=' may delimit a credential>";
    for (doc, want) in [
        (
            format!("db = \"postgres:/svc:{CANARY}@db.example/mem\""),
            REDACTED_DB_PATH,
        ),
        (
            format!("db = \"host=db.example password={CANARY}\""),
            REDACTED_DB_PATH,
        ),
        (
            format!("DB = \"svc:{CANARY}@db.example/mem\""),
            REDACTED_DB_PATH,
        ),
        (
            format!("db = \"SQLITE://svc:{CANARY}@x/db\""),
            "sqlite://<redacted-authority>",
        ),
        (
            "db = \"/var/lib/ai-memory/a.db\"".to_string(),
            "/var/lib/ai-memory/a.db",
        ),
        (
            format!("[llm]\nbase_url = \"HTTPS:svc:a@{CANARY}/x@llm.example/v1\""),
            "https://<redacted-authority>",
        ),
        (
            format!("[llm]\nbase_url = \"https:svc:{CANARY}@llm.example/v1\""),
            "https://llm.example",
        ),
        (
            format!("[federation]\nstore = \"Postgres:svc:{CANARY}@db/m\""),
            "<no scheme>://<unparseable>",
        ),
        // LOW-3: a scheme outside SLASHLESS_URL_SCHEMES fails closed.
        (
            format!("[llm]\nbase_url = \"ftp:svc:{CANARY}@llm.example/v1\""),
            "ftp://llm.example",
        ),
        (
            format!("[llm]\nbase_url = \"gopher:svc:{CANARY}@llm.example/x\""),
            "<no scheme>://<unparseable>",
        ),
        (
            format!("[llm]\nbase_url = \"x-vendor+v1.2:svc:{CANARY}@llm.example\""),
            "<no scheme>://<unparseable>",
        ),
    ] {
        let mut value: toml::Value = toml::from_str(&doc).expect("fixture parses");
        redact_toml_value(&mut value);
        let rendered = toml::to_string_pretty(&value).expect("render");
        assert!(!rendered.contains(CANARY), "canary leaked for want={want}");
        assert!(rendered.contains(want), "{doc:?} rendered {rendered}");
    }
    let mut value: toml::Value =
        toml::from_str("agent_id = \"ai:claude@host-1\"").expect("fixture parses");
    redact_toml_value(&mut value);
    let rendered = toml::to_string_pretty(&value).expect("render");
    assert!(rendered.contains("ai:claude@host-1"), "{rendered}");
}

/// LOW-3 (#6102): `scheme:` + userinfo of ANY RFC 3986 scheme renders
/// through the URL funnel, so no scheme list decides whether a
/// credential is printed. Generative over schemes, case and shapes.
#[test]
fn any_scheme_with_userinfo_never_renders_a_credential_6102() {
    const CANARY: &str = "GEN_CANARY";
    const SCHEMES: &[&str] = &[
        "http", "https", "ftp", "ws", "wss", "gopher", "ldap", "redis", "mysql", "amqp", "mongodb",
        "smb", "x-vendor", "a+b.c-d", "z",
    ];
    const SHAPES: &[&str] = &[
        "svc:{C}@host.example/v1",
        "/svc:{C}@host.example/v1",
        "svc:a@{C}/x@host.example",
        "{C}@host.example",
        "svc:{C}@host.example:8080/p?q=1",
    ];
    for scheme in SCHEMES {
        for case in [scheme.to_string(), scheme.to_ascii_uppercase()] {
            for shape in SHAPES {
                let raw = format!("{case}:{}", shape.replace("{C}", CANARY));
                for key in ["base_url", "endpoint", "store"] {
                    let doc = format!("[section]\n{key} = \"{raw}\"");
                    let mut value: toml::Value = toml::from_str(&doc).expect("fixture parses");
                    redact_toml_value(&mut value);
                    let rendered = toml::to_string_pretty(&value).expect("render");
                    assert!(
                        !rendered.contains(CANARY),
                        "canary leaked for {case}:{key} ({shape})"
                    );
                }
            }
        }
    }
    // Not URLs: left as written.
    for plain in [
        "llama3:8b",
        "ai:claude@host-1",
        "no-at-sign:here",
        "plain text",
    ] {
        let doc = format!("[section]\nmodel = \"{plain}\"");
        let mut value: toml::Value = toml::from_str(&doc).expect("fixture parses");
        redact_toml_value(&mut value);
        let rendered = toml::to_string_pretty(&value).expect("render");
        assert!(rendered.contains(plain), "{plain:?} rendered {rendered}");
    }
}

#[test]
fn secret_value_keys_are_recognised_by_suffix_3432() {
    for key in [
        "api_key",
        "API_KEY",
        "ANTHROPIC_API_KEY",
        "hmac_secret",
        "secret",
        "key",
        "auth_token",
        "db_passphrase",
        "password",
        "aws_credentials",
    ] {
        assert!(is_secret_value_key(key), "{key} must be treated as secret");
    }
}

#[test]
fn pointer_and_lookalike_keys_are_not_redacted_3432() {
    // The `_env` / `_file` pointers are the SAFE alternative operators
    // migrate TO — masking them would hide the migration's whole point.
    // The rest are real config fields whose names merely contain a
    // secret word; over-redacting them would make the output useless.
    for key in [
        "api_key_env",
        "api_key_file",
        "api_key_source",
        "key_source",
        "keyword_search",
        "secret_screen_mode",
        "capability_tokens_enabled",
        "max_seq_tokens",
    ] {
        assert!(
            !is_secret_value_key(key),
            "{key} must NOT be treated as secret"
        );
    }
}

#[test]
fn nested_secret_values_are_masked_at_any_depth_3432() {
    let mut value: toml::Value = toml::from_str(
        r#"
tier = "smart"
api_key = "legacy-top-level-secret"
[reranker]
enabled = true
api_key = "reranker-secret-must-not-leak"
[llm]
backend = "xai"
api_key_env = "XAI_API_KEY"
[llm.auto_tag]
api_key = "auto-tag-secret-must-not-leak"
[hooks.subscription]
hmac_secret = "hmac-secret-must-not-leak"
"#,
    )
    .expect("fixture parses");
    redact_toml_value(&mut value);
    let rendered = toml::to_string_pretty(&value).expect("render");
    // #6585 — a failing check names the fixture by index and never
    // echoes the fixture or the rendering that carries it.
    for (fixture_idx, fixture) in [
        "legacy-top-level-secret",
        "reranker-secret-must-not-leak",
        "auto-tag-secret-must-not-leak",
        "hmac-secret-must-not-leak",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !rendered.contains(fixture),
            "credential fixture #{fixture_idx} leaked into the redacted rendering"
        );
    }
    // ALLOWED: the shape stays readable and the pointer stays visible.
    assert!(rendered.contains("tier = \"smart\""), "{rendered}");
    assert!(rendered.contains("backend = \"xai\""), "{rendered}");
    assert!(
        rendered.contains("api_key_env = \"XAI_API_KEY\""),
        "the env pointer must stay visible: {rendered}"
    );
    assert!(rendered.contains("enabled = true"), "{rendered}");
    assert!(rendered.contains(CONFIG_REDACTION_MASK), "{rendered}");
}

#[test]
fn non_string_secret_scalars_are_masked_too_3432() {
    let mut value: toml::Value = toml::from_str("api_key = 1234567890\n").expect("fixture parses");
    redact_toml_value(&mut value);
    let rendered = toml::to_string_pretty(&value).expect("render");
    assert!(
        !rendered.contains("1234567890"),
        "the output must not contain the forbidden text"
    );
}

#[test]
fn line_redaction_covers_toml_and_json_shapes_3432() {
    assert_eq!(
        redact_config_line("api_key = \"sk-must-not-leak\"").trim(),
        format!("api_key = \"{CONFIG_REDACTION_MASK}\"")
    );
    let json = redact_config_line("+      \"ANTHROPIC_API_KEY\": \"sk-must-not-leak\",");
    assert!(
        !json.contains("sk-must-not-leak"),
        "the output must not contain the forbidden text"
    );
    assert!(json.ends_with(','), "the JSON comma must survive: {json}");
    // Pointer + ordinary values pass through untouched.
    assert_eq!(
        redact_config_line("api_key_env = \"XAI_API_KEY\""),
        "api_key_env = \"XAI_API_KEY\""
    );
    assert_eq!(
        redact_config_line("base_url = \"http://127.0.0.1:11434\""),
        "base_url = \"http://127.0.0.1:11434\""
    );
    assert_eq!(redact_config_line("[reranker]"), "[reranker]");
}

/// AMENDMENT 1 (DENIED) — a MINIFIED client config puts the whole tree
/// on one line, so the first `:` sits after `"mcpServers"`. The
/// pre-amendment first-separator rule never reached the credential, and
/// the value here is deliberately NOT vendor-shaped so the value-shape
/// backstop cannot rescue it either.
#[test]
fn minified_single_line_json_masks_every_secret_pair_3432() {
    let line = concat!(
        r#"{"theme":"dark","mcpServers":{"x":{"command":"b","env":"#,
        r#"{"ANTHROPIC_API_KEY":"plain-value-3432","HMAC_SECRET":"other-plain-3432"}}}}"#
    );
    let got = redact_config_line(line);
    assert!(
        !got.contains("plain-value-3432"),
        "the output must not contain the forbidden text"
    );
    assert!(
        !got.contains("other-plain-3432"),
        "the output must not contain the forbidden text"
    );
    // ALLOWED: the structure and the non-secret values still read.
    assert!(got.contains(r#""ANTHROPIC_API_KEY""#), "{got}");
    assert!(got.contains(r#""HMAC_SECRET""#), "{got}");
    assert!(got.contains(r#""theme":"dark""#), "{got}");
    assert!(got.contains(r#""command":"b""#), "{got}");
    assert_eq!(
        got.matches(CONFIG_REDACTION_MASK).count(),
        2,
        "both pairs must be masked, not just the first: {got}"
    );
}

/// AMENDMENT 1 (DENIED) — a TOML inline table has the same shape: the
/// first `=` belongs to the non-secret outer key.
#[test]
fn toml_inline_table_masks_the_nested_secret_3432() {
    let got = redact_config_line(r#"auth = { user = "alice", token = "plain-inline-3432" }"#);
    assert!(
        !got.contains("plain-inline-3432"),
        "the output must not contain the forbidden text"
    );
    assert!(got.contains(r#"user = "alice""#), "{got}");
    assert!(got.contains("token = "), "{got}");
}

/// A `:` inside a quoted value is NOT a separator — the scan is
/// quote-aware, so a URL keeps its port.
#[test]
fn quoted_colon_is_not_a_separator_3432() {
    assert_eq!(
        redact_config_line(r#"base_url = "http://127.0.0.1:11434""#),
        r#"base_url = "http://127.0.0.1:11434""#
    );
}

/// AMENDMENT 2 (DENIED) — `serde`'s `invalid type` message embeds the
/// unexpected VALUE in the body, outside any gutter, and a numeric
/// secret is not vendor-shaped so the value-shape screen misses it.
#[test]
fn parse_error_masks_a_value_embedded_in_the_message_body_3432() {
    // `Debug` is required by `expect_err` (it prints the Ok value).
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct HasStringSecret {
        hmac_secret: String,
    }
    let err = toml::from_str::<HasStringSecret>("hmac_secret = 987654321321\n")
        .expect_err("an integer where a string is expected must fail");
    let raw = err.to_string();
    assert!(
        raw.contains("987654321321"),
        "fixture precondition: the raw Display must embed the value, got: {raw}"
    );
    let redacted = redact_parse_error(&err);
    assert!(
        !redacted.contains("987654321321"),
        "the message body leaked the value"
    );
    // ALLOWED: the class and the `expected …` tail survive.
    assert!(redacted.contains("invalid type"), "{redacted}");
    assert!(redacted.contains("expected"), "{redacted}");
}

/// An UNTERMINATED delimiter must mask to end-of-string, never fall
/// through — a truncated message must not be how a payload survives.
#[test]
fn unterminated_quote_masks_to_end_of_string_3432() {
    let got = mask_quoted_payloads("invalid value `dangling-secret-3432");
    assert!(
        !got.contains("dangling-secret-3432"),
        "the output must not contain the forbidden text"
    );
    assert!(got.contains(CONFIG_REDACTION_MASK), "{got}");
}

#[test]
fn parse_error_drops_the_echoed_source_line_3432() {
    let err = toml::from_str::<toml::Value>("api_key = \"sekrit-must-not-leak\"unclosed\n")
        .expect_err("fixture must fail to parse");
    let redacted = redact_parse_error(&err);
    assert!(
        !redacted.contains("sekrit-must-not-leak"),
        "redact_parse_error must drop the source line the TOML parser echoes"
    );
    // ALLOWED: the position survives, so the operator can still fix it.
    assert!(
        redacted.contains("line") || redacted.contains("TOML parse error"),
        "the position must survive: {redacted}"
    );
    assert!(!redacted.contains('\n'), "must be one line");
}

#[test]
fn parse_error_keeps_a_message_containing_a_pipe_3432() {
    // A diagnosis line that merely contains `|` is not a gutter row, so
    // the line SURVIVES the gutter filter. Its backticked payloads are
    // then masked by amendment 2 — the accepted cost of not having to
    // guess which quoted spans are identifiers and which are values.
    let got = redact_parse_error("expected one of `a` | `b`");
    assert!(got.starts_with("expected one of "), "{got}");
    assert!(got.contains(" | "), "the prose structure survives: {got}");
    assert_eq!(
        got.matches(CONFIG_REDACTION_MASK).count(),
        2,
        "both backticked payloads must be masked: {got}"
    );
}
