// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::wire::SendMessageRequest;
use super::*;
use serde_json::json;

fn id(n: i64) -> JsonRpcId {
    JsonRpcId::Number(n)
}

#[test]
fn parse_rpc_distinguishes_malformed_json_from_invalid_request() {
    let (_, e) = parse_rpc(b"{not json").expect_err("malformed");
    assert_eq!(e.code, -32700);
    let (_, e) = parse_rpc(b"[1]").expect_err("array");
    assert_eq!(e.code, -32600);
    let (got, e) = parse_rpc(br#"{"jsonrpc":"1.0","id":7,"method":"x"}"#).expect_err("version");
    assert_eq!((got, e.code), (id(7), -32600));
    let (_, e) = parse_rpc(br#"{"jsonrpc":"2.0","id":1.5,"method":"x"}"#).expect_err("frac id");
    assert_eq!(e.code, -32600);
}

#[test]
fn classify_method_table() {
    assert_eq!(classify_method("SendMessage"), Ok(Method::SendMessage));
    for m in [
        "SendStreamingMessage",
        "SubscribeToTask",
        "GetExtendedAgentCard",
    ] {
        assert_eq!(classify_method(m).expect_err("unsupported").code, -32004);
    }
    for m in [
        "CreateTaskPushNotificationConfig",
        "GetTaskPushNotificationConfig",
        "ListTaskPushNotificationConfigs",
        "DeleteTaskPushNotificationConfig",
    ] {
        assert_eq!(classify_method(m).expect_err("push").code, -32003);
    }
    assert_eq!(classify_method("Nope").expect_err("unknown").code, -32601);
}

#[test]
fn http_status_table_is_first_party() {
    for (code, status) in [
        (-32001, 404),
        (-32002, 400),
        (-32003, 400),
        (-32004, 400),
        (-32005, 400),
        (-32006, 500),
        (-32007, 400),
        (-32008, 400),
        (-32009, 400),
        (-32700, 200),
        (-32600, 200),
        (-32601, 404),
        (-32602, 400),
        (-32603, 500),
    ] {
        assert_eq!(http_status_for(code), status, "code {code}");
    }
}

#[test]
fn version_header_rule() {
    assert!(check_version(None).is_ok());
    assert!(check_version(Some("1.0")).is_ok());
    assert_eq!(check_version(Some("0.3")).expect_err("old").code, -32009);
    assert_eq!(check_version(Some("")).expect_err("empty").code, -32009);
}

#[test]
fn send_message_flattens_text_and_data_and_rejects_files() {
    let ok = json!({"message": {"messageId": "m1", "role": "ROLE_USER",
        "parts": [{"text": "a"}, {"data": {"k": 1}}, {"text": "b"}]}});
    let got = parse_send_message(&ok).expect("parse");
    assert_eq!(got.text, "a{\"k\":1}b");
    assert_eq!(got.role, "ROLE_USER");
    for member in ["raw", "url", "file"] {
        let bad = json!({"message": {"messageId": "m1", "role": "ROLE_USER",
            "parts": [{member: "x"}]}});
        assert_eq!(parse_send_message(&bad).expect_err("file").code, -32005);
    }
    let unknown_role = json!({"message": {"messageId": "m1", "role": "operator",
        "parts": [{"text": "a"}]}});
    assert_eq!(
        parse_send_message(&unknown_role).expect_err("role").code,
        -32602
    );
    let push = json!({"message": {"messageId": "m1", "role": "ROLE_USER",
        "parts": [{"text": "a"}]},
        "configuration": {"taskPushNotificationConfig": {"url": "https://x", "taskId": "t"}}});
    assert_eq!(parse_send_message(&push).expect_err("push").code, -32003);
}

#[test]
fn stamp_carries_authenticated_principal_and_role_label() {
    assert_eq!(
        META_CONTENT_PRINCIPAL,
        crate::role_grounding::META_CONTENT_PRINCIPAL
    );
    let m = system_stamp("alice", "ROLE_AGENT");
    assert_eq!(m[META_CONTENT_PRINCIPAL], "alice");
    assert_eq!(m[META_A2A_ROLE], "ROLE_AGENT");
}

#[test]
fn system_stamp_degrades_invalid_principal_to_unknown_8682() {
    for bad in ["", "owner", "OWNER", "mixed", "../../etc"] {
        let m = system_stamp(bad, "ROLE_USER");
        assert_eq!(
            m[META_CONTENT_PRINCIPAL],
            crate::role_grounding::PRINCIPAL_UNKNOWN,
            "invalid principal {bad:?} must fail closed to unknown"
        );
        assert_eq!(m[META_A2A_ROLE], "ROLE_USER");
    }
}

#[test]
fn card_declares_only_what_is_served() {
    let c = to_value(&agent_card("https://h.example")).expect("card");
    assert_eq!(c["capabilities"]["streaming"], false);
    assert_eq!(c["capabilities"]["pushNotifications"], false);
    assert!(c.get("signatures").is_none());
    assert_eq!(c["supportedInterfaces"][0]["protocolBinding"], "JSONRPC");
    assert!(c["securitySchemes"].get("mtls").is_none());
}

#[test]
fn stored_state_strings_match_the_crate_task_state() {
    for (s, t) in [
        (state::SUBMITTED, TaskState::Submitted),
        (state::WORKING, TaskState::Working),
        (state::COMPLETED, TaskState::Completed),
        (state::FAILED, TaskState::Failed),
        (state::CANCELED, TaskState::Canceled),
    ] {
        assert_eq!(serde_json::to_value(&t).expect("ser"), json!(s));
        assert_eq!(state::is_terminal(s), t.is_terminal());
    }
    assert!(
        state::is_terminal("garbage"),
        "unreadable state fails closed"
    );
}

// --- serialisation evidence: exact wire JSON, pinned against literals
// --- taken from the A2A 1.0 specification examples. A future a2a-lf bump
// --- that changes the wire shape turns these red.

const SPEC_SEND_MESSAGE_REQUEST: &str =
    r#"{"message":{"messageId":"msg-1","role":"ROLE_USER","parts":[{"text":"hello"}]}}"#;
const SPEC_TASK: &str = r#"{"id":"task-1","contextId":"ctx-1","status":{"state":"TASK_STATE_COMPLETED","timestamp":"2026-10-31T12:00:00Z"},"artifacts":[{"artifactId":"receipt-m1","name":"memory-receipt","parts":[{"text":"stored as memory m1","mediaType":"text/plain"}]}],"history":[{"messageId":"msg-1","role":"ROLE_USER","parts":[{"text":"hello"}]}],"metadata":{"storage":"ai-memory-inbox"}}"#;
const SPEC_AGENT_CARD: &str = r#"{"name":"ai-memory","description":"Persistent memory for AI agents. Messages sent to this agent are stored in the authenticated caller's memory inbox.","version":"@VERSION@","supportedInterfaces":[{"url":"https://h.example/api/v1/a2a","protocolBinding":"JSONRPC","protocolVersion":"1.0"}],"capabilities":{"streaming":false,"pushNotifications":false,"extensions":[],"extendedAgentCard":false},"defaultInputModes":["text/plain","application/json"],"defaultOutputModes":["text/plain","application/json"],"skills":[{"id":"memory-inbox","name":"Memory inbox","description":"Store a message in the authenticated caller's memory inbox and track it as a task.","tags":["memory","inbox"]}],"securitySchemes":{"apiKey":{"apiKeySecurityScheme":{"location":"header","name":"x-api-key","description":"Per-agent API key presented in the x-api-key request header."}}},"securityRequirements":[{"schemes":{"apiKey":{"list":[]}}}]}"#;

#[test]
fn pin_send_message_request_round_trips_exactly() {
    let req: SendMessageRequest =
        serde_json::from_str(SPEC_SEND_MESSAGE_REQUEST).expect("deserialize");
    assert_eq!(
        serde_json::to_string(&req).expect("serialize"),
        SPEC_SEND_MESSAGE_REQUEST
    );
    let again: SendMessageRequest =
        serde_json::from_value(serde_json::to_value(&req).expect("ser")).expect("de");
    assert_eq!(again, req);
}

#[test]
fn pin_task_with_status_artifacts_history_round_trips_exactly() {
    let task: Task = serde_json::from_str(SPEC_TASK).expect("deserialize");
    assert_eq!(serde_json::to_string(&task).expect("serialize"), SPEC_TASK);
    assert_eq!(task.status.state, TaskState::Completed);
    let again: Task =
        serde_json::from_value(serde_json::to_value(&task).expect("ser")).expect("de");
    assert_eq!(again, task);
    // The first-party receipt artifact is the one pinned above.
    let art = receipt_artifact("m1");
    assert_eq!(Some(vec![art]), task.artifacts);
}

#[test]
fn pin_agent_card_round_trips_exactly() {
    // The card holds HashMap fields (upstream a2a-rs #361): compare PARSED
    // values, never bytes.
    let want = SPEC_AGENT_CARD.replace("@VERSION@", crate::PKG_VERSION);
    let card = agent_card("https://h.example");
    let got: Value = serde_json::to_value(&card).expect("serialize");
    let want_value: Value = serde_json::from_str(&want).expect("literal parses");
    assert_eq!(got, want_value);
    let again: AgentCard = serde_json::from_str(&want).expect("deserialize");
    assert_eq!(again, card);
}

#[test]
fn agent_card_canonical_bytes_are_stable_with_many_security_schemes() {
    let scheme = |name: &str| {
        SecurityScheme::ApiKey(ApiKeySecurityScheme {
            location: "header".to_string(),
            name: name.to_string(),
            description: None,
        })
    };
    let build = |names: &[&str]| {
        let mut card = agent_card("https://h.example");
        let mut schemes = HashMap::new();
        for n in names {
            schemes.insert((*n).to_string(), scheme(n));
        }
        // The requirement list is an ordered array; only the scheme map
        // insertion order (hence HashMap iteration order) varies.
        let reqs = ["k1", "k2", "k3"]
            .iter()
            .map(|n| HashMap::from([((*n).to_string(), Vec::new())]))
            .collect::<Vec<HashMap<String, Vec<String>>>>();
        card.security_schemes = Some(schemes);
        card.security_requirements = Some(reqs);
        card
    };
    let a = build(&["k1", "k2", "k3"]);
    let b = build(&["k3", "k1", "k2"]);
    let first = canonical_bytes(&a).expect("canonical");
    for _ in 0..8 {
        assert_eq!(canonical_bytes(&b).expect("canonical"), first);
        assert_eq!(canonical_bytes(&a).expect("canonical"), first);
    }
}

#[test]
fn public_url_validation_and_card_base_resolution() {
    // #8444 r2 code MEDIUM-3 / LOW-7: the card URL comes from configuration
    // and the daemon's own scheme, never from the request.
    assert_eq!(
        resolve_card_base_url(None, false, "127.0.0.1:9077"),
        "http://127.0.0.1:9077"
    );
    assert_eq!(
        resolve_card_base_url(None, true, "127.0.0.1:9077"),
        "https://127.0.0.1:9077",
        "a TLS daemon advertises https"
    );
    assert_eq!(
        resolve_card_base_url(Some("https://mem.example.org/"), false, "0.0.0.0:9077"),
        "https://mem.example.org",
        "a configured public URL wins and is trimmed"
    );
    // Userinfo URL assembled at runtime so no credential-shaped literal sits in the source.
    let userinfo_url = format!("https://{}@evil.example", ["user", "pw"].join(":"));
    // #8444 r4 sec INFO-1: a control character, built at runtime.
    let control_url = format!("https://h{}.example", char::from(1_u8));
    for hostile in [
        "javascript:alert(1)",
        "http://",
        "https://a b/c",
        userinfo_url.as_str(),
        "https://evil.example/?x=1",
        "https://evil.example#f",
        "https://mem.example.org/prefix",
        "ftp://x.example",
        "https://a\\b",
        "",
        control_url.as_str(),
        "https://:8443",
        "https://h.example:99999",
        "https://h.example:65536",
        "https://h.example:",
        "https://h.example:0",
        "https://h.example:8a",
    ] {
        assert_eq!(
            resolve_card_base_url(Some(hostile), true, "1.2.3.4:5"),
            "https://1.2.3.4:5",
            "invalid public url {hostile:?} must be ignored"
        );
    }
    assert!(valid_public_url(&format!("https://{}", "a".repeat(300))).is_none());
    // #8444 r4 sec INFO-2: the accepted authority forms.
    for good in [
        "https://h.example:8443",
        "http://127.0.0.1:1",
        "https://h.example:65535",
        "https://[::1]:9077",
        "https://[::1]",
    ] {
        assert_eq!(valid_public_url(good).as_deref(), Some(good), "{good}");
    }
    assert!(valid_public_url("https://[::1]x").is_none());
    assert!(valid_public_url("https://[]:80").is_none());
}

/// RFC 3986 `reg-name` characters beyond ALPHA / DIGIT (unreserved
/// punctuation and sub-delims), written out independently of the code
/// under test so the sweep below is an oracle, not a tautology.
const REG_NAME_PUNCT_8444: &str = "-._~!$&'()*+,;=";

#[test]
fn port_with_a_leading_zero_is_refused_8444() {
    // #8444 r5 code INFO-B: a non-canonical port is never echoed.
    for bad in [
        "https://h.example:08443",
        "https://h.example:00080",
        "https://h.example:01",
        "http://h.example:00",
        "https://[::1]:08443",
    ] {
        assert!(valid_public_url(bad).is_none(), "{bad}");
        assert_eq!(
            resolve_card_base_url(Some(bad), true, "1.2.3.4:5"),
            "https://1.2.3.4:5",
            "{bad}"
        );
    }
    for good in ["https://h.example:80", "https://h.example:1"] {
        assert_eq!(valid_public_url(good).as_deref(), Some(good), "{good}");
    }
}

#[test]
fn bracket_checks_are_pinned_8444() {
    // #8444 r5 sec INFO-1: an unbalanced bracket and a stray bracket in
    // a reg-name each refuse on their own.
    for bad in [
        "https://[::1",
        "https://h]x.example",
        "https://h[x.example",
        "https://[::1]]",
        "https://[[::1]]",
        "https://[::1]x",
        "https://[]:80",
    ] {
        assert!(valid_public_url(bad).is_none(), "{bad}");
    }
}

#[test]
fn host_predicate_is_rfc_3986_8444() {
    // #8444 r5 sec INFO-2: a bracketed host is an IPv6 literal (optional
    // `%25` zone), anything else is an RFC 3986 reg-name.
    for bad in [
        "https://[evil]",
        "https://[not-v6]:80",
        "https://[1.2.3.4]",
        "https://[::1%25]",
        "https://[::1%eth0]",
        "https://[::1%25e th]",
        "https://h<x>.example",
        "https://h\"x.example",
        "https://h{x}.example",
        "https://h|x.example",
        "https://h%2.example",
        "https://h%zzx.example",
        "https://h%.example",
        "https://h%2",
        "https://h%40evil.example",
        "https://h%2Fx.example",
        "https://h%00x.example",
        "https://h%0Ax.example",
        "https://h%3Ax.example",
        "https://h%25x.example",
        "https://h%61x.example",
        "https://h\u{e9}x.example",
        "https://\u{200b}.example",
    ] {
        assert!(valid_public_url(bad).is_none(), "{bad}");
    }
    for good in [
        "https://[::1]",
        "https://[2001:db8::1]:8443",
        "https://[fe80::1%25eth0]",
        "https://[::ffff:1.2.3.4]",
        "https://h.example",
        "http://127.0.0.1:9077",
        "https://h_x.example",
        "https://h~x.example",
        "https://a.b-c.example:65535",
    ] {
        assert_eq!(valid_public_url(good).as_deref(), Some(good), "{good}");
    }
}

#[test]
fn reg_name_percent_escapes_rejected_8681() {
    // #8681 — every `%HH` escape (upper and lower hex) in a reg-name host is
    // rejected fail-closed so WHATWG URL parsers never choke on an advertised
    // base URL; IPv6 zone IDs (`%25`) stay accepted inside `[...]`.
    for b in 0_u8..=u8::MAX {
        for url in [
            format!("https://h%{b:02X}x.example"),
            format!("https://h%{b:02x}x.example"),
        ] {
            assert!(
                valid_public_url(&url).is_none(),
                "byte {b:#04x} escape must be refused: {url:?}"
            );
        }
    }
    assert_eq!(
        valid_public_url("https://[fe80::1%25eth0]").as_deref(),
        Some("https://[fe80::1%25eth0]")
    );
}

#[test]
fn reg_name_byte_sweep_matches_the_rfc_set_8444() {
    // Every ASCII byte in the middle of a host: accepted exactly when it
    // is ALPHA, DIGIT, unreserved punctuation or a sub-delim. `%` needs
    // two hex digits and `:` begins a (non-numeric) port, so both refuse
    // on their own.
    for b in 0_u8..=127 {
        let c = char::from(b);
        let url = format!("https://h{c}x.example");
        let expected = c.is_ascii_alphanumeric() || REG_NAME_PUNCT_8444.contains(c);
        assert_eq!(
            valid_public_url(&url).is_some(),
            expected,
            "byte {b:#04x} in {url:?}"
        );
    }
}

#[test]
fn hostile_public_url_stays_linear_8444() {
    // 100K+ inputs of every shape that reaches the host predicate refuse
    // in a bounded time (the length bound short-circuits before any scan).
    const BIG: usize = 120_000;
    const CEILING: std::time::Duration = std::time::Duration::from_millis(500);
    let started = std::time::Instant::now();
    for url in [
        format!("https://{}", "a".repeat(BIG)),
        format!("https://[{}]", ":".repeat(BIG)),
        format!("https://{}:80", "%".repeat(BIG)),
        format!("https://h.example:{}", "0".repeat(BIG)),
        format!("https://{}", "[".repeat(BIG)),
    ] {
        assert!(valid_public_url(&url).is_none());
    }
    assert!(started.elapsed() < CEILING, "{:?}", started.elapsed());
}

#[test]
fn negative_history_length_is_invalid_params() {
    // #8444 r2 code LOW-8.
    assert_eq!(history_length(None), Ok(None));
    assert_eq!(history_length(Some(0)), Ok(Some(0)));
    assert_eq!(history_length(Some(3)), Ok(Some(3)));
    let e = history_length(Some(-5)).expect_err("negative");
    assert_eq!((e.code, e.http_status), (-32602, 400));
}

#[test]
fn serialisation_failure_answers_a_well_formed_internal_error() {
    // #8444 r2 code LOW-4: never a bare `null` body.
    let failure = serde_json::from_str::<Value>("{").expect_err("invalid json");
    let body = envelope_or_internal_error(Err(failure));
    assert_eq!(
        body,
        json!({"jsonrpc": "2.0", "id": null,
               "error": {"code": -32603, "message": "internal error"}})
    );
    let ok = envelope_or_internal_error(Ok(json!({"k": 1})));
    assert_eq!(ok, json!({"k": 1}));
}

#[test]
fn terminal_follow_up_errors_are_unsupported_operation() {
    // #8444 r2 code MEDIUM-1 / sec MEDIUM-2.
    let e = A2aError::task_terminal("TASK_STATE_COMPLETED");
    assert_eq!((e.code, e.http_status), (-32004, 400));
    assert!(e.message.contains("TASK_STATE_COMPLETED"));
    let e = A2aError::task_changed_concurrently();
    assert_eq!((e.code, e.http_status), (-32004, 400));
    let e = A2aError::task_completion_exhausted();
    assert_eq!((e.code, e.http_status), (-32004, 400));
    assert!(!e.message.contains("retry"), "{e:?}");
}

#[test]
fn history_window_keeps_the_last_entries() {
    let entries = (0..4)
        .map(|i| A2aHistoryEntry {
            message_id: format!("m{i}"),
            ..A2aHistoryEntry::default()
        })
        .collect::<Vec<_>>();
    assert_eq!(history_window(entries.clone(), None).len(), 4);
    assert_eq!(history_window(entries.clone(), Some(0)).len(), 0);
    let last = history_window(entries.clone(), Some(2));
    assert_eq!(last[0].message_id, "m2");
    assert_eq!(history_window(entries, Some(99)).len(), 4);
}

#[test]
fn rendered_history_message_carries_ids_and_content() {
    let entry = A2aHistoryEntry {
        message_id: "m1".into(),
        role: "ROLE_USER".into(),
        context_id: "c1".into(),
        task_id: "t1".into(),
        memory_id: "mem".into(),
    };
    let m = message_from_entry(&entry, "hello");
    assert_eq!(m.message_id, "m1");
    assert_eq!(m.role, Role::User);
    assert_eq!(m.context_id.as_deref(), Some("c1"));
    assert_eq!(m.task_id.as_deref(), Some("t1"));
    assert_eq!(m.text(), Some("hello"));
}

#[test]
fn canonical_bytes_match_a_golden_string() {
    // #8444 r2 code INFO-1: a golden byte string, independent of the
    // implementation under test.
    let map = HashMap::from([("k3", 3), ("k1", 1), ("k2", 2)]);
    let value = json!({"b": 1, "a": {"d": 4, "c": [{"z": 0, "y": 1}]}});
    assert_eq!(
        canonical_bytes(&map).expect("canonical"),
        br#"{"k1":1,"k2":2,"k3":3}"#
    );
    assert_eq!(
        canonical_bytes(&value).expect("canonical"),
        br#"{"a":{"c":[{"y":1,"z":0}],"d":4},"b":1}"#
    );
}

fn error_object_without_timestamp(e: &A2aError) -> Value {
    let mut v = serde_json::to_value(e.to_error_object()).expect("ser");
    v["data"][0]["metadata"]
        .as_object_mut()
        .expect("metadata")
        .remove("timestamp");
    v
}

#[test]
fn pin_error_task_not_found_32001() {
    let got = error_object_without_timestamp(&A2aError::task_not_found());
    assert_eq!(
        got,
        json!({"code": -32001, "message": "task not found", "data": [{
            "@type": "type.googleapis.com/google.rpc.ErrorInfo",
            "reason": "TASK_NOT_FOUND",
            "domain": "a2a-protocol.org",
            "metadata": {}
        }]})
    );
    let env = error_envelope(&id(1), &A2aError::task_not_found());
    assert_eq!(env["jsonrpc"], "2.0");
    assert_eq!(env["id"], 1);
    assert_eq!(env["error"]["code"], -32001);
    assert!(env.get("result").is_none());
}

#[test]
fn pin_error_unsupported_operation_32004() {
    let got = error_object_without_timestamp(&A2aError::unsupported_operation());
    assert_eq!(
        got,
        json!({"code": -32004, "message": "this operation is not supported", "data": [{
            "@type": "type.googleapis.com/google.rpc.ErrorInfo",
            "reason": "UNSUPPORTED_OPERATION",
            "domain": "a2a-protocol.org",
            "metadata": {}
        }]})
    );
}

#[test]
fn round_trip_every_emitted_wire_struct() {
    let msg = Message::new(
        Role::Agent,
        vec![Part::text("t"), Part::data(json!({"k": 1}))],
    );
    let art = receipt_artifact("m9");
    let status = TaskStatus {
        state: TaskState::Working,
        message: None,
        timestamp: Some(Utc::now()),
    };
    let resp = wire::ListTasksResponse {
        tasks: vec![],
        next_page_token: String::new(),
        page_size: 50,
        total_size: 0,
    };
    macro_rules! round_trip {
        ($t:ty, $v:expr) => {{
            let v: $t = $v;
            let s = serde_json::to_string(&v).expect("ser");
            let back: $t = serde_json::from_str(&s).expect("de");
            assert_eq!(back, v, stringify!($t));
        }};
    }
    round_trip!(Message, msg.clone());
    round_trip!(Artifact, art);
    round_trip!(TaskStatus, status);
    round_trip!(wire::ListTasksResponse, resp);
    round_trip!(AgentCard, agent_card("http://localhost"));
    round_trip!(
        wire::SendMessageResponse,
        wire::SendMessageResponse::Message(msg)
    );
    round_trip!(wire::JsonRpcError, A2aError::internal().to_error_object());
    round_trip!(JsonRpcId, JsonRpcId::String("x".to_string()));
}
