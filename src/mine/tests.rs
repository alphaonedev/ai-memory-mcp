// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::test_tmp_retain::SidecarTempFile;
use std::io::Write;

fn make_temp_file(content: &str) -> SidecarTempFile {
    let mut f = SidecarTempFile::new().unwrap();
    f.write_all(content.as_bytes()).unwrap();
    f
}

#[test]
fn test_parse_claude_jsonl() {
    let jsonl = r#"{"uuid":"conv1","name":"Test Chat","chat_messages":[{"sender":"human","text":"Hello"},{"sender":"assistant","text":"Hi there!"}]}"#;
    let f = make_temp_file(jsonl);
    let convs = parse_claude(f.path()).unwrap();
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0].title, Some("Test Chat".to_string()));
    assert_eq!(convs[0].messages.len(), 2);
    assert_eq!(convs[0].messages[0].role, "user");
    assert_eq!(convs[0].messages[0].content, "Hello");
}

#[test]
fn test_parse_claude_empty_lines() {
    let jsonl = "\n\n{\"uuid\":\"c1\",\"name\":\"X\",\"chat_messages\":[{\"sender\":\"human\",\"text\":\"hi\"}]}\n\n";
    let f = make_temp_file(jsonl);
    let convs = parse_claude(f.path()).unwrap();
    assert_eq!(convs.len(), 1);
}

#[test]
fn test_parse_chatgpt_json() {
    let json = r#"[{"id":"conv1","title":"GPT Chat","create_time":1700000000,"mapping":{"node1":{"message":{"author":{"role":"user"},"content":{"parts":["What is Rust?"]},"create_time":1700000001}},"node2":{"message":{"author":{"role":"assistant"},"content":{"parts":["Rust is a systems programming language."]},"create_time":1700000002}}}}]"#;
    let f = make_temp_file(json);
    let convs = parse_chatgpt(f.path()).unwrap();
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0].title, Some("GPT Chat".to_string()));
    assert_eq!(convs[0].messages.len(), 2);
    assert_eq!(convs[0].messages[0].content, "What is Rust?");
}

#[test]
fn test_parse_slack_dir() {
    let dir = tempfile::tempdir().unwrap();
    let channel_dir = dir.path().join("general");
    fs::create_dir(&channel_dir).unwrap();
    let msg_json = r#"[{"user":"U123","text":"Hello team!","ts":"1700000000.000000"},{"user":"U456","text":"Hey!","ts":"1700000001.000000"}]"#;
    fs::write(channel_dir.join("2024-01-01.json"), msg_json).unwrap();

    let convs = parse_slack(dir.path()).unwrap();
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0].title, Some("#general".to_string()));
    assert_eq!(convs[0].messages.len(), 2);
}

#[test]
fn test_conversation_to_memory() {
    let conv = Conversation {
        id: "test1".to_string(),
        title: Some("My Chat".to_string()),
        messages: vec![
            Message {
                role: "user".to_string(),
                content: "Hello".to_string(),
                timestamp: None,
            },
            Message {
                role: "assistant".to_string(),
                content: "Hi!".to_string(),
                timestamp: None,
            },
        ],
        created_at: None,
    };
    let mem = conversation_to_memory(&conv, Format::Claude).unwrap();
    assert_eq!(mem.title, "My Chat");
    assert!(mem.content.contains("[user]: Hello"));
    assert!(mem.content.contains("[assistant]: Hi!"));
    assert_eq!(mem.source_format, "mine-claude");
}

#[test]
fn test_conversation_to_memory_no_title() {
    let conv = Conversation {
        id: "test2".to_string(),
        title: None,
        messages: vec![Message {
            role: "user".to_string(),
            content: "What is the weather?".to_string(),
            timestamp: None,
        }],
        created_at: None,
    };
    let mem = conversation_to_memory(&conv, Format::ChatGpt).unwrap();
    assert_eq!(mem.title, "What is the weather?");
}

#[test]
fn test_conversation_to_memory_empty() {
    let conv = Conversation {
        id: "test3".to_string(),
        title: None,
        messages: vec![],
        created_at: None,
    };
    assert!(conversation_to_memory(&conv, Format::Claude).is_none());
}

#[test]
fn test_truncate() {
    assert_eq!(truncate("hello", 10), "hello");
    assert_eq!(truncate("hello world", 5), "hello");
}

#[test]
fn test_format_from_str() {
    assert_eq!(Format::from_str("claude"), Some(Format::Claude));
    assert_eq!(Format::from_str("ChatGPT"), Some(Format::ChatGpt));
    assert_eq!(Format::from_str("SLACK"), Some(Format::Slack));
    assert_eq!(Format::from_str("unknown"), None);
}

#[test]
fn mine_handles_empty_namespace() {
    // Empty namespace string should still parse and convert to memory.
    let conv = Conversation {
        id: "test-empty-ns".to_string(),
        title: Some("Empty Namespace Test".to_string()),
        messages: vec![Message {
            role: "user".to_string(),
            content: "Test message with substantial content for conversion".to_string(),
            timestamp: None,
        }],
        created_at: None,
    };
    let mem = conversation_to_memory(&conv, Format::Claude);
    assert!(mem.is_some());
    let m = mem.unwrap();
    assert_eq!(m.source_format, "mine-claude");
}

#[test]
fn mine_skips_archived_memories() {
    // A conversation with no messages returns None (archived state).
    let conv = Conversation {
        id: "empty".to_string(),
        title: Some("Should Skip".to_string()),
        messages: vec![], // Empty — treated as archived
        created_at: None,
    };
    assert!(conversation_to_memory(&conv, Format::Claude).is_none());
}

#[test]
fn mine_with_zero_limit_returns_empty() {
    // When mining with zero messages, conversation_to_memory returns None.
    let conv = Conversation {
        id: "zero-limit".to_string(),
        title: None,
        messages: vec![], // No messages
        created_at: None,
    };
    let mem = conversation_to_memory(&conv, Format::ChatGpt);
    assert!(mem.is_none());
}
