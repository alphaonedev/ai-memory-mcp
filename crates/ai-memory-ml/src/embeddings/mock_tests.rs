// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::test_support::*;
use super::*;

#[test]
fn mock_local_new() {
    let embedder = MockEmbedder::new_local();
    assert!(embedder.is_ok());
}

#[test]
fn mock_ollama_new() {
    let embedder = MockEmbedder::new_ollama();
    match embedder {
        MockEmbedder::Ollama => {}
        _ => panic!("expected Ollama variant"),
    }
}

#[test]
fn mock_local_dim() {
    let embedder = MockEmbedder::new_local().unwrap();
    assert_eq!(embedder.dim(), MINILM_DIM);
}

#[test]
fn mock_ollama_dim() {
    let embedder = MockEmbedder::new_ollama();
    assert_eq!(embedder.dim(), NOMIC_DIM);
}

#[test]
fn mock_embed_local_deterministic() {
    let embedder = MockEmbedder::new_local().unwrap();
    let e1 = embedder.embed("test").unwrap();
    let e2 = embedder.embed("test").unwrap();
    assert_eq!(e1, e2);
}

#[test]
fn mock_embed_local_dimension() {
    let embedder = MockEmbedder::new_local().unwrap();
    let embedding = embedder.embed("hello world").unwrap();
    assert_eq!(embedding.len(), MINILM_DIM);
}

#[test]
fn mock_embed_ollama_dimension() {
    let embedder = MockEmbedder::new_ollama();
    let embedding = embedder.embed("hello world").unwrap();
    assert_eq!(embedding.len(), NOMIC_DIM);
}

#[test]
fn mock_embed_batch_local() {
    let embedder = MockEmbedder::new_local().unwrap();
    let texts = vec!["text1", "text2", "text3"];
    let embeddings = embedder.embed_batch(&texts).unwrap();
    assert_eq!(embeddings.len(), 3);
    for emb in embeddings {
        assert_eq!(emb.len(), MINILM_DIM);
    }
}

#[test]
fn mock_embed_batch_ollama() {
    let embedder = MockEmbedder::new_ollama();
    let texts = vec!["text1", "text2"];
    let embeddings = embedder.embed_batch(&texts).unwrap();
    assert_eq!(embeddings.len(), 2);
    for emb in embeddings {
        assert_eq!(emb.len(), NOMIC_DIM);
    }
}

#[test]
fn mock_local_model_description() {
    let embedder = MockEmbedder::new_local().unwrap();
    let desc = embedder.model_description();
    assert!(desc.contains("MiniLM"));
    assert!(desc.contains("384"));
}

#[test]
fn mock_ollama_model_description() {
    let embedder = MockEmbedder::new_ollama();
    let desc = embedder.model_description();
    assert!(desc.contains("nomic"));
    assert!(desc.contains("768"));
}

#[test]
fn mock_embed_different_texts_different_vectors() {
    let embedder = MockEmbedder::new_local().unwrap();
    let e1 = embedder.embed("text one").unwrap();
    let e2 = embedder.embed("text two").unwrap();
    // Different inputs should generally produce different embeddings
    assert_ne!(e1[0], e2[0]);
}
