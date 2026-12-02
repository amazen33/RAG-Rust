use std::num::NonZeroUsize;

use rag_rust::{
    TopK,
    retrieval::{MemoryHit, MemoryStore},
};

#[test]
fn ranks_distinct_shared_terms_and_limits_results() {
    let mut store = MemoryStore::default();
    store.insert("repeat".into(), "Ferry ferry ferry".into());
    store.insert("best".into(), "A lighthouse marks the ferry pier.".into());
    store.insert("different".into(), "The garden has a pond.".into());

    let query = "ferry, lighthouse pier pier";
    let hits = store.query(query, TopK::default());
    assert_eq!(
        hits,
        [
            MemoryHit {
                text: "A lighthouse marks the ferry pier.",
                index: 0,
                backend: "memory",
                score: 3,
            },
            MemoryHit {
                text: "Ferry ferry ferry",
                index: 1,
                backend: "memory",
                score: 1,
            },
        ]
    );
    assert_eq!(store.query(query, TopK::try_from(1).unwrap()), hits[..1]);
}

#[test]
fn normalizes_case_punctuation_and_underscores() {
    let samples = [
        ("ORBIT_9,", "orbit/9.", 2),
        ("DÉPÔT!", "dépôt.", 1),
        ("GROSS", "groß.", 1),
        ("MASSE", "MAẞE.", 1),
        ("ΝΟΣ", "νος.", 1),
        ("\u{13a9}", "\u{ab79}.", 1),
    ];
    for (query, document, score) in samples {
        let mut store = MemoryStore::default();
        store.insert("chunk".into(), document.into());
        let hits = store.query(query, TopK::default());
        assert_eq!(hits.len(), 1, "query {query:?}, document {document:?}");
        assert_eq!(hits[0].text, document);
        assert_eq!(hits[0].score, score);
    }

    let mut store = MemoryStore::default();
    store.insert("dotless".into(), "ı".into());
    assert!(store.query("i", TopK::default()).is_empty());
}

#[test]
fn keeps_complete_privacy_tokens_atomic() {
    let digest = "a5".repeat(16);
    let token = format!("<PII_ACCOUNT_ALIAS_V1_{digest}>");
    let other = format!("<PII_ACCOUNT_ALIAS_V1_{}>", "b7".repeat(16));
    let document = format!("before{token}after");

    let mut store = MemoryStore::default();
    store.insert("different".into(), other);
    store.insert("matched".into(), document.clone());

    let hits = store.query(&format!("{token},"), TopK::default());
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].text, document);
    assert_eq!(hits[0].score, 1);
    assert!(
        store
            .query("PII account alias V1", TopK::default())
            .is_empty()
    );
    assert!(store.query(&digest, TopK::default()).is_empty());
    assert_eq!(store.query("before after", TopK::default())[0].score, 2);
}

#[test]
fn updates_order_on_replacement_and_evicts_the_oldest_chunk() {
    let mut store = MemoryStore::new(NonZeroUsize::new(2).unwrap());
    store.insert("first".into(), "station red".into());
    store.insert("second".into(), "station green".into());
    assert_eq!(
        store.query("station", TopK::default())[0].text,
        "station red"
    );

    store.insert("first".into(), "station blue".into());
    let hits = store.query("station", TopK::default());
    assert_eq!(hits[0].text, "station green");
    assert_eq!(hits[1].text, "station blue");
    assert!(store.query("red", TopK::default()).is_empty());

    store.insert("third".into(), "station yellow".into());
    let hits = store.query("station", TopK::default());
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].text, "station blue");
    assert_eq!(hits[1].text, "station yellow");
    assert!(store.query("green", TopK::default()).is_empty());
}

#[test]
fn removes_only_the_target_chunk_and_reuses_capacity() {
    let mut store = MemoryStore::new(NonZeroUsize::new(2).unwrap());
    store.insert("a".into(), "beacon on shore".into());
    store.insert("b".into(), "beacon on island".into());
    assert!(store.remove("a"));
    assert!(!store.remove("a"));

    store.insert("c".into(), "beacon on hill".into());
    let hits = store.query("beacon", TopK::default());
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].text, "beacon on island");
    assert_eq!(hits[1].text, "beacon on hill");
}

#[test]
fn returns_no_results_for_empty_or_unrelated_queries() {
    let mut store = MemoryStore::default();
    assert!(store.query("track", TopK::default()).is_empty());
    store.insert("chunk".into(), "freight at the track".into());
    for query in ["", "!?<>_", "summit"] {
        assert!(store.query(query, TopK::default()).is_empty());
    }
}

#[test]
fn default_store_keeps_at_most_ten_thousand_chunks() {
    let mut store = MemoryStore::default();
    store.insert("0".into(), "stone".into());
    for i in 1..=10_000 {
        let word = format!("marker{i}");
        store.insert(i.to_string(), word);
    }
    assert!(store.query("stone", TopK::default()).is_empty());
    assert_eq!(store.query("marker1", TopK::default()).len(), 1);
    assert_eq!(store.query("marker10000", TopK::default()).len(), 1);
}
