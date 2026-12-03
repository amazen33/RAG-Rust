use std::num::NonZeroUsize;

use rag_rust::{
    TopK,
    ingestion::{IngestionContext, IngestionError, MemoryIngestionAudit, ingest_document},
    retrieval::MemoryStore,
};

const CONTEXT: IngestionContext = IngestionContext {
    request_id: 15,
    correlation_id: 29,
    source_token_digest: [3; 16],
};

fn audit() -> MemoryIngestionAudit {
    MemoryIngestionAudit::new(NonZeroUsize::new(8).unwrap())
}

#[test]
fn document_ingestion_indexes_whole_privacy_tokens_and_audits_chunk_count() {
    let mut store = MemoryStore::default();
    let mut audit = audit();
    let token = format!("<PII_EMAIL_V1_{}>", "b4".repeat(16));
    let text = format!("{}{token} west entrance", "é".repeat(780));

    let result = ingest_document(&mut store, &mut audit, CONTEXT, &text).unwrap();
    assert_eq!(result.chunk_count, 2);
    assert_eq!(audit.records().next().unwrap().chunk_count, 2);
    let hits = store.query(&token, TopK::default());
    assert_eq!(hits.len(), 1);
    assert!(hits[0].text.ends_with("west entrance"));
    assert!(hits[0].text.contains(&token));
    assert!(store.query("email", TopK::default()).is_empty());
}

#[test]
fn accepts_a_document_that_expanded_past_the_raw_limit_after_redaction() {
    let mut store = MemoryStore::default();
    let mut audit = audit();
    let token = format!("<PII_EMAIL_V1_{}> ", "b4".repeat(16));
    // The Python reference expands 4,500 short email inputs to 216,000 characters.
    let document = token.repeat(4500);
    assert_eq!(document.chars().count(), 216_000);
    let result = ingest_document(&mut store, &mut audit, CONTEXT, &document).unwrap();
    assert!(result.chunk_count > 1);
    assert_eq!(audit.records().count(), 1);
    assert_eq!(
        audit.records().next().unwrap().chunk_count,
        result.chunk_count
    );
}

#[test]
fn blank_documents_and_oversized_tokens_stop_before_audit() {
    let mut store = MemoryStore::default();
    let mut audit = audit();
    assert_eq!(
        ingest_document(&mut store, &mut audit, CONTEXT, " \t\n"),
        Err(IngestionError::EmptyBatch)
    );

    let token = format!("<PII_{}_V1_{}>", "A".repeat(759), "d6".repeat(16));
    let text = format!("warehouse {token}");
    assert_eq!(
        ingest_document(&mut store, &mut audit, CONTEXT, &text),
        Err(IngestionError::PrivacyTokenTooLong { characters: 801 })
    );
    assert_eq!(audit.records().count(), 0);
    assert!(store.query("warehouse", TopK::default()).is_empty());
}
