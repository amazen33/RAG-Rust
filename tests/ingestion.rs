use std::num::NonZeroUsize;

use rag_rust::{
    TopK,
    ingestion::{
        AuditWriteError, IngestionAudit, IngestionAuditOutcome, IngestionAuditRecord,
        IngestionContext, IngestionError, IngestionReceipt, MemoryIngestionAudit, ingest_chunks,
    },
    retrieval::MemoryStore,
};

const CONTEXT: IngestionContext = IngestionContext {
    request_id: 12,
    correlation_id: 34,
    source_token_digest: [0xa5; 16],
};

fn capacity(count: usize) -> NonZeroUsize {
    NonZeroUsize::new(count).unwrap()
}

#[test]
fn ingests_pre_redacted_chunks_and_records_operational_metadata() {
    let mut store = MemoryStore::default();
    let mut audit = MemoryIngestionAudit::new(capacity(2));
    let receipt = ingest_chunks(
        &mut store,
        &mut audit,
        CONTEXT,
        vec![
            "warehouse opens at nine".into(),
            "warehouse west gate".into(),
        ],
    )
    .unwrap();

    assert_eq!(
        receipt,
        IngestionReceipt {
            chunk_count: 2,
            audit_receipt: 12
        }
    );
    let records: Vec<_> = audit.records().copied().collect();
    assert_eq!(
        records,
        [IngestionAuditRecord {
            context: CONTEXT,
            chunk_count: 2,
            outcome: IngestionAuditOutcome::Accepted,
        }]
    );
    let hits = store.query("warehouse gate", TopK::default());
    assert_eq!(hits.len(), 2);
    assert_eq!((hits[0].text, hits[0].score), ("warehouse west gate", 2));
    assert_eq!(hits[1].text, "warehouse opens at nine");
}

struct RejectAcceptance {
    attempts: Vec<IngestionAuditRecord>,
    accept_failure_record: bool,
}

impl IngestionAudit for RejectAcceptance {
    type Receipt = ();

    fn append(&mut self, record: IngestionAuditRecord) -> Result<(), AuditWriteError> {
        self.attempts.push(record);
        if self.accept_failure_record && record.outcome == IngestionAuditOutcome::AuditWriteFailed {
            Ok(())
        } else {
            Err(AuditWriteError)
        }
    }
}

#[test]
fn audit_failure_preserves_full_store_and_attempts_failure_evidence() {
    let mut store = MemoryStore::new(capacity(2));
    store.insert("existing-1".into(), "retained first".into());
    store.insert("existing-2".into(), "retained second".into());
    let mut audit = RejectAcceptance {
        attempts: Vec::new(),
        accept_failure_record: true,
    };

    let result = ingest_chunks(
        &mut store,
        &mut audit,
        CONTEXT,
        vec!["candidate one".into(), "candidate two".into()],
    );
    assert_eq!(
        result,
        Err(IngestionError::AuditUnavailable {
            failure_recorded: true
        })
    );
    assert!(store.query("candidate", TopK::default()).is_empty());
    let hits = store.query("retained", TopK::default());
    assert_eq!(
        [hits[0].text, hits[1].text],
        ["retained first", "retained second"]
    );
    assert_eq!(
        audit.attempts,
        [
            IngestionAuditRecord {
                context: CONTEXT,
                chunk_count: 2,
                outcome: IngestionAuditOutcome::Accepted
            },
            IngestionAuditRecord {
                context: CONTEXT,
                chunk_count: 2,
                outcome: IngestionAuditOutcome::AuditWriteFailed
            },
        ]
    );
}

#[test]
fn fully_unavailable_sink_fails_closed() {
    let mut store = MemoryStore::default();
    let mut audit = RejectAcceptance {
        attempts: Vec::new(),
        accept_failure_record: false,
    };
    let result = ingest_chunks(&mut store, &mut audit, CONTEXT, vec!["candidate".into()]);
    assert_eq!(
        result,
        Err(IngestionError::AuditUnavailable {
            failure_recorded: false
        })
    );
    assert_eq!(audit.attempts.len(), 2);
    assert_eq!(
        audit.attempts[1].outcome,
        IngestionAuditOutcome::AuditWriteFailed
    );
    assert!(store.query("candidate", TopK::default()).is_empty());
}

#[test]
fn invalid_batches_stop_before_audit_or_index_mutation() {
    let mut store = MemoryStore::default();
    let mut audit = MemoryIngestionAudit::new(capacity(2));
    assert_eq!(
        ingest_chunks(&mut store, &mut audit, CONTEXT, vec![]),
        Err(IngestionError::EmptyBatch)
    );
    assert_eq!(
        ingest_chunks(
            &mut store,
            &mut audit,
            CONTEXT,
            vec!["candidate".into(), " \n\u{2003}".into()]
        ),
        Err(IngestionError::BlankChunk { index: 1 })
    );
    assert_eq!(audit.records().count(), 0);
    assert!(store.query("candidate", TopK::default()).is_empty());
}

#[test]
fn collision_late_in_batch_preserves_the_retained_chunk() {
    let mut store = MemoryStore::new(capacity(1));
    let mut audit = MemoryIngestionAudit::new(capacity(2));
    let receipt = ingest_chunks(
        &mut store,
        &mut audit,
        CONTEXT,
        vec!["first".into(), "retained".into()],
    )
    .unwrap();
    assert_eq!(receipt.chunk_count, 2);
    assert!(store.query("first", TopK::default()).is_empty());

    let retry = ingest_chunks(
        &mut store,
        &mut audit,
        CONTEXT,
        vec!["candidate".into(), "replacement".into()],
    );
    assert_eq!(retry, Err(IngestionError::OccupiedChunkId { index: 1 }));
    assert_eq!(audit.records().count(), 1);
    assert_eq!(store.query("retained", TopK::default()).len(), 1);
    assert!(
        store
            .query("candidate replacement", TopK::default())
            .is_empty()
    );
}

#[test]
fn memory_audit_evicts_oldest_evidence_at_capacity() {
    let mut store = MemoryStore::default();
    let mut audit = MemoryIngestionAudit::new(capacity(1));
    ingest_chunks(&mut store, &mut audit, CONTEXT, vec!["first".into()]).unwrap();
    let later = IngestionContext {
        request_id: 56,
        ..CONTEXT
    };
    ingest_chunks(&mut store, &mut audit, later, vec!["second".into()]).unwrap();
    let records: Vec<_> = audit.records().collect();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].context, later);
}
