//! Audited in-process ingestion of pre-redacted chunks.

use std::collections::VecDeque;
use std::fmt;
use std::num::NonZeroUsize;

use crate::{chunking::split_document, retrieval::MemoryStore};

/// Server-issued correlation values and the digest carried by a source token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IngestionContext {
    pub request_id: u128,
    pub correlation_id: u128,
    pub source_token_digest: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestionAuditOutcome {
    Accepted,
    AuditWriteFailed,
}

/// Operational metadata supplied to the audit boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IngestionAuditRecord {
    pub context: IngestionContext,
    pub chunk_count: usize,
    pub outcome: IngestionAuditOutcome,
}

/// A write failed at the audit boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditWriteError;

pub trait IngestionAudit {
    type Receipt;

    /// Append a record and acknowledge it once written to the selected sink.
    fn append(&mut self, record: IngestionAuditRecord) -> Result<Self::Receipt, AuditWriteError>;
}

/// A bounded audit sink for in-process development and tests.
pub struct MemoryIngestionAudit {
    records: VecDeque<IngestionAuditRecord>,
    capacity: NonZeroUsize,
}

impl MemoryIngestionAudit {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            records: VecDeque::new(),
            capacity,
        }
    }

    /// Iterate through retained records in append order.
    pub fn records(&self) -> impl Iterator<Item = &IngestionAuditRecord> {
        self.records.iter()
    }
}

impl IngestionAudit for MemoryIngestionAudit {
    type Receipt = u128;

    fn append(&mut self, record: IngestionAuditRecord) -> Result<Self::Receipt, AuditWriteError> {
        if self.records.len() == self.capacity.get() {
            self.records.pop_front();
        }
        self.records.push_back(record);
        Ok(record.context.request_id)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct IngestionReceipt<R> {
    pub chunk_count: usize,
    pub audit_receipt: R,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IngestionError {
    EmptyBatch,
    PrivacyTokenTooLong { characters: usize },
    BlankChunk { index: usize },
    OccupiedChunkId { index: usize },
    AuditUnavailable { failure_recorded: bool },
}

impl fmt::Display for IngestionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBatch => formatter.write_str("ingestion needs at least one chunk"),
            Self::PrivacyTokenTooLong { characters } => write!(
                formatter,
                "privacy token has {characters} characters and exceeds the chunk limit"
            ),
            Self::BlankChunk { index } => write!(formatter, "chunk {index} is blank"),
            Self::OccupiedChunkId { index } => {
                write!(formatter, "chunk {index} is already indexed")
            }
            Self::AuditUnavailable { .. } => formatter.write_str("ingestion audit unavailable"),
        }
    }
}

impl std::error::Error for IngestionError {}

/// Split and ingest a pre-redacted document.
///
/// Callers apply raw request limits before redaction, which can expand the
/// document. Chunks contain at most 800 Unicode characters and overlap by
/// up to 120 characters. Complete privacy tokens stay within a chunk.
pub fn ingest_document<A: IngestionAudit>(
    store: &mut MemoryStore,
    audit: &mut A,
    context: IngestionContext,
    text: &str,
) -> Result<IngestionReceipt<A::Receipt>, IngestionError> {
    let chunks = split_document(text).map_err(|token| IngestionError::PrivacyTokenTooLong {
        characters: token.characters,
    })?;
    ingest_chunks(
        store,
        audit,
        context,
        chunks.into_iter().map(str::to_owned).collect(),
    )
}

/// Ingest trusted, sanitized chunks after the audit sink acknowledges the batch.
///
/// IDs are derived from the server-issued request ID and each chunk's position.
/// Collision checks cover currently indexed IDs. The returned count describes
/// the batch, while the store applies its configured retention capacity.
///
/// The store stays untouched until the audit acknowledges the batch. This keeps
/// existing chunks and their order intact when the audit fails, even at capacity.
///
/// ```
/// use std::num::NonZeroUsize;
/// use rag_rust::{TopK, ingestion::{IngestionContext, MemoryIngestionAudit, ingest_chunks},
///                retrieval::MemoryStore};
///
/// let mut store = MemoryStore::default();
/// let mut audit = MemoryIngestionAudit::new(NonZeroUsize::new(32).unwrap());
/// let context = IngestionContext {
///     request_id: 42,
///     correlation_id: 43,
///     source_token_digest: [7; 16],
/// };
/// let receipt = ingest_chunks(&mut store, &mut audit, context,
///                             vec!["The warehouse opens at nine.".into()]).unwrap();
/// assert_eq!(receipt.chunk_count, 1);
/// assert_eq!(store.query("warehouse", TopK::default())[0].score, 1);
/// ```
pub fn ingest_chunks<A: IngestionAudit>(
    store: &mut MemoryStore,
    audit: &mut A,
    context: IngestionContext,
    chunks: Vec<String>,
) -> Result<IngestionReceipt<A::Receipt>, IngestionError> {
    let chunk_count = chunks.len();
    if chunk_count == 0 {
        return Err(IngestionError::EmptyBatch);
    }

    let mut pending = Vec::with_capacity(chunk_count);
    for (index, chunk) in chunks.into_iter().enumerate() {
        if chunk.trim().is_empty() {
            return Err(IngestionError::BlankChunk { index });
        }
        let id = format!("ingest:{:032x}:{index}", context.request_id);
        if store.contains_chunk_id(&id) {
            return Err(IngestionError::OccupiedChunkId { index });
        }
        pending.push((id, chunk));
    }

    let accepted = IngestionAuditRecord {
        context,
        chunk_count,
        outcome: IngestionAuditOutcome::Accepted,
    };
    let audit_receipt = match audit.append(accepted) {
        Ok(receipt) => receipt,
        Err(AuditWriteError) => {
            let failure = IngestionAuditRecord {
                outcome: IngestionAuditOutcome::AuditWriteFailed,
                ..accepted
            };
            let failure_recorded = audit.append(failure).is_ok();
            return Err(IngestionError::AuditUnavailable { failure_recorded });
        }
    };

    for (id, chunk) in pending {
        store.insert(id, chunk);
    }
    Ok(IngestionReceipt {
        chunk_count,
        audit_receipt,
    })
}
