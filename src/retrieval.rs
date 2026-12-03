//! In-process retrieval over pre-redacted text.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::num::NonZeroUsize;

use crate::TopK;

const DEFAULT_CAPACITY: NonZeroUsize = NonZeroUsize::new(10_000).unwrap();

/// A bounded store that ranks chunks by their distinct shared terms.
///
/// Callers supply sanitized chunks and queries at this boundary. Replacing a
/// chunk moves it to the newest position. Equal scores are returned oldest first.
///
/// ```
/// use rag_rust::{TopK, retrieval::MemoryStore};
///
/// let mut store = MemoryStore::default();
/// store.insert("chunk-1".into(), "The warehouse opens at nine.".into());
/// let hits = store.query("warehouse", TopK::default());
/// assert_eq!(hits[0].text, "The warehouse opens at nine.");
/// assert_eq!(hits[0].score, 1);
/// ```
pub struct MemoryStore {
    capacity: NonZeroUsize,
    documents: HashMap<String, IndexedDocument>,
    insertion_order: VecDeque<String>,
}

struct IndexedDocument {
    text: String,
    terms: HashSet<String>,
}

/// A ranked result borrowing its original text from the store.
#[derive(Debug, PartialEq, Eq)]
pub struct MemoryHit<'a> {
    pub text: &'a str,
    pub index: usize,
    pub backend: &'static str,
    pub score: usize,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl MemoryStore {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity,
            documents: HashMap::new(),
            insertion_order: VecDeque::new(),
        }
    }

    /// Index a chunk by ID, replacing any previous text under that ID.
    pub fn insert(&mut self, id: String, text: String) {
        let document = IndexedDocument {
            terms: search_terms(&text),
            text,
        };
        if self.documents.insert(id.clone(), document).is_some() {
            self.insertion_order.retain(|existing| existing != &id);
        }
        self.insertion_order.push_back(id);

        if self.insertion_order.len() > self.capacity.get() {
            let oldest = self
                .insertion_order
                .pop_front()
                .expect("a full store has an oldest chunk");
            self.documents.remove(&oldest);
        }
    }

    pub(crate) fn contains_chunk_id(&self, id: &str) -> bool {
        self.documents.contains_key(id)
    }

    /// Remove a chunk by ID. Returns whether the chunk was present.
    pub fn remove(&mut self, id: &str) -> bool {
        if self.documents.remove(id).is_none() {
            return false;
        }
        self.insertion_order.retain(|entry| entry.as_str() != id);
        true
    }

    /// Return up to `top_k` chunks with a positive score.
    pub fn query(&self, text: &str, top_k: TopK) -> Vec<MemoryHit<'_>> {
        let terms = search_terms(text);
        if terms.is_empty() {
            return Vec::new();
        }

        let mut matches = Vec::new();
        for id in &self.insertion_order {
            let document = &self.documents[id];
            let score = terms.intersection(&document.terms).count();
            if score > 0 {
                matches.push((document.text.as_str(), score));
            }
        }
        // Stable sorting retains insertion order for chunks with equal scores.
        matches.sort_by_key(|&(_, score)| Reverse(score));
        matches
            .into_iter()
            .take(top_k.get() as usize)
            .enumerate()
            .map(|(index, (text, score))| MemoryHit {
                text,
                index,
                backend: "memory",
                score,
            })
            .collect()
    }
}

fn search_terms(text: &str) -> HashSet<String> {
    let folded = fold_for_search(text);
    let mut terms = HashSet::new();

    // Starting a new segment at each '<' keeps token parsing linear, including
    // inputs with many opening brackets and no closing bracket.
    let mut segments = folded.split('<');
    add_words(&mut terms, segments.next().unwrap_or_default());
    for segment in segments {
        if let Some((candidate, trailing)) = segment.split_once('>')
            && is_privacy_token(candidate)
        {
            terms.insert(format!("<{candidate}>"));
            add_words(&mut terms, trailing);
        } else {
            add_words(&mut terms, segment);
        }
    }
    terms
}

fn add_words(terms: &mut HashSet<String>, text: &str) {
    terms.extend(
        text.split(|character: char| !character.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .map(str::to_owned),
    );
}

fn is_privacy_token(candidate: &str) -> bool {
    let Some((kind, digest)) = candidate
        .strip_prefix("pii_")
        .and_then(|token| token.rsplit_once("_v1_"))
    else {
        return false;
    };
    !kind.is_empty()
        && kind
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && digest.len() == 32
        && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn fold_for_search(text: &str) -> String {
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }

    let mut folded = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            // Default folding preserves dotless i and folds Cherokee to uppercase.
            '\u{0131}' => folded.push(character),
            '\u{13a0}'..='\u{13f5}' | '\u{13f8}'..='\u{13fd}' | '\u{ab70}'..='\u{abbf}' => {
                folded.extend(character.to_uppercase());
            }
            // Use scalar mappings so expansions such as sharp s and positional
            // forms such as Greek final sigma collapse to a shared search key.
            _ => folded.extend(
                character
                    .to_lowercase()
                    .flat_map(char::to_uppercase)
                    .flat_map(char::to_lowercase),
            ),
        }
    }
    folded
}
