mod chunking;
mod privacy;

pub mod ingestion;
pub mod retrieval;

use std::fmt;

/// The maximum number of chunks requested through the `/ask` contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopK(i64);

impl TopK {
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl Default for TopK {
    fn default() -> Self {
        Self(4)
    }
}

impl TryFrom<i64> for TopK {
    type Error = InvalidTopK;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        if (1..=20).contains(&value) {
            Ok(Self(value))
        } else {
            Err(InvalidTopK)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTopK;

impl fmt::Display for InvalidTopK {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("top_k must be between 1 and 20")
    }
}

impl std::error::Error for InvalidTopK {}
