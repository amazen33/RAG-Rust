use std::iter;
use std::ops::Range;

use crate::privacy::is_privacy_token;

const CHUNK_CHARACTERS: usize = 800;
const OVERLAP_CHARACTERS: usize = 120;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OversizedPrivacyToken {
    pub(crate) characters: usize,
}

struct Boundary {
    byte: usize,
    characters: usize,
}

/// Split sanitized text at UTF-8 boundaries and keep recognized privacy tokens whole.
pub(crate) fn split_document(text: &str) -> Result<Vec<&str>, OversizedPrivacyToken> {
    let text = text.trim();
    let boundaries = allowed_boundaries(text)?;
    let last = boundaries.len() - 1;
    let mut chunks = Vec::new();
    let (mut start, mut end) = (0, 0);

    while end < last {
        let limit = boundaries[start].characters + CHUNK_CHARACTERS;
        let hard_end = boundaries.partition_point(|boundary| boundary.characters <= limit) - 1;
        end = preferred_end(text, &boundaries, end + 1, hard_end);

        let chunk = text[boundaries[start].byte..boundaries[end].byte].trim();
        if !chunk.is_empty() {
            chunks.push(chunk);
        }
        if end == last {
            break;
        }

        let overlap_start = boundaries[end]
            .characters
            .saturating_sub(OVERLAP_CHARACTERS);
        // Shrink overlap if the next whole token needs more room in the next chunk.
        let progress_start = boundaries[end + 1]
            .characters
            .saturating_sub(CHUNK_CHARACTERS);
        let first_allowed = boundaries
            .partition_point(|boundary| boundary.characters < overlap_start.max(progress_start))
            .max(start + 1);
        start = (first_allowed..end)
            .find(|&index| ends_with_whitespace(text, &boundaries[index]))
            .unwrap_or(first_allowed);
    }

    Ok(chunks)
}

fn preferred_end(text: &str, boundaries: &[Boundary], first_new: usize, hard_end: usize) -> usize {
    if hard_end + 1 == boundaries.len() {
        return hard_end;
    }
    let earliest = boundaries[hard_end]
        .characters
        .saturating_sub(OVERLAP_CHARACTERS);
    (first_new..=hard_end)
        .rev()
        .take_while(|&index| boundaries[index].characters >= earliest)
        .find(|&index| ends_with_whitespace(text, &boundaries[index]))
        .unwrap_or(hard_end)
}

fn ends_with_whitespace(text: &str, boundary: &Boundary) -> bool {
    text[..boundary.byte].ends_with(char::is_whitespace)
}

fn allowed_boundaries(text: &str) -> Result<Vec<Boundary>, OversizedPrivacyToken> {
    let mut protected = privacy_token_ranges(text)?.into_iter().peekable();
    let boundaries = text
        .char_indices()
        .map(|(offset, _)| offset)
        .chain(iter::once(text.len()))
        .enumerate()
        .filter_map(|(characters, byte)| {
            if protected.peek().is_some_and(|token| token.end <= byte) {
                protected.next();
            }
            let inside_token = protected.peek().is_some_and(|token| token.start < byte);
            (!inside_token).then_some(Boundary { byte, characters })
        })
        .collect();
    Ok(boundaries)
}

fn privacy_token_ranges(text: &str) -> Result<Vec<Range<usize>>, OversizedPrivacyToken> {
    let mut ranges = Vec::new();
    let mut offset = 0;

    // Splitting at each opening bracket avoids repeated scans of malformed tokens.
    for segment in text.split('<') {
        if offset > 0
            && let Some((candidate, _)) = segment.split_once('>')
            && is_privacy_token(candidate)
        {
            let range = offset - 1..offset + candidate.len() + 1;
            // Recognized tokens are ASCII, so their byte and character lengths agree.
            if range.len() > CHUNK_CHARACTERS {
                return Err(OversizedPrivacyToken {
                    characters: range.len(),
                });
            }
            ranges.push(range);
        }
        offset += segment.len() + 1;
    }
    Ok(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_whitespace_and_handles_empty_documents() {
        assert_eq!(
            split_document("  loading bay opens at nine. \n").unwrap(),
            ["loading bay opens at nine."]
        );
        assert!(split_document("\t \n\u{2003}").unwrap().is_empty());
        assert!(split_document("").unwrap().is_empty());
    }

    #[test]
    fn matches_reference_lengths_for_space_delimited_text() {
        let text = "orbit ".repeat(280);
        let chunks = split_document(&text).unwrap();
        assert_eq!(
            chunks
                .iter()
                .map(|chunk| chunk.chars().count())
                .collect::<Vec<_>>(),
            [797, 797, 323]
        );
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.starts_with("orbit") && chunk.ends_with("orbit"))
        );
    }

    #[test]
    fn counts_unicode_characters_and_overlaps_exactly_inside_unbroken_text() {
        let text: String = (0x4e00..0x4e00 + 1500)
            .map(|point| char::from_u32(point).unwrap())
            .collect();
        let chunks = split_document(&text).unwrap();
        assert_eq!(
            chunks
                .iter()
                .map(|chunk| chunk.chars().count())
                .collect::<Vec<_>>(),
            [800, 800, 140]
        );
        assert_eq!(
            chunks[0].chars().skip(680).collect::<String>(),
            chunks[1].chars().take(120).collect::<String>()
        );
        assert_eq!(
            chunks[1].chars().skip(680).collect::<String>(),
            chunks[2].chars().take(120).collect::<String>()
        );
        assert!(text.ends_with(chunks[2]));
    }

    #[test]
    fn preserves_complete_privacy_token_at_chunk_boundary() {
        let token = format!("<PiI_ACCOUNT_ALIAS_v1_{}>", "a7".repeat(16));
        let prefix = "é".repeat(780);
        let text = format!("{prefix}{token} dock opens");
        let chunks = split_document(&text).unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0], prefix);
        assert!(chunks[1].contains(&token));
        assert!(chunks[1].ends_with("dock opens"));
    }

    #[test]
    fn advances_past_full_width_token_and_rejects_oversized_tokens() {
        let token = format!("<PII_{}_V1_{}>", "A".repeat(758), "a5".repeat(16));
        let text = format!("lead {token} tail");
        assert_eq!(
            split_document(&text).unwrap(),
            ["lead", token.as_str(), "tail"]
        );

        let oversized = format!("<PII_{}_V1_{}>", "A".repeat(759), "a5".repeat(16));
        assert_eq!(
            split_document(&oversized),
            Err(OversizedPrivacyToken { characters: 801 })
        );
    }
}
