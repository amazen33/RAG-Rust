/// Recognize the ASCII contents of a version-1 privacy token between `<` and `>`.
pub(crate) fn is_privacy_token(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    let Some(version_start) = bytes.len().checked_sub(36).filter(|start| *start > 4) else {
        return false;
    };
    bytes[..4].eq_ignore_ascii_case(b"pii_")
        && bytes[4..version_start]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && bytes[version_start..version_start + 4].eq_ignore_ascii_case(b"_v1_")
        && bytes[version_start + 4..].iter().all(u8::is_ascii_hexdigit)
}
