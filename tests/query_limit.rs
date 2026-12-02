use rag_rust::{InvalidTopK, TopK};

#[test]
fn omitted_limit_defaults_to_four() {
    assert_eq!(TopK::default().get(), 4);
}

#[test]
fn accepts_every_limit_from_one_through_twenty() {
    for value in 1..=20 {
        assert_eq!(TopK::try_from(value).map(TopK::get), Ok(value));
    }
}

#[test]
fn rejects_limits_outside_the_contract() {
    for value in [i64::MIN, -1, 0, 21, i64::MAX] {
        assert_eq!(TopK::try_from(value), Err(InvalidTopK));
    }
}
