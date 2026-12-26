//! Which keys have to be the same on every machine of a persona (machine joining
//! plan, D18, D20 and D25). Custody keeps these and passes them between machines
//! sealed, where every other derived key stays with the main key.

const SHARED: [&[u8]; 3] = [
    b"personae/gemini-client-identity/v1/",
    b"turnstone.place.founding.v1/",
    b"turnstone.place.protected-catalogue-id.v1/",
];

/// Whether the key under `salt` is one a persona's machines share.
#[must_use]
pub fn is_shared_salt(salt: &[u8]) -> bool {
    SHARED
        .iter()
        .any(|prefix| salt.len() > prefix.len() && salt.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_named_key_of_a_shared_kind_is_shared() {
        assert!(is_shared_salt(b"personae/gemini-client-identity/v1/gemini://example.org"));
        assert!(!is_shared_salt(b"personae/gemini-client-identity/v1/"), "a kind names no key");
        assert!(!is_shared_salt(b"turnstone.place.delegation.v1/x"));
        assert!(!is_shared_salt(b""));
    }
}
