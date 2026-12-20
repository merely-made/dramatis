use uuid::Uuid;

use crate::key::TypedKey;

pub fn persona_uuid(master: &[u8; 32]) -> Uuid {
    let did = TypedKey::ed25519(*master).to_text();
    Uuid::new_v5(&Uuid::NAMESPACE_URL, did.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    #[test]
    fn the_fixed_vector_holds() {
        let key: TypedKey = SPEC_DID.parse().unwrap();
        let bytes: [u8; 32] = key.as_bytes().try_into().unwrap();
        assert_eq!(
            persona_uuid(&bytes).to_string(),
            "509bf747-ace8-576b-abc9-2508e82582dd"
        );
    }

    #[cfg(feature = "document")]
    #[test]
    fn the_wallet_id_and_the_document_id_agree() {
        for seed in [[1u8; 32], [0x4d; 32], [0xfe; 32]] {
            let key = ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes();
            let urn = crate::document::uuid_urn(&crate::document::did_key::did_key(&key));
            assert_eq!(persona_uuid(&key).urn().to_string(), urn);
            let document = crate::document::persona::PersonaDocument::new(key);
            assert_eq!(document.id(), urn);
        }
    }
}
