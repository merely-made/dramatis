use personae::{Ed25519Keypair, IdentityProvider, InMemoryProvider, PersonaId};
use uuid::Uuid;

use super::*;

pub(super) fn fixture_device() -> DeviceId {
    DeviceId::from_uuid(Uuid::from_u128(0xaaa1))
}

pub(super) fn fixture_master() -> InMemoryProvider {
    InMemoryProvider::from_seed([0xa2; 32])
}

pub(super) fn fixture_persona() -> PersonaId {
    PersonaId::for_master(&fixture_master().master_public_key().to_bytes())
}

pub(super) fn fixture_epoch() -> KeyEpochId {
    KeyEpochId(Uuid::from_u128(0xaaa3))
}

pub(super) fn second_epoch() -> KeyEpochId {
    KeyEpochId(Uuid::from_u128(0xaaa5))
}

pub(super) fn second_persona() -> PersonaId {
    PersonaId::from_uuid(Uuid::from_u128(0xaaa4))
}

pub(super) fn delegator() -> Ed25519Keypair {
    InMemoryProvider::from_seed([3; 32])
        .derive_keypair(b"wallet-grant-delegator")
        .unwrap()
}

pub(super) fn delegatee() -> Ed25519Keypair {
    InMemoryProvider::from_seed([4; 32])
        .derive_keypair(b"wallet-grant-delegatee")
        .unwrap()
}

pub(super) fn sample_pairing_ticket_request() -> RemoteAuthPairingTicketRequest {
    RemoteAuthPairingTicketRequest {
        issued_at_ms: 1_700_000_001,
        pair_by_ms: 1_700_000_001 + 600_000,
        expires_at_ms: Some(4_102_444_800_000),
        personas: vec![fixture_persona()],
        scopes: vec!["identity.act".into(), "private.read".into()],
        attenuations: vec!["no-subdelegation".into()],
    }
}
