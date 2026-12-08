// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Shared fixtures for the grant modulesّ test suites.

use personae::{Ed25519Keypair, IdentityProvider, InMemoryProvider, PersonaId};
use uuid::Uuid;

use super::masters::PersonaMasters;
use super::*;

/// A fresh data root with its own in-memory OS-KEK store installed.
pub(super) fn temp_data_root(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("mere-wallet-grant-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    crate::custody::os_kek::install_memory_os_kek(&dir);
    dir
}

/// The wrapping key the fixtures blind against.
pub(super) const FIXTURE_WRAPPING_KEY: [u8; 32] = [0x2b; 32];

pub(super) fn fixture_device() -> DeviceId {
    DeviceId::from_uuid(Uuid::from_u128(0xaaa1))
}

/// The fixture persona's profile master (persona document D21).
pub(super) fn fixture_master() -> InMemoryProvider {
    InMemoryProvider::from_seed([0xa2; 32])
}

pub(super) fn fixture_root() -> PersonaChainRoot {
    PersonaChainRoot(fixture_master().master_public_key().to_bytes())
}

pub(super) fn fixture_persona() -> PersonaId {
    fixture_root().persona_id()
}

/// The personae signers' lookup over [`masters`].
pub(super) fn lookup(
    persona: PersonaId,
) -> Result<InMemoryProvider, personae::delegation::DelegationError> {
    masters()[..]
        .persona_master(persona)
        .map_err(|_| personae::delegation::DelegationError::Identity)
}

/// Custody's profile masters for both fixture personas.
pub(super) fn masters() -> Vec<InMemoryProvider> {
    vec![fixture_master(), second_master()]
}

pub(super) fn fixture_epoch() -> KeyEpochId {
    KeyEpochId(Uuid::from_u128(0xaaa3))
}

pub(super) fn second_epoch() -> KeyEpochId {
    KeyEpochId(Uuid::from_u128(0xaaa5))
}

pub(super) fn second_master() -> InMemoryProvider {
    InMemoryProvider::from_seed([0xa4; 32])
}

pub(super) fn second_root() -> PersonaChainRoot {
    PersonaChainRoot(second_master().master_public_key().to_bytes())
}

pub(super) fn second_persona() -> PersonaId {
    second_root().persona_id()
}

pub(super) fn delegatee() -> Ed25519Keypair {
    InMemoryProvider::from_seed([4; 32])
        .derive_keypair(b"wallet-grant-delegatee")
        .unwrap()
}

pub(super) fn sample_remote_auth_spec() -> RemoteAuthGrantSpec {
    RemoteAuthGrantSpec {
        device_id: fixture_device(),
        delegatee_pubkey: DevicePublicKey::from(delegatee().public_key()),
        label: "Pocket relay".into(),
        exposure: DeviceExposure::ExposedEgress,
        issued_at_ms: 1_700_000_001,
        expires_at_ms: Some(1_800_000_001),
        personas: vec![fixture_persona()],
        scopes: vec!["identity.act".into(), "private.read".into()],
        attenuations: vec!["no-subdelegation".into()],
        wrapped_private_epochs: vec![EpochCarriage {
            persona_id: fixture_persona(),
            material: WrappedEpochMaterial {
                index: blinded_epoch_index(
                    fixture_persona(),
                    fixture_epoch(),
                    FIXTURE_WRAPPING_KEY,
                ),
                wrap_format: "xchacha20poly1305-v1".into(),
                wrapped_key: vec![0xde, 0xad, 0xbe, 0xef],
            },
        }],
    }
}

pub(super) fn sample_pairing_ticket_request() -> RemoteAuthPairingTicketRequest {
    RemoteAuthPairingTicketRequest {
        issued_at_ms: 1_700_000_001,
        // Far-future (2100-01-01), like the grant fixtures below: the
        // ticket-issue path checks expiry against the real clock, and the
        // old seconds-scale 1_800_000_001 in this ms field reads as 1970,
        // so every ticket-consuming test failed as "expired". The
        // deliberately-expired test overrides this to Some(1) itself.
        expires_at_ms: Some(4_102_444_800_000),
        personas: vec![fixture_persona()],
        scopes: vec!["identity.act".into(), "private.read".into()],
        attenuations: vec!["no-subdelegation".into()],
    }
}

/// What the fixture device says of itself when it answers a ticket.
pub(super) fn sample_pairing_claims() -> PairingClaims {
    PairingClaims {
        device_id: fixture_device(),
        delegatee_pubkey: DevicePublicKey::from(delegatee().public_key()),
        label: "Pocket relay".into(),
        exposure: DeviceExposure::ExposedEgress,
        documents: Vec::new(),
    }
}

/// What a local device identity says of itself when it answers a ticket.
pub(super) fn claims_of(local: &LocalDeviceIdentity, exposure: DeviceExposure) -> PairingClaims {
    PairingClaims {
        device_id: local.device_id,
        delegatee_pubkey: local.public_key(),
        label: local.label.clone(),
        exposure,
        documents: Vec::new(),
    }
}

/// One whole exchange in memory, the codes compared and confirmed: the first
/// machine's end, then the second's.
pub(super) fn confirmed_pairing(
    request: &RemoteAuthPairingTicketRequest,
    claims: PairingClaims,
) -> (ConfirmedPairing, ConfirmedPairing) {
    let now = request.issued_at_ms;
    let offer = PairingOffer::mint(request).unwrap();
    let answer = PairingAnswer::new(offer.ticket().clone(), claims, now).unwrap();
    let (reveal, first) = offer.accept(answer.response(), now).unwrap();
    let second = answer.reveal(&reveal).unwrap();
    assert_eq!(first.code(), second.code());
    (first.confirm(), second.confirm())
}

/// Every file under a root with its bytes: what "the wallet is unchanged"
/// compares.
pub(super) fn tree(
    root: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

#[cfg(test)]
pub(super) fn stored_epochs_for(
    data_root: &std::path::Path,
    set: &personae::carry::DeviceGrantSet,
    persona: personae::PersonaId,
) -> Vec<WrappedEpochMaterial> {
    let Some(certificate) = set.personas.get(&persona) else {
        return Vec::new();
    };
    load_wrapped_epoch_record(data_root, certificate.certificate.id())
        .expect("reading the epoch record")
        .map(|record| record.epochs)
        .unwrap_or_default()
}

#[cfg(test)]
pub(super) fn assert_all_certificates_check(set: &personae::carry::DeviceGrantSet) {
    assert!(!set.is_empty(), "the grant set holds certificates");
    for certificate in set.certificates() {
        certificate
            .check()
            .expect("every certificate in the set checks");
    }
}
