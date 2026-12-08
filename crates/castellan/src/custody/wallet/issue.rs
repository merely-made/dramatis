// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Issuing a remote-auth device grant: directly, or for a pairing an owner
//! confirmed.

use std::io;
use std::path::Path;

use personae::carry::{DeviceGrantSet, issue_device_grant_set};
use personae::InMemoryProvider;

use super::masters::{PersonaMasters, signing_with};
use super::*;

/// Issue one remote-auth device grant from the shared wallet root, persist it,
/// and update the identity wallet + device roster references coherently.
///
/// The wallet seed signs the device-scoped certificate; each named persona's
/// certificate is signed by its profile master from `masters` (D21).
pub fn issue_remote_auth_device_grant<M: PersonaMasters + ?Sized>(
    data_root: &Path,
    spec: &RemoteAuthGrantSpec,
    masters: &M,
) -> io::Result<DeviceGrantSet> {
    validate_remote_auth_spec(data_root, spec)?;

    let mut roster = load_device_roster(data_root)?.unwrap_or_else(DeviceRoster::new);
    if roster.revoked.contains(&spec.device_id) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("device {} is revoked", spec.device_id.as_uuid()),
        ));
    }

    let seed = load_identity_seed(data_root)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "wallet root missing identity/master.seed; bootstrap the wallet first",
        )
    })?;
    let valid_for_ms = grant_lifetime_ms(spec.issued_at_ms, spec.expires_at_ms)?;
    let actions: Vec<&str> = spec.scopes.iter().map(String::as_str).collect();
    let wallet = InMemoryProvider::from_seed(seed);
    let set = signing_with(masters, |lookup| {
        issue_device_grant_set(
            &wallet,
            lookup,
            spec.device_id,
            spec.delegatee_pubkey,
            &actions,
            &spec.personas,
            valid_for_ms,
            spec.issued_at_ms,
        )
    })?;

    let grant_ref = save_device_grant_set(data_root, spec.device_id, &set)?;
    store_wrapped_epochs(data_root, &set, &spec.wrapped_private_epochs)?;

    upsert_remote_auth_device_record(&mut roster, spec, grant_ref);
    save_device_roster(data_root, &roster)?;

    let mut identity_wallet = load_identity_wallet(data_root)?.unwrap_or_default();
    for &persona in &spec.personas {
        if !identity_wallet
            .personas
            .iter()
            .any(|known| known.persona_id == persona)
        {
            identity_wallet.personas.push(PersonaWalletRef {
                persona_id: persona,
            });
        }
    }
    upsert_grant_index(&mut identity_wallet, spec.device_id, grant_ref);
    identity_wallet.device_roster_ref = Some(device_roster_ref(&roster)?);
    save_identity_wallet(data_root, &identity_wallet)?;
    upsert_persona_capability_slots(data_root, &spec.personas, spec.device_id, grant_ref)?;

    Ok(set)
}

/// How long a grant is valid for, from the spec's issue and expiry stamps.
///
/// A certificate's expiry is mandatory here where the old envelope allowed
/// `None`. The delegation grammar itself permits an unbounded certificate, so
/// this is a deliberate narrowing rather than a limitation: a device grant
/// that never expires is exactly what the sited-radio case must not be able
/// to mint by omission.
pub(crate) fn grant_lifetime_ms(issued_at_ms: u64, expires_at_ms: Option<u64>) -> io::Result<u64> {
    let expires = expires_at_ms.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "a device grant must expire; supply expires_at_ms",
        )
    })?;
    expires.checked_sub(issued_at_ms).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "device grant expires_at_ms {expires} is not after issued_at_ms {issued_at_ms}"
            ),
        )
    })
}

/// Write the wrapped epoch material for each persona certificate in a set.
///
/// The material is grouped by the certificate that authorises it, so a persona
/// only ever receives the epochs its own grant covers, and appending later
/// touches this record alone.
pub(crate) fn store_wrapped_epochs(
    data_root: &Path,
    set: &DeviceGrantSet,
    wrapped: &[EpochCarriage],
) -> io::Result<()> {
    for (&persona, certificate) in &set.personas {
        // Routing is read off the carriage, which the issuer states plainly,
        // rather than off the material, which is blinded once stored.
        let mine: Vec<_> = wrapped
            .iter()
            .filter(|carriage| carriage.persona_id == persona)
            .map(|carriage| carriage.material.clone())
            .collect();
        if mine.is_empty() {
            continue;
        }
        let mut record = WrappedEpochRecord::new(certificate.certificate.id());
        record.epochs = mine;
        save_wrapped_epoch_record(data_root, &record)?;
    }
    Ok(())
}

/// Issue one remote-auth device grant for a pairing an owner confirmed
/// (dramatis_repo D16, persona document D38). The plaintext epochs are
/// wrapped under the pairing's key, which is kept so a later rotation can
/// refresh the grant. Only `Paired::confirm` makes the value this takes, so
/// nothing is written for a code nobody compared.
pub fn issue_remote_auth_device_grant_for_pairing<M: PersonaMasters + ?Sized>(
    data_root: &Path,
    pairing: &ConfirmedPairing,
    private_epochs: &[PrivateEpochPlaintext],
    masters: &M,
) -> io::Result<DeviceGrantSet> {
    let (ticket, response) = (pairing.ticket(), pairing.response());
    let now_ms = unix_time_ms()?;
    if ticket.closed(now_ms) || is_expired(ticket.expires_at_ms, now_ms) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("remote-auth pairing {} is past its deadline", ticket.ticket_id),
        ));
    }
    validate_pairing_epochs(data_root, ticket, private_epochs)?;

    let wrapping_key = pairing.wrapping_key();
    let wrapped_private_epochs = private_epochs
        .iter()
        .map(|epoch| {
            wrap_private_epoch_material(
                epoch.persona_id,
                epoch.epoch_id,
                &epoch.epoch_secret,
                wrapping_key,
            )
            .map(|material| EpochCarriage {
                persona_id: epoch.persona_id,
                material,
            })
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        })
        .collect::<io::Result<Vec<_>>>()?;

    let grant = issue_remote_auth_device_grant(
        data_root,
        &RemoteAuthGrantSpec {
            device_id: response.device_id,
            delegatee_pubkey: response.delegatee_pubkey,
            label: response.label.clone(),
            exposure: response.exposure,
            issued_at_ms: ticket.issued_at_ms,
            expires_at_ms: ticket.expires_at_ms,
            personas: ticket.personas.clone(),
            scopes: ticket.scopes.clone(),
            attenuations: ticket.attenuations.clone(),
            wrapped_private_epochs,
        },
        masters,
    )?;
    upsert_remote_auth_wrapping_key(
        data_root,
        response.device_id,
        Some(ticket.ticket_id),
        wrapping_key,
    )?;
    let named = response.documents.iter();
    let tags: Vec<_> = named
        .filter(|document| ticket.personas.contains(&document.persona_id))
        .map(|document| (document.persona_id, document.tag.clone()))
        .collect();
    super::devices::record_document_tags(data_root, response.device_id, &tags)?;
    Ok(grant)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    #[test]
    fn issue_remote_auth_device_grant_updates_wallet_and_roster_state() {
        let root = temp_data_root("remote-auth-issue");
        crate::custody::wallet::ensure_wallet_state(&root, fixture_root(), "Studio PC").unwrap();

        let wrapping_key = [11; 32];
        let wrapped = wrap_private_epoch_material(
            fixture_persona(),
            fixture_epoch(),
            b"private-epoch-seed",
            wrapping_key,
        )
        .unwrap();
        let mut spec = sample_remote_auth_spec();
        spec.wrapped_private_epochs = vec![EpochCarriage {
            persona_id: fixture_persona(),
            material: wrapped,
        }];
        let grant = issue_remote_auth_device_grant(&root, &spec, &masters()[..]).unwrap();
        assert_all_certificates_check(&grant);
        assert_eq!(
            unwrap_private_epoch_material(
                &stored_epochs_for(&root, &grant, fixture_persona())[0],
                fixture_persona(),
                fixture_epoch(),
                wrapping_key,
            )
            .unwrap(),
            b"private-epoch-seed".to_vec()
        );

        let restored = load_device_grant_set(&root, spec.device_id).unwrap();
        let grant_ref = device_grant_set_ref(&restored);

        let roster = crate::custody::wallet::load_device_roster(&root)
            .unwrap()
            .expect("roster should exist");
        let device = roster
            .devices
            .iter()
            .find(|record| record.device_id == spec.device_id)
            .expect("remote-auth device enrolled");
        assert_eq!(device.mode, DeviceMode::RemoteAuth);
        assert_eq!(device.exposure, DeviceExposure::ExposedEgress);
        assert_eq!(device.grant_ref, Some(grant_ref));

        let wallet = crate::custody::wallet::load_identity_wallet(&root)
            .unwrap()
            .expect("identity wallet should exist");
        assert_eq!(
            wallet.device_roster_ref,
            Some(crate::custody::wallet::device_roster_ref(&roster).unwrap())
        );
        assert!(
            wallet.grant_index.iter().any(
                |known| known.device_id == spec.device_id && known.grant_ref == Some(grant_ref)
            )
        );
        let persona_wallet = crate::custody::wallet::load_persona_wallet(&root, fixture_persona())
            .unwrap()
            .expect("persona wallet should exist");
        assert!(persona_wallet.capability_slots.iter().any(|slot| {
            slot.slot_id == format!("device-grant:{}", spec.device_id.as_uuid())
                && slot.grant_ref == Some(grant_ref)
        }));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn issue_remote_auth_device_grant_refuses_a_revoked_device_before_writing_a_grant() {
        let root = temp_data_root("remote-auth-revoked-issue");
        crate::custody::wallet::ensure_wallet_state(&root, fixture_root(), "Studio PC").unwrap();
        let spec = RemoteAuthGrantSpec {
            device_id: fixture_device(),
            delegatee_pubkey: DevicePublicKey::from(delegatee().public_key()),
            label: "Ridge relay".into(),
            exposure: DeviceExposure::ExposedEgress,
            issued_at_ms: 1_700_000_001,
            expires_at_ms: Some(1_800_000_001),
            personas: Vec::new(),
            scopes: vec!["transport.egress".into()],
            attenuations: vec!["no-subdelegation".into()],
            wrapped_private_epochs: Vec::new(),
        };
        let mut roster = crate::custody::wallet::load_device_roster(&root)
            .unwrap()
            .expect("wallet bootstrap writes a roster");
        roster.revoked.push(spec.device_id);
        crate::custody::wallet::save_device_roster(&root, &roster).unwrap();

        let error = issue_remote_auth_device_grant(&root, &spec, &masters()[..]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            load_device_grant_set(&root, spec.device_id)
                .unwrap()
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn issue_remote_auth_device_grant_updates_capability_slots_for_every_granted_persona() {
        let root = temp_data_root("remote-auth-multi-persona-slots");
        crate::custody::wallet::ensure_wallet_state(&root, fixture_root(), "Studio PC").unwrap();
        crate::custody::wallet::ensure_wallet_state(&root, second_root(), "Studio PC").unwrap();

        let spec = RemoteAuthGrantSpec {
            device_id: fixture_device(),
            delegatee_pubkey: DevicePublicKey::from(delegatee().public_key()),
            label: "Pocket relay".into(),
            exposure: DeviceExposure::ExposedEgress,
            issued_at_ms: 1_700_000_001,
            expires_at_ms: Some(1_800_000_001),
            personas: vec![fixture_persona(), second_persona()],
            scopes: vec!["identity.act".into()],
            attenuations: vec!["no-subdelegation".into()],
            wrapped_private_epochs: Vec::new(),
        };
        let grant = issue_remote_auth_device_grant(&root, &spec, &masters()[..]).unwrap();
        let grant_ref = device_grant_set_ref(&grant);

        for persona in [fixture_persona(), second_persona()] {
            let wallet = crate::custody::wallet::load_persona_wallet(&root, persona)
                .unwrap()
                .expect("persona wallet should exist");
            assert!(wallet.capability_slots.iter().any(|slot| {
                slot.slot_id == format!("device-grant:{}", spec.device_id.as_uuid())
                    && slot.grant_ref == Some(grant_ref)
            }));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    fn fixture_epochs() -> Vec<PrivateEpochPlaintext> {
        vec![PrivateEpochPlaintext {
            persona_id: fixture_persona(),
            epoch_id: fixture_epoch(),
            epoch_secret: b"private-epoch-seed".to_vec(),
        }]
    }

    #[test]
    fn a_confirmed_pairing_issues_a_grant_whose_epochs_the_second_machine_opens() {
        let root = temp_data_root("remote-auth-pairing");
        crate::custody::wallet::ensure_wallet_state(&root, fixture_root(), "Studio PC").unwrap();

        let (first, second) =
            confirmed_pairing(&sample_pairing_ticket_request(), sample_pairing_claims());
        let grant =
            issue_remote_auth_device_grant_for_pairing(&root, &first, &fixture_epochs(), &masters()[..])
                .unwrap();
        assert_all_certificates_check(&grant);
        // The second machine never saw the first's key, only derived its own.
        assert_eq!(
            unwrap_private_epoch_material(
                &stored_epochs_for(&root, &grant, fixture_persona())[0],
                fixture_persona(),
                fixture_epoch(),
                second.wrapping_key()
            )
            .unwrap(),
            b"private-epoch-seed".to_vec()
        );
        let kept = load_remote_auth_wrapping_key_bridge(&root).unwrap().unwrap();
        assert_eq!(kept.keys.len(), 1);
        assert_eq!(kept.keys[0].ticket_id, Some(first.ticket().ticket_id));
        assert_eq!(kept.keys[0].wrapping_key, first.wrapping_key());

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Phase E2: a pairing that is refused, abandoned or expired leaves the
    /// wallet as it was, byte for byte.
    #[test]
    fn a_pairing_that_does_not_issue_leaves_the_wallet_byte_for_byte() {
        let root = temp_data_root("remote-auth-pairing-refused");
        crate::custody::wallet::ensure_wallet_state(&root, fixture_root(), "Studio PC").unwrap();
        let before = tree(&root);
        assert!(!before.is_empty(), "the control: the snapshot sees the wallet");
        let issue = |pairing: &ConfirmedPairing, epochs: &[PrivateEpochPlaintext]| {
            issue_remote_auth_device_grant_for_pairing(&root, pairing, epochs, &masters()[..])
                .unwrap_err()
                .kind()
        };
        let request = sample_pairing_ticket_request();

        // Abandoned: the exchange ran and nobody confirmed the code.
        let offer = PairingOffer::mint(&request).unwrap();
        let answer =
            PairingAnswer::new(offer.ticket().clone(), sample_pairing_claims(), 1).unwrap();
        drop(offer.accept(answer.response(), 1).unwrap());
        assert_eq!(tree(&root), before);

        // Refused: private.read with no epoch, and an epoch of a persona the
        // ticket does not name.
        let (first, _) = confirmed_pairing(&request, sample_pairing_claims());
        assert_eq!(issue(&first, &[]), io::ErrorKind::InvalidInput);
        let mut stray = fixture_epochs();
        stray.push(PrivateEpochPlaintext {
            persona_id: second_persona(),
            epoch_id: second_epoch(),
            epoch_secret: b"bad".to_vec(),
        });
        assert_eq!(issue(&first, &stray), io::ErrorKind::InvalidInput);
        assert_eq!(tree(&root), before);

        // Expired: the deadline passed between the compare and the issue
        // (D42), though the grant it would issue runs to 2100.
        let mut short = request.clone();
        short.pair_by_ms = short.issued_at_ms + 1;
        let (expired, _) = confirmed_pairing(&short, sample_pairing_claims());
        assert_eq!(issue(&expired, &fixture_epochs()), io::ErrorKind::PermissionDenied);
        assert_eq!(tree(&root), before);

        // The control: the same pairing, with its epochs, does write.
        issue_remote_auth_device_grant_for_pairing(&root, &first, &fixture_epochs(), &masters()[..])
            .unwrap();
        assert_ne!(tree(&root), before);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_revoked_device_is_refused_a_pairing_before_anything_is_written() {
        let root = temp_data_root("remote-auth-pairing-revoked");
        crate::custody::wallet::ensure_wallet_state(&root, fixture_root(), "Studio PC").unwrap();
        let mut roster = crate::custody::wallet::load_device_roster(&root).unwrap().unwrap();
        roster.revoked.push(fixture_device());
        crate::custody::wallet::save_device_roster(&root, &roster).unwrap();
        let before = tree(&root);

        let (first, _) =
            confirmed_pairing(&sample_pairing_ticket_request(), sample_pairing_claims());
        let error =
            issue_remote_auth_device_grant_for_pairing(&root, &first, &fixture_epochs(), &masters()[..])
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(tree(&root), before);

        let _ = std::fs::remove_dir_all(&root);
    }
}
