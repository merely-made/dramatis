// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Installing a remote-auth enrollment bundle on the delegatee: custody,
//! moved from pandect's `wallet_grant::enroll` (dramatis repo plan, DR-B, D8).
//! pandect keeps the bundle and its codec.

use std::io;
use std::path::Path;

use personae::PersonaId;
use zeroize::Zeroizing;

use super::*;

/// Install a remote-auth enrollment bundle on the delegatee side, validating
/// that the signed grant matches the local delegated-device identity bridge.
///
/// Identity-only grants can use this directly. `private.read` grants that carry
/// wrapped epochs need [`install_remote_auth_enrollment_bundle_with_wrapping_key`].
pub fn install_remote_auth_enrollment_bundle(
    data_root: &Path,
    bundle: &RemoteAuthEnrollmentBundle,
) -> io::Result<()> {
    install_remote_auth_enrollment_bundle_inner(data_root, bundle, None)
}

/// Install a remote-auth enrollment bundle on the delegatee side and restore
/// its wrapped private epochs with the pairing-derived wrapping key.
pub fn install_remote_auth_enrollment_bundle_with_wrapping_key(
    data_root: &Path,
    bundle: &RemoteAuthEnrollmentBundle,
    wrapping_key: [u8; 32],
) -> io::Result<()> {
    install_remote_auth_enrollment_bundle_inner(data_root, bundle, Some(wrapping_key))
}

/// The first machine's last pairing message, made once it has issued for a
/// confirmed pairing: the second machine's enrollment and the persona
/// documents that now list it, under the pairing's MAC (D38).
pub fn remote_auth_pairing_bundle(
    data_root: &Path,
    pairing: &ConfirmedPairing,
    persona_documents: Vec<String>,
) -> io::Result<RemoteAuthPairingBundle> {
    let enrollment = build_remote_auth_enrollment_bundle(data_root, pairing.response().device_id)?;
    pairing
        .seal_bundle(enrollment, persona_documents)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Install the bundle a confirmed pairing brought, on the second machine.
/// Returns the persona documents the bundle carried.
///
/// The bundle is checked against the pairing before anything is written: it
/// carries the pairing's MAC, answers its ticket, and names no persona the
/// ticket did not.
pub fn install_remote_auth_pairing_bundle(
    data_root: &Path,
    bundle: &RemoteAuthPairingBundle,
    pairing: &ConfirmedPairing,
) -> io::Result<Vec<String>> {
    if pairing.ticket().closed(unix_time_ms()?) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the pairing is past its deadline",
        ));
    }
    let body = pairing
        .open_bundle(bundle)
        .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
    install_remote_auth_enrollment_bundle_inner(
        data_root,
        &body.enrollment,
        Some(pairing.wrapping_key()),
    )?;
    // Kept for the refresh after a rotation (persona document D47).
    for &persona in body.enrollment.grant.personas.keys() {
        keep_wrapping_key(data_root, persona, pairing.wrapping_key())?;
    }
    Ok(body.persona_documents)
}

pub(crate) fn install_remote_auth_enrollment_bundle_inner(
    data_root: &Path,
    bundle: &RemoteAuthEnrollmentBundle,
    wrapping_key: Option<[u8; 32]>,
) -> io::Result<()> {
    let local = load_local_device_identity(data_root)?;
    validate_remote_auth_enrollment_bundle(bundle, local.as_ref())?;
    let local = local.expect("validation refuses a missing local identity");
    let mut roster = load_device_roster(data_root)?.unwrap_or_else(DeviceRoster::new);
    if roster.revoked.contains(&local.device_id) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("device {} is revoked", local.device_id.as_uuid()),
        ));
    }
    let ledger = load_revocation_ledger(data_root)?;
    if bundle
        .grant
        .certificates()
        .any(|signed| ledger.revokes(&signed.certificate))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "enrollment contains a revoked certificate",
        ));
    }
    // Decode and authenticate every matching epoch before changing wallet state.
    let private_epochs = if !bundle.epochs.is_empty() {
        let wrapping_key = wrapping_key.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "remote-auth enrollment bundle carries wrapped private epochs; install needs the pairing-derived wrapping key",
            )
        })?;
        let candidates: Vec<(PersonaId, KeyEpochId)> = bundle
            .persona_wallets
            .iter()
            .map(|wallet| (wallet.persona_id, wallet.private_epoch_head))
            .collect();
        decode_wrapped_private_epochs(&bundle.epochs, &candidates, wrapping_key)?
    } else {
        Vec::new()
    };
    for wallet in &bundle.persona_wallets {
        if bundle
            .grant
            .personas
            .get(&wallet.persona_id)
            .is_some_and(requires_epoch_material)
            && !private_epochs.iter().any(|epoch| {
                epoch.persona_id == wallet.persona_id && epoch.epoch_id == wallet.private_epoch_head
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "private.read enrollment is missing the current private epoch or its wrapping key does not match",
            ));
        }
    }

    let grant_ref = save_device_grant_set(data_root, local.device_id, &bundle.grant)?;
    for record in &bundle.epochs {
        save_wrapped_epoch_record(data_root, record)?;
    }
    for wallet in &bundle.persona_wallets {
        save_persona_wallet(data_root, wallet)?;
    }
    for epoch in private_epochs {
        stage_persona_private_epoch(
            data_root,
            epoch.persona_id,
            epoch.epoch_id,
            &epoch.epoch_secret,
        )?;
    }
    upsert_local_remote_auth_record(&mut roster, &local, grant_ref);
    save_device_roster(data_root, &roster)?;

    let mut identity_wallet = load_identity_wallet(data_root)?.unwrap_or_default();
    for wallet in &bundle.persona_wallets {
        if !identity_wallet
            .personas
            .iter()
            .any(|known| known.persona_id == wallet.persona_id)
        {
            identity_wallet.personas.push(PersonaWalletRef {
                persona_id: wallet.persona_id,
            });
        }
    }
    upsert_grant_index(&mut identity_wallet, local.device_id, grant_ref);
    identity_wallet.device_roster_ref = Some(device_roster_ref(&roster)?);
    save_identity_wallet(data_root, &identity_wallet)?;
    upsert_persona_capability_slots(
        data_root,
        &bundle.grant.personas.keys().copied().collect::<Vec<_>>(),
        local.device_id,
        grant_ref,
    )?;
    Ok(())
}

struct DecodedPrivateEpoch {
    persona_id: PersonaId,
    epoch_id: KeyEpochId,
    epoch_secret: Zeroizing<Vec<u8>>,
}

/// Decode the private epochs an enrollment bundle carries, without writing.
///
/// The records no longer say which persona and epoch each entry serves, so the
/// installing device resolves them instead of reading them: it already knows
/// its personas and their epoch heads from the bundle's own manifests, and it
/// holds the wrapping key, so it can compute each candidate's blinded index and
/// match. An entry that matches no candidate is simply not for this device and
/// is skipped, which is the correct behaviour for a record that may one day
/// replicate.
fn decode_wrapped_private_epochs(
    records: &[WrappedEpochRecord],
    candidates: &[(PersonaId, KeyEpochId)],
    wrapping_key: [u8; 32],
) -> io::Result<Vec<DecodedPrivateEpoch>> {
    let mut decoded = Vec::new();
    for wrapped in records.iter().flat_map(|record| &record.epochs) {
        let Some(&(persona_id, epoch_id)) = candidates.iter().find(|(persona, epoch)| {
            wrapped.index == blinded_epoch_index(*persona, *epoch, wrapping_key)
        }) else {
            continue;
        };
        let epoch_secret =
            unwrap_private_epoch_material(wrapped, persona_id, epoch_id, wrapping_key)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        decoded.push(DecodedPrivateEpoch {
            persona_id,
            epoch_id,
            epoch_secret: Zeroizing::new(epoch_secret),
        });
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    #[test]
    fn build_remote_auth_enrollment_bundle_includes_granted_persona_wallets() {
        let root = temp_data_root("enrollment-build");
        crate::custody::wallet::ensure_wallet_state(&root, fixture_root(), "Studio PC").unwrap();

        let local = crate::custody::wallet::LocalDeviceIdentity::new(
            fixture_device(),
            [33; 32],
            "Pocket relay".into(),
        );
        let spec = RemoteAuthGrantSpec {
            device_id: local.device_id,
            delegatee_pubkey: local.public_key(),
            label: local.label.clone(),
            exposure: DeviceExposure::ExposedEgress,
            issued_at_ms: 1_700_000_001,
            expires_at_ms: Some(4_102_444_800_000),
            personas: vec![fixture_persona()],
            scopes: vec!["identity.act".into()],
            attenuations: vec!["no-subdelegation".into()],
            wrapped_private_epochs: Vec::new(),
        };
        let grant = issue_remote_auth_device_grant(&root, &spec, &masters()[..]).unwrap();

        let bundle = build_remote_auth_enrollment_bundle(&root, local.device_id).unwrap();
        assert_eq!(
            bundle.schema_version,
            REMOTE_AUTH_ENROLLMENT_BUNDLE_SCHEMA_VERSION
        );
        assert_eq!(bundle.ticket_id, None);
        assert_eq!(bundle.grant, grant);
        assert_eq!(bundle.persona_wallets.len(), 1);
        assert_eq!(bundle.persona_wallets[0].persona_id, fixture_persona());
        assert_eq!(
            bundle.persona_wallets[0],
            crate::custody::wallet::load_persona_wallet(&root, fixture_persona())
                .unwrap()
                .expect("persona wallet should exist")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn install_remote_auth_enrollment_bundle_restores_wallet_state_for_local_device() {
        let delegator_root = temp_data_root("enrollment-install-from");
        let delegatee_root = temp_data_root("enrollment-install-to");
        crate::custody::wallet::ensure_wallet_state(
            &delegator_root,
            fixture_root(),
            "Studio PC",
        )
        .unwrap();

        let local = crate::custody::wallet::LocalDeviceIdentity::new(
            fixture_device(),
            [44; 32],
            "Pocket relay".into(),
        );
        crate::custody::wallet::save_local_device_identity(&delegatee_root, &local).unwrap();

        let spec = RemoteAuthGrantSpec {
            device_id: local.device_id,
            delegatee_pubkey: local.public_key(),
            label: local.label.clone(),
            exposure: DeviceExposure::ExposedEgress,
            issued_at_ms: 1_700_000_001,
            expires_at_ms: Some(4_102_444_800_000),
            personas: vec![fixture_persona()],
            scopes: vec!["identity.act".into()],
            attenuations: vec!["no-subdelegation".into()],
            wrapped_private_epochs: Vec::new(),
        };
        let grant = issue_remote_auth_device_grant(&delegator_root, &spec, &masters()[..]).unwrap();
        let expected_persona_wallet =
            crate::custody::wallet::load_persona_wallet(&delegator_root, fixture_persona())
                .unwrap()
                .expect("delegator persona wallet should exist");
        let bundle = build_remote_auth_enrollment_bundle(&delegator_root, local.device_id).unwrap();

        install_remote_auth_enrollment_bundle(&delegatee_root, &bundle).unwrap();

        let restored_grant = load_device_grant_set(&delegatee_root, local.device_id).unwrap();
        let grant_ref = device_grant_set_ref(&restored_grant);
        assert_eq!(restored_grant, grant);

        let restored_wallet =
            crate::custody::wallet::load_persona_wallet(&delegatee_root, fixture_persona())
                .unwrap()
                .expect("delegatee persona wallet should persist");
        assert_eq!(restored_wallet, expected_persona_wallet);
        assert!(restored_wallet.capability_slots.iter().any(|slot| {
            slot.slot_id == format!("device-grant:{}", local.device_id.as_uuid())
                && slot.grant_ref == Some(grant_ref)
        }));

        let roster = crate::custody::wallet::load_device_roster(&delegatee_root)
            .unwrap()
            .expect("delegatee roster should exist");
        let device = roster
            .devices
            .iter()
            .find(|record| record.device_id == local.device_id)
            .expect("delegatee roster should include the local device");
        assert_eq!(device.device_pubkey, local.public_key());
        assert_eq!(device.label, local.label);
        assert_eq!(device.mode, DeviceMode::RemoteAuth);
        assert_eq!(device.exposure, DeviceExposure::HiddenClient);
        assert_eq!(device.grant_ref, Some(grant_ref));

        let identity_wallet = crate::custody::wallet::load_identity_wallet(&delegatee_root)
            .unwrap()
            .expect("delegatee identity wallet should exist");
        assert_eq!(
            identity_wallet.device_roster_ref,
            Some(crate::custody::wallet::device_roster_ref(&roster).unwrap())
        );
        assert!(
            identity_wallet
                .personas
                .iter()
                .any(|known| known.persona_id == fixture_persona())
        );
        assert!(
            identity_wallet
                .grant_index
                .iter()
                .any(|known| known.device_id == local.device_id
                    && known.grant_ref == Some(grant_ref))
        );

        let _ = std::fs::remove_dir_all(&delegator_root);
        let _ = std::fs::remove_dir_all(&delegatee_root);
    }

    /// Both roots of a pairing test: the first machine with its wallet, the
    /// second with only its device identity.
    fn two_machines(tag: &str, seed: u8) -> (std::path::PathBuf, std::path::PathBuf, LocalDeviceIdentity) {
        let first = temp_data_root(&format!("{tag}-from"));
        let second = temp_data_root(&format!("{tag}-to"));
        crate::custody::wallet::ensure_wallet_state(&first, fixture_root(), "Studio PC").unwrap();
        let local = LocalDeviceIdentity::new(fixture_device(), [seed; 32], "Pocket relay".into());
        crate::custody::wallet::save_local_device_identity(&second, &local).unwrap();
        (first, second, local)
    }

    fn current_epoch(root: &std::path::Path) -> Vec<PrivateEpochPlaintext> {
        let epoch = crate::custody::wallet::load_current_private_epoch(root, fixture_persona())
            .unwrap()
            .expect("the first machine's epoch bridge");
        vec![PrivateEpochPlaintext {
            persona_id: fixture_persona(),
            epoch_id: epoch.epoch_id,
            epoch_secret: epoch.epoch_secret.clone(),
        }]
    }

    #[test]
    fn a_paired_second_machine_installs_its_bundle_and_reads_the_private_epoch() {
        let (first_root, second_root, local) = two_machines("pairing-install", 44);
        let (first, second) = confirmed_pairing(
            &sample_pairing_ticket_request(),
            claims_of(&local, DeviceExposure::HiddenClient),
        );
        let epochs = current_epoch(&first_root);
        let grant =
            issue_remote_auth_device_grant_for_pairing(&first_root, &first, &epochs, &masters()[..])
                .unwrap();
        let bundle =
            remote_auth_pairing_bundle(&first_root, &first, vec!["persona document".into()]).unwrap();

        let documents = install_remote_auth_pairing_bundle(&second_root, &bundle, &second).unwrap();
        assert_eq!(documents, vec!["persona document".to_string()]);
        assert_eq!(load_device_grant_set(&second_root, local.device_id).unwrap(), grant);
        let restored =
            crate::custody::wallet::load_current_private_epoch(&second_root, fixture_persona())
                .unwrap()
                .expect("the second machine's epoch");
        assert_eq!(restored.epoch_id, epochs[0].epoch_id);
        assert_eq!(restored.epoch_secret, epochs[0].epoch_secret);

        let _ = std::fs::remove_dir_all(&first_root);
        let _ = std::fs::remove_dir_all(&second_root);
    }

    #[test]
    fn a_bundle_that_is_not_this_pairings_is_refused_and_nothing_is_written() {
        let (first_root, second_root, local) = two_machines("pairing-install-refused", 46);
        let request = sample_pairing_ticket_request();
        let claims = || claims_of(&local, DeviceExposure::HiddenClient);
        let (first, second) = confirmed_pairing(&request, claims());
        let epochs = current_epoch(&first_root);
        issue_remote_auth_device_grant_for_pairing(&first_root, &first, &epochs, &masters()[..])
            .unwrap();
        let bundle = remote_auth_pairing_bundle(&first_root, &first, Vec::new()).unwrap();
        let before = tree(&second_root);
        let refused = |bundle: &RemoteAuthPairingBundle, pairing: &ConfirmedPairing| {
            let error = install_remote_auth_pairing_bundle(&second_root, bundle, pairing).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
            assert_eq!(tree(&second_root), before);
        };

        // One byte changed on the way.
        let mut changed = bundle.clone();
        *changed.body.last_mut().unwrap() ^= 1;
        refused(&changed, &second);
        // Another pairing's second machine, and this bundle under another
        // pairing's MAC.
        let (other_first, other_second) = confirmed_pairing(&request, claims());
        refused(&bundle, &other_second);
        let body = second.open_bundle(&bundle).unwrap();
        let resealed = other_first
            .seal_bundle(body.enrollment.clone(), Vec::new())
            .unwrap();
        refused(&resealed, &second);
        // A first machine that sends a persona its ticket never named.
        crate::custody::wallet::ensure_wallet_state(&first_root, super::super::test_support::second_root(), "Studio PC")
            .unwrap();
        let mut wide = sample_remote_auth_spec();
        wide.device_id = local.device_id;
        wide.delegatee_pubkey = local.public_key();
        wide.personas = vec![fixture_persona(), second_persona()];
        wide.scopes = vec!["identity.act".into()];
        wide.wrapped_private_epochs = Vec::new();
        issue_remote_auth_device_grant(&first_root, &wide, &masters()[..]).unwrap();
        let wide = build_remote_auth_enrollment_bundle(&first_root, local.device_id).unwrap();
        refused(&first.seal_bundle(wide, Vec::new()).unwrap(), &second);

        // A pairing whose deadline passed before its bundle arrived (D42).
        let mut short = request.clone();
        short.pair_by_ms = short.issued_at_ms + 1;
        let (late_first, late_second) = confirmed_pairing(&short, claims());
        let enrollment = second.open_bundle(&bundle).unwrap().enrollment;
        refused(&late_first.seal_bundle(enrollment, Vec::new()).unwrap(), &late_second);

        // The control: the bundle as sent installs.
        install_remote_auth_pairing_bundle(&second_root, &bundle, &second).unwrap();
        assert_ne!(tree(&second_root), before);

        let _ = std::fs::remove_dir_all(&first_root);
        let _ = std::fs::remove_dir_all(&second_root);
    }

    #[test]
    fn install_remote_auth_enrollment_bundle_rejects_expired_grant() {
        let delegator_root = temp_data_root("enrollment-install-expired-from");
        let delegatee_root = temp_data_root("enrollment-install-expired-to");
        crate::custody::wallet::ensure_wallet_state(
            &delegator_root,
            fixture_root(),
            "Studio PC",
        )
        .unwrap();

        let local = crate::custody::wallet::LocalDeviceIdentity::new(
            fixture_device(),
            [44; 32],
            "Pocket relay".into(),
        );
        crate::custody::wallet::save_local_device_identity(&delegatee_root, &local).unwrap();

        let spec = RemoteAuthGrantSpec {
            device_id: local.device_id,
            delegatee_pubkey: local.public_key(),
            label: local.label.clone(),
            exposure: DeviceExposure::HiddenClient,
            issued_at_ms: 1,
            expires_at_ms: Some(2),
            personas: vec![fixture_persona()],
            scopes: vec!["identity.act".into()],
            attenuations: vec!["no-subdelegation".into()],
            wrapped_private_epochs: Vec::new(),
        };
        issue_remote_auth_device_grant(&delegator_root, &spec, &masters()[..]).unwrap();
        let bundle = build_remote_auth_enrollment_bundle(&delegator_root, local.device_id).unwrap();

        let err = install_remote_auth_enrollment_bundle(&delegatee_root, &bundle).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let _ = std::fs::remove_dir_all(&delegator_root);
        let _ = std::fs::remove_dir_all(&delegatee_root);
    }

    /// A persona record whose id is not its chain root's is refused at
    /// enrolment, before anything is written (persona document D23).
    #[test]
    fn an_enrolment_whose_persona_record_is_not_its_keys_is_refused() {
        let delegator_root = temp_data_root("enrollment-mismatch-from");
        let delegatee_root = temp_data_root("enrollment-mismatch-to");
        crate::custody::wallet::ensure_wallet_state(&delegator_root, fixture_root(), "Studio PC")
            .unwrap();
        let local = crate::custody::wallet::LocalDeviceIdentity::new(
            fixture_device(),
            [45; 32],
            "Pocket relay".into(),
        );
        crate::custody::wallet::save_local_device_identity(&delegatee_root, &local).unwrap();
        let mut spec = sample_remote_auth_spec();
        spec.device_id = local.device_id;
        spec.delegatee_pubkey = local.public_key();
        spec.scopes = vec!["identity.act".into()];
        spec.wrapped_private_epochs = Vec::new();
        issue_remote_auth_device_grant(&delegator_root, &spec, &masters()[..]).unwrap();
        let mut bundle =
            build_remote_auth_enrollment_bundle(&delegator_root, local.device_id).unwrap();
        bundle.persona_wallets[0].chain_root = second_root();

        let error = install_remote_auth_enrollment_bundle(&delegatee_root, &bundle).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(load_device_grant_set(&delegatee_root, local.device_id).unwrap().is_empty());
        assert!(!persona_wallet_path(&delegatee_root, fixture_persona()).exists());

        let _ = std::fs::remove_dir_all(&delegator_root);
        let _ = std::fs::remove_dir_all(&delegatee_root);
    }
}
