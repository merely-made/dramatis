use std::io;
use std::path::Path;

use personae::PersonaId;

use crate::wallet_store::*;

use super::*;

pub fn build_remote_auth_enrollment_bundle(
    data_root: &Path,
    device_id: DeviceId,
) -> io::Result<RemoteAuthEnrollmentBundle> {
    let roster = load_device_roster(data_root)?.unwrap_or_else(DeviceRoster::new);
    if roster.revoked.contains(&device_id) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("device {} is revoked", device_id.as_uuid()),
        ));
    }
    let mut grant = load_device_grant_set(data_root, device_id)?;
    if grant.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            legacy_grant_hint(data_root, device_id),
        ));
    }
    check_grant_set(&grant, "device grant certificate")?;
    let ledger = load_revocation_ledger(data_root)?;
    grant
        .personas
        .retain(|_, signed| !ledger.revokes(&signed.certificate));
    if grant
        .device
        .as_ref()
        .is_some_and(|signed| ledger.revokes(&signed.certificate))
    {
        grant.device = None;
    }
    if grant.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "all device grant certificates are revoked",
        ));
    }
    let granted_personas: Vec<PersonaId> = grant.personas.keys().copied().collect();
    let mut epochs = Vec::new();
    for certificate in grant.personas.values() {
        if let Some(record) = load_wrapped_epoch_record(data_root, certificate.certificate.id())? {
            epochs.push(record);
        }
    }
    let mut persona_wallets = Vec::with_capacity(granted_personas.len());
    for &persona in &granted_personas {
        let wallet = load_persona_wallet(data_root, persona)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("persona wallet missing for {}", persona.as_uuid()),
            )
        })?;
        persona_wallets.push(wallet);
    }
    Ok(RemoteAuthEnrollmentBundle {
        epochs,
        schema_version: REMOTE_AUTH_ENROLLMENT_BUNDLE_SCHEMA_VERSION,
        ticket_id: None,
        grant,
        persona_wallets,
        earlier_epochs: Vec::new(),
    })
}

pub fn encode_remote_auth_enrollment_bundle(
    bundle: &RemoteAuthEnrollmentBundle,
) -> Result<Vec<u8>, EnrollmentBundleError> {
    encode_cbor(bundle).map_err(|_| EnrollmentBundleError::Encode)
}

pub fn decode_remote_auth_enrollment_bundle(
    bytes: &[u8],
) -> Result<RemoteAuthEnrollmentBundle, EnrollmentBundleError> {
    decode_cbor(bytes).map_err(|_| EnrollmentBundleError::Decode)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use personae::IdentityProvider;
    use uuid::Uuid;

    #[test]
    fn remote_auth_enrollment_bundle_round_trips_through_cbor() {
        let chain_root = crate::wallet_store::PersonaChainRoot(
            fixture_master().master_public_key().to_bytes(),
        );
        let bundle = RemoteAuthEnrollmentBundle {
            schema_version: REMOTE_AUTH_ENROLLMENT_BUNDLE_SCHEMA_VERSION,
            ticket_id: Some(Uuid::from_u128(0xfeed)),
            grant: personae::carry::issue_device_grant_set(
                &personae::InMemoryProvider::from_seed([21; 32]),
                |_| Ok(fixture_master()),
                fixture_device(),
                DevicePublicKey::from(delegatee().public_key()),
                &["identity.act", "private.read"],
                &[fixture_persona()],
                100_000,
                1_700_000_001,
            )
            .unwrap(),
            epochs: Vec::new(),
            persona_wallets: vec![PersonaWalletManifest::new(
                fixture_persona(),
                chain_root,
                fixture_epoch(),
            )],
            earlier_epochs: Vec::new(),
        };

        let bytes = encode_remote_auth_enrollment_bundle(&bundle).unwrap();
        let restored = decode_remote_auth_enrollment_bundle(&bytes).unwrap();
        assert_eq!(restored, bundle);

        let mut later = bundle.clone();
        later.earlier_epochs = vec![EarlierEpoch {
            persona_id: fixture_persona(),
            epoch_id: second_epoch(),
        }];
        let named = encode_remote_auth_enrollment_bundle(&later).unwrap();
        assert_eq!(decode_remote_auth_enrollment_bundle(&named).unwrap(), later);
        assert!(named.len() > bytes.len(), "a bundle with none encodes as it did before");
    }
}
