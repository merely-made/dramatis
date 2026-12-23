mod devices;
mod documents;
mod io;
mod manifests;
mod paths;
#[cfg(test)]
mod test_support;

pub const IDENTITY_DIR: &str = "identity";
pub const IDENTITY_WALLET_FILENAME: &str = "wallet.json";
pub const PERSONA_WALLET_FILENAME: &str = "wallet.json";
pub const DEVICE_ROSTER_FILENAME: &str = "device-roster.json";
pub const IDENTITY_GRANTS_DIR: &str = "grants";
pub const IDENTITY_SEED_FILENAME: &str = "master.seed";
pub const IDENTITY_AUTO_UNLOCK_ROOT_FILENAME: &str = "vault-root.auto.json";
pub const LOCAL_DEVICE_IDENTITY_FILENAME: &str = "local-device.json";
pub const REMOTE_AUTH_WRAPPING_KEYS_FILENAME: &str = "remote-auth-wrapping-keys.json";
pub const PERSONA_EPOCH_BRIDGE_FILENAME: &str = "private-epoch-bridge.json";
use personae::carry::DeviceId;

pub use personae::carry::{
    CapabilitySlotRef, CarriagePolicy, CarryHashFn, CarryRef, CarryRefParseError, DeviceExposure,
    DeviceGrantRef, DeviceMode, DevicePublicKey, DeviceRecord, DeviceRoster,
    IdentityWalletManifest, KeyEpochId, LocalDeviceIdentity, PersonaChainRoot, PersonaEpochBridge,
    PersonaWalletManifest, PersonaWalletRef, PrivateEpochRecord, PrivateRoots, PublicRoots,
    RecoveryPolicy, RemoteAuthWrappingKeyBridge, RemoteAuthWrappingKeyRecord,
    WALLET_SCHEMA_VERSION,
};

pub use devices::{load_device_grant, save_device_grant};
pub use documents::{
    PERSONA_DOCUMENT_FILENAME, PERSONA_DOCUMENTS_DIR, device_document_path,
    list_device_documents, load_document, load_root_record, persona_document_path, root_record_path,
    save_document,
};
pub use io::{load_json_optional, save_bytes_atomic, save_json_atomic};
pub use manifests::{
    check_persona_wallet, device_roster_ref, load_device_roster, load_identity_wallet,
    load_persona_wallet, save_device_roster, save_identity_wallet, save_persona_wallet,
};
pub use paths::{
    PersonaResolutionError, device_grant_path, device_roster_path, identity_auto_unlock_root_path,
    identity_dir, identity_grants_dir, identity_seed_path, identity_wallet_path, list_personas,
    local_device_identity_path, persona_epoch_bridge_path, persona_wallet_path,
    remote_auth_wrapping_keys_path, resolve_persona,
};
#[cfg(test)]
mod tests {
    use super::*;
    use personae::{IdentityProvider, InMemoryProvider};

    #[test]
    fn carry_ref_repr_matches_eidetic_hash_repr() {
        for input in [b"".as_slice(), b"roster bytes", b"grant envelope"] {
            let hash = eidetic::Hash::of(input);
            let carry = CarryRef::of(input);
            assert_eq!(carry.to_string(), hash.to_string());
            assert_eq!(
                serde_json::to_string(&carry).unwrap(),
                serde_json::to_string(&hash).unwrap()
            );
            let reparsed: CarryRef =
                serde_json::from_str(&serde_json::to_string(&hash).unwrap()).unwrap();
            assert_eq!(reparsed, carry);
        }
    }

    #[test]
    fn device_public_key_round_trips_through_identity_type() {
        let provider = InMemoryProvider::from_seed([9u8; 32]);
        let stored = DevicePublicKey::from(provider.master_public_key());
        let restored = stored.to_public_key().unwrap();
        assert_eq!(restored.to_bytes(), provider.master_public_key().to_bytes());
    }
}
