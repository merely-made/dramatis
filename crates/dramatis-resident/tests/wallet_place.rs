#![cfg(feature = "in-process-custody")]

use castellan::custody::bootstrap::{self, Unlock};
use castellan::custody::{IdentityStorage, Profile};
use dramatis_resident::custody_host::ResidentCustody;
use personae::{Ed25519Keypair, PersonaId, ProfileId};

#[test]
fn the_custodian_and_the_resident_agree_on_the_wallet() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault");
    let beside = dir.path().join("wallet");
    castellan::custody::os_kek::install_memory_os_kek(&beside);
    let opened = bootstrap::open_storage(&vault, Unlock::passphrase("wallet place")).unwrap();
    let master = Ed25519Keypair::from_seed([0x44; 32]);
    let persona = PersonaId::for_master(&master.public_key().to_bytes());
    let profile = Profile::new(ProfileId("owner".into()), "Owner", master);
    opened.storage.save_profile(&profile).unwrap();

    let custodian =
        djinn_custodian::host::HostCustody::locked(&vault, Some("owner"))
            .unwrap();
    let resident = dramatis_resident::startup_vault::in_process_host(
        &vault,
        opened.storage,
        profile,
        dramatis::view::VaultProtectionView::Passphrase,
        &[],
    );

    assert_eq!(custodian.wallet_dir(), beside.as_path());
    assert_eq!(resident.wallet_dir().as_deref(), Some(beside.as_path()));
    assert!(
        castellan::custody::wallet::load_current_private_epoch(&beside, persona)
            .unwrap()
            .is_some()
    );
}
