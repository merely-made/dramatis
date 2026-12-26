#![cfg(all(any(unix, windows), feature = "in-process-custody"))]

use std::sync::Arc;

use castellan_client::custody::{
    BroughtKey, CustodyAnswer, CustodyCall, CustodyRefusal, KeySource, SharedKeyAct,
    SharedKeyState,
};
use djinn_custodian::fixture::{self, Spec};
use dramatis_resident::custodian::InstalledCustodian;
use dramatis_resident::custody_host::{ResidentCustody, remote::RemoteHost};
use dramatis_resident::keeper::Keeper;
use ostiary::app_admission::AppId;
use ostiary::declaration::{
    AppAuthority, AppDeclaration, AppGrant, CustodyOperation, CustodyUse, SaltPattern, SaltUse,
};
use personae::PersonaId;

const PASSPHRASE: &str = "fixture-passphrase";
const OWNER_SEED: [u8; 32] = [7; 32];

fn owner_persona() -> PersonaId {
    PersonaId::for_master(&personae::Ed25519Keypair::from_seed(OWNER_SEED).public_key().to_bytes())
}

fn custodian(
    root: &std::path::Path,
    persona: PersonaId,
) -> (Arc<Keeper>, fixture::Fixture) {
    let profiles = [("owner", "Owner", OWNER_SEED)];
    let spec = Spec {
        passphrase: PASSPHRASE,
        profiles: &profiles,
        grants: djinn_custodian::policy::djinn_grants("none", "none"),
        consent: "deny",
        mechanism: None,
    };
    let served = fixture::start(root, spec).unwrap();
    castellan::custody::os_kek::install_memory_os_kek(&served.wallet);
    let owner = personae::carry::PersonaChainRoot(
        personae::Ed25519Keypair::from_seed(OWNER_SEED).public_key().to_bytes(),
    );
    assert_eq!(owner.persona_id(), persona);
    castellan::custody::wallet::ensure_wallet_state(&served.wallet, owner, "fixture").unwrap();
    let remote =
        RemoteHost::connect(InstalledCustodian::from_path(&served.client_file).unwrap())
            .unwrap();
    remote
        .unlock_with_passphrase(PASSPHRASE.as_bytes())
        .unwrap();
    (Arc::new(Keeper::new(remote)), served)
}

async fn ask(
    keeper: &Arc<Keeper>,
    authority: &AppAuthority,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    Arc::clone(keeper)
        .answer_custody(AppId::new("distillery"), Some(authority.clone()), call)
        .await
}

fn login_authority(prefix: &str) -> AppAuthority {
    let custody = CustodyUse {
        operations: [CustodyOperation::Release].into(),
        secrets: vec![SaltUse::persona(SaltPattern::Prefix(prefix.into()))],
        ..Default::default()
    };
    let mut grant = AppGrant::new(AppId::new("distillery"));
    grant.custody.operations = custody.operations.clone();
    grant.custody.secrets = custody.secrets.clone();
    AppAuthority::new(AppDeclaration { custody, ..Default::default() }, grant)
}

#[tokio::test]
async fn an_app_brings_in_a_login_and_djinn_hears_there_is_a_copy_to_pass_on() {
    let (root, persona) = (tempfile::tempdir().unwrap(), owner_persona());
    let (keeper, served) = custodian(root.path(), persona);
    let salt = b"personae/gemini-client-identity/v1/gemini://example.org".to_vec();
    let act = |act| CustodyCall::SharedKey { salt: salt.clone(), act };
    let login = login_authority("personae/gemini-client-identity/v1/");
    let other = login_authority("other/");
    let refused = ask(&keeper, &other, act(SharedKeyAct::Look)).await;
    assert!(matches!(refused, Err(CustodyRefusal::Undeclared { .. })));

    let mut moved = keeper.watch_shared_keys();
    let brought = personae::Ed25519Keypair::from_seed([0x77; 32]).public_key().to_bytes();
    let bring = SharedKeyAct::Bring { key: BroughtKey::new([0x77; 32]) };
    assert!(!format!("{bring:?}").contains("119"), "a log never shows the key");
    let Ok(CustodyAnswer::SharedKey(state)) = ask(&keeper, &login, act(bring)).await else {
        panic!("the login is taken in")
    };
    assert_eq!(state, SharedKeyState { public_key: Some(brought), rivals: Vec::new() });
    assert!(moved.has_changed().unwrap());
    moved.mark_unchanged();
    let release = CustodyCall::Release { source: KeySource::Persona, salts: vec![salt.clone()] };
    let Ok(CustodyAnswer::Secrets { secrets, .. }) = ask(&keeper, &login, release).await else {
        panic!("the login is given to the app")
    };
    assert_eq!(secrets[0].secret, [0x77; 32]);
    assert!(moved.has_changed().unwrap());

    let copies = keeper.host().shared_keys(&served.wallet, persona).unwrap();
    assert_eq!((copies.len(), copies[0].public_key), (1, brought));
    let again = keeper.host().take_shared_key(&served.wallet, persona, &copies[0].copy.0).unwrap();
    assert_eq!(again, dramatis_resident::custody_host::SharedKeyOutcome::Nothing);
}
