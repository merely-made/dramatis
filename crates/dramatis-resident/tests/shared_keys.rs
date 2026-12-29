#![cfg(all(any(unix, windows), feature = "in-process-custody"))]

use std::sync::Arc;

use castellan_client::custody::{
    BroughtKey, GeminiLogin, CustodyAnswer, CustodyCall, CustodyRefusal, KeySource, SharedKeyAct,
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

#[tokio::test]
async fn a_large_unmarked_edit_is_authenticated_before_custody_replies_on_the_same_pipe() {
    use castellan_client::custody::{EpochKeyRequest, KeyMatch, UnmarkedKind};
    use ostiary::declaration::{EpochUse, NamePattern};
    assert_eq!(custody_wire::item::MAX_ITEM_BYTES, ostiary::frame::MAX_APP_MESSAGE_BYTES as usize);
    let root = tempfile::tempdir().unwrap();
    let persona = owner_persona();
    let (keeper, _service) = custodian(root.path(), persona);
    let app = AppId::new("knot-editor");
    let context = "mere.knot.persona-vault.root.v1";
    let mut grant = AppGrant::new(app.clone());
    grant.custody.operations = [CustodyOperation::ReleaseEpochKeys].into();
    grant.custody.epoch = vec![NamePattern::exact(context)];
    let declaration = AppDeclaration {
        custody: CustodyUse {
            operations: grant.custody.operations.clone(),
            epoch: vec![EpochUse::secret(context, false)],
            ..Default::default()
        },
        ..Default::default()
    };
    let authority = AppAuthority::new(declaration, grant);
    let ask = |unmarked| {
        let mut key = EpochKeyRequest::secret(context, false);
        key.unmarked = unmarked;
        Arc::clone(&keeper).answer_custody(app.clone(), Some(authority.clone()),
            CustodyCall::ReleaseEpochKeys {
                persona: *persona.as_uuid(), device_label: None, keys: vec![key],
            })
    };
    let Ok(CustodyAnswer::EpochKeys { keys }) = ask(None).await else { panic!("initial key") };
    let first = &keys[0];
    let sync = zeroize::Zeroizing::new(blake3::derive_key("mere.knot.personal-vault-sync.v1", &first.key));
    let sealed = personae::seal_bytes(&sync, b"row", &vec![7; 2 * 1024 * 1024 + 19]).unwrap();
    let item = |binding: &[u8]| Some(KeyMatch::Item {
        kind: UnmarkedKind::KnotSync, binding: binding.into(), sealed: sealed.as_slice().into(),
    });
    assert!(ask(item(b"wrong row")).await.is_err());
    let Ok(CustodyAnswer::EpochKeys { keys }) = ask(item(b"row")).await else {
        panic!("complete sealed item")
    };
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].generation, first.generation);
    assert!(keys[0].key == first.key);
    assert!(matches!(keys[0].request.unmarked, Some(KeyMatch::Matched { .. })));
    assert!(ask(None).await.is_ok(), "ordinary requests still work");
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
    assert_eq!(state, SharedKeyState { public_key: Some(brought), rivals: Vec::new(), login: None });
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

#[tokio::test]
async fn the_original_login_crosses_the_custodian_pipe_only_for_release() {
    let root = tempfile::tempdir().unwrap();
    let (keeper, _served) = custodian(root.path(), owner_persona());
    let prefix = "personae/gemini-client-identity/v1/";
    let salt = format!("{prefix}gemini://elsewhere.test").into_bytes();
    let act = |act| CustodyCall::SharedKey { salt: salt.clone(), act };
    let release = login_authority(prefix);
    let custody = CustodyUse {
        operations: [CustodyOperation::Sign].into(),
        acts: vec![SaltUse::persona(SaltPattern::Prefix(prefix.into()))],
        ..Default::default()
    };
    let mut grant = AppGrant::new(AppId::new("distillery"));
    grant.custody.operations = custody.operations.clone();
    grant.custody.acts = custody.acts.clone();
    let sign = AppAuthority::new(AppDeclaration { custody, ..Default::default() }, grant);
    let made = rcgen::generate_simple_self_signed(vec!["elsewhere.test".into()]).unwrap();
    let login = GeminiLogin {
        certificate: made.cert.der().to_vec(),
        pkcs8: made.signing_key.serialize_der(),
    };
    let bring = || act(SharedKeyAct::BringLogin { login: login.clone() });
    assert!(ask(&keeper, &sign, bring()).await.is_err());
    let Ok(CustodyAnswer::SharedKey(state)) = ask(&keeper, &release, bring()).await else {
        panic!("import failed")
    };
    assert!(state.login.is_none());
    assert!(state.public_key.is_some());
    let looked = ask(&keeper, &sign, act(SharedKeyAct::Look)).await.unwrap();
    assert!(matches!(looked, CustodyAnswer::SharedKey(held) if held == state));
    assert!(ask(&keeper, &sign, act(SharedKeyAct::OpenLogin)).await.is_err());
    let opened = ask(&keeper, &release, act(SharedKeyAct::OpenLogin)).await.unwrap();
    assert!(matches!(opened, CustodyAnswer::SharedKey(held) if held.login.as_ref() == Some(&login)));
}

#[tokio::test]
async fn looking_up_an_old_login_notifies_the_carrier() {
    let root = tempfile::tempdir().unwrap();
    let (keeper, _served) = custodian(root.path(), owner_persona());
    let mut moved = keeper.watch_shared_keys();
    moved.mark_unchanged();
    let grant = login_authority("personae/gemini-client-identity/v1/");
    let call = CustodyCall::SharedKey {
        salt: b"personae/gemini-client-identity/v1/gemini://legacy.test".to_vec(),
        act: SharedKeyAct::Look,
    };
    assert!(matches!(ask(&keeper, &grant, call).await,
        Ok(CustodyAnswer::SharedKey(held)) if held.public_key.is_some()));
    assert!(moved.has_changed().unwrap());
}
