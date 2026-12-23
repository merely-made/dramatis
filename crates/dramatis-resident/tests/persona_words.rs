#![cfg(any(unix, windows))]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use castellan_client::custody::{CustodyAnswer, CustodyCall, CustodyRefusal};
use djinn_custodian::fixture::{self, Spec};
use dramatis_resident::custodian::InstalledCustodian;
use dramatis_resident::custody_host::{ResidentCustody, remote::RemoteHost};
use dramatis_resident::identity_ui::NativeIdentityUi;
use dramatis_resident::keeper::Keeper;
use dramatis_resident::native::NativeIdentityFailure;
use ostiary::app_admission::AppId;
use ostiary::declaration::{AppAuthority, AppDeclaration, AppGrant, CustodyOperation, CustodyUse};
use personae::recovery_phrase::RecoveryPhrase;
use personae::{IdentityProvider as _, ProfileId};
use zeroize::Zeroizing;

const PASSPHRASE: &str = "fixture-passphrase";
const WORDS: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

#[derive(Default)]
struct Owner {
    shown: Mutex<Vec<String>>,
    asked: Mutex<Vec<String>>,
    typed: Mutex<VecDeque<Option<String>>>,
    name: Mutex<Option<String>>,
}

impl NativeIdentityUi for Owner {
    fn ask_persona_name(&self, _: &str) -> Result<Option<String>, NativeIdentityFailure> {
        Ok(self.name.lock().unwrap().clone())
    }

    fn show_recovery_words(&self, words: &[&str]) -> Result<bool, NativeIdentityFailure> {
        *self.shown.lock().unwrap() = words.iter().map(ToString::to_string).collect();
        Ok(true)
    }

    fn ask_recovery_words(
        &self,
        message: &str,
    ) -> Result<Option<Zeroizing<String>>, NativeIdentityFailure> {
        self.asked.lock().unwrap().push(message.into());
        if let Some(typed) = self.typed.lock().unwrap().pop_front() {
            return Ok(typed.map(Zeroizing::new));
        }
        let shown = self.shown.lock().unwrap();
        let answers: Vec<_> = message
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|number| number.parse::<usize>().ok())
            .map(|place| shown[place - 1].clone())
            .collect();
        Ok(Some(Zeroizing::new(answers.join(" "))))
    }
}

struct Machine {
    keeper: Arc<Keeper>,
    host: Arc<RemoteHost>,
    owner: Arc<Owner>,
    _served: fixture::Fixture,
    _root: tempfile::TempDir,
}

fn machine(typed: &[Option<&str>]) -> Machine {
    let root = tempfile::tempdir().unwrap();
    let profiles = [("owner", "Owner", [7; 32])];
    let spec = Spec {
        passphrase: PASSPHRASE,
        profiles: &profiles,
        grants: djinn_custodian::policy::djinn_grants("none", "none"),
        consent: "deny",
        mechanism: None,
    };
    let served = fixture::start(root.path(), spec).unwrap();
    castellan::custody::os_kek::install_memory_os_kek(&served.wallet);
    let installed = InstalledCustodian::from_path(&served.client_file).unwrap();
    let wanted = Some(ProfileId("owner".into()));
    let host = RemoteHost::connect_wanting(installed, wanted).unwrap();
    host.unlock_with_passphrase(PASSPHRASE.as_bytes()).unwrap();
    let owner = Arc::new(Owner::default());
    owner.typed.lock().unwrap().extend(typed.iter().map(|typed| typed.map(String::from)));
    let keeper = Keeper::new(Arc::clone(&host) as Arc<dyn ResidentCustody>)
        .with_ui(Arc::clone(&owner) as Arc<dyn NativeIdentityUi>);
    Machine { keeper: Arc::new(keeper), host, owner, _served: served, _root: root }
}

fn authority() -> AppAuthority {
    let usage = CustodyUse {
        operations: [
            CustodyOperation::Status,
            CustodyOperation::Roster,
            CustodyOperation::CreatePersonaWithWords,
            CustodyOperation::RestorePersonaFromWords,
        ]
        .into(),
        ..Default::default()
    };
    let mut grant = AppGrant::new(AppId::new("djinn"));
    grant.custody.operations = usage.operations.clone();
    AppAuthority::new(AppDeclaration { custody: usage, ..Default::default() }, grant)
}

async fn ask(machine: &Machine, call: CustodyCall) -> Result<CustodyAnswer, CustodyRefusal> {
    Arc::clone(&machine.keeper)
        .answer_custody(AppId::new("djinn"), Some(authority()), call)
        .await
}

fn create() -> CustodyCall {
    CustodyCall::CreatePersonaWithWords {
        profile: ProfileId("words".into()),
        display_name: "Words".into(),
    }
}

fn restore() -> CustodyCall {
    CustodyCall::RestorePersonaFromWords {
        profile: ProfileId("words".into()),
        display_name: "Words".into(),
    }
}

fn seated(answer: Result<CustodyAnswer, CustodyRefusal>) -> [u8; 32] {
    match answer {
        Ok(CustodyAnswer::PersonaSeated { persona_public_key }) => persona_public_key,
        other => panic!("no persona seated: {other:?}"),
    }
}

async fn stands_as(machine: &Machine, named: [u8; 32]) {
    let status = |answer| match answer {
        Ok(CustodyAnswer::Status(status)) => status,
        other => panic!("no status: {other:?}"),
    };
    let open = status(ask(machine, CustodyCall::Status).await);
    assert_eq!(open.profile, Some(ProfileId("words".into())));
    assert_eq!(open.persona_public_key, Some(named));
    let root = open.root_public_key.expect("a root of its own");
    assert_ne!(root, named);
    assert_eq!(machine.host.persona_public_key().to_bytes(), named);
    assert_eq!(machine.host.master_public_key().to_bytes(), root);
    let kept = machine.host.retained_keys(&[]).unwrap();
    assert_eq!(kept.persona_public_key().to_bytes(), named);

    let as_named = |name: &str| CustodyCall::AsProfile {
        profile: ProfileId(name.into()),
        inner: Box::new(CustodyCall::Status),
    };
    let itself = status(ask(machine, as_named("words")).await);
    assert_eq!((itself.persona_public_key, itself.root_public_key), (Some(named), Some(root)));
    let owner = status(ask(machine, as_named("owner")).await);
    assert!(owner.persona_public_key.is_some_and(|key| key != named));
    assert_eq!(owner.root_public_key, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_persona_is_made_with_words_and_the_same_words_bring_it_back() {
    let first = machine(&[]);
    let named = seated(ask(&first, create()).await);
    let words = first.owner.shown.lock().unwrap().join(" ");
    let phrase = RecoveryPhrase::parse(&words).unwrap();
    assert_eq!(phrase.keypair().public_key().to_bytes(), named);
    stands_as(&first, named).await;

    let second = machine(&[Some("legal winner"), Some(&words)]);
    assert_eq!(seated(ask(&second, restore()).await), named);
    stands_as(&second, named).await;
    let asked = second.owner.asked.lock().unwrap();
    assert!(asked[1].contains("this has 2"), "{asked:?}");
    assert_ne!(first.host.master_public_key(), second.host.master_public_key());
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_words_and_a_closed_window_make_nothing() {
    let wrong = Some("abandon abandon abandon");
    for (typed, call, says) in [
        (vec![wrong; 3], create(), "did not match"),
        (vec![None], create(), "Cancelled"),
        (vec![None], restore(), "Cancelled"),
        (vec![wrong; 3], restore(), "did not check"),
    ] {
        let machine = machine(&typed);
        let refused = ask(&machine, call).await;
        assert!(
            matches!(&refused, Err(CustodyRefusal::Refused { reason }) if reason.contains(says)),
            "{refused:?}"
        );
        assert!(!machine.host.has_profile(&ProfileId("words".into())).unwrap());
        assert_eq!(machine.host.current_profile_id(), ProfileId("owner".into()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_without_a_name_asks_for_one() {
    let unnamed = || CustodyCall::RestorePersonaFromWords {
        profile: ProfileId("words".into()),
        display_name: String::new(),
    };
    let machine = machine(&[Some(WORDS)]);
    for (name, says) in [(None, "Cancelled"), (Some("  "), "needs a name")] {
        *machine.owner.name.lock().unwrap() = name.map(String::from);
        let refused = ask(&machine, unnamed()).await;
        assert!(
            matches!(&refused, Err(CustodyRefusal::Refused { reason }) if reason.contains(says)),
            "{refused:?}"
        );
        assert!(machine.owner.asked.lock().unwrap().is_empty(), "the words come after the name");
    }
    *machine.owner.name.lock().unwrap() = Some("Studio".into());
    seated(ask(&machine, unnamed()).await);
    match ask(&machine, CustodyCall::Roster).await {
        Ok(CustodyAnswer::Roster(roster)) => {
            let kept = roster.entries.iter().find(|entry| entry.id.0 == "words").unwrap();
            assert_eq!(kept.display_name, "Studio");
        },
        other => panic!("no roster: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_window_and_a_name_in_use_are_refused() {
    let machine = machine(&[Some(WORDS)]);
    let windowless = Arc::new(Keeper::new(Arc::clone(&machine.host) as Arc<dyn ResidentCustody>));
    let refused = windowless
        .answer_custody(AppId::new("djinn"), Some(authority()), create())
        .await;
    assert!(matches!(&refused, Err(CustodyRefusal::Refused { reason }) if reason.contains("window")));
    let taken = CustodyCall::RestorePersonaFromWords {
        profile: ProfileId("owner".into()),
        display_name: "Owner".into(),
    };
    let refused = ask(&machine, taken).await;
    assert!(
        matches!(&refused, Err(CustodyRefusal::Refused { reason }) if reason.contains("taken")),
        "{refused:?}"
    );
}
