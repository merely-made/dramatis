use ed25519_dalek::{Signer, SigningKey};
use insigne::document::Role;
use insigne::document::device::DeviceDocument;
use insigne::document::directory::Directory;
use insigne::document::persona::PersonaDocument;
use insigne::persona_uuid;
use notochord::permits::{
    Access, Edit, Key, ListedMachines, MAX_PERMIT_BYTES, Permit, PermitFault, Place, Reach,
    Refused, Rules, SHARED_DATA_KEY, admit_edit, admit_reader, open_space,
};

const DAY: u64 = 86_400_000;
const JOINED: u64 = 1_798_070_400_000;
const ENDS: u64 = JOINED + 30 * DAY;
const O_PC: &str = "aaaaaaaaaaaaaaaa";
const T_PC: &str = "bbbbbbbbbbbbbbbb";

const PERSONA: u8 = 1;
const O_PC_KEY: u8 = 2;
const T_PC_KEY: u8 = 3;
const T_PC_APP: u8 = 4;
const FRIEND: u8 = 5;
const STRANGER: u8 = 6;

fn secret(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> Key {
    secret(seed).verifying_key().to_bytes()
}

/// Half of all keys cannot own data, so custody tries until one can.
fn owner_seed(from: u8) -> u8 {
    (from..)
        .find(|seed| open_space(public(*seed), Access::Read, [9; 32]).is_ok())
        .unwrap()
}

fn space() -> u8 {
    owner_seed(100)
}

fn opened(space: u8, access: Access, holder: u8) -> Permit {
    let waiting = open_space(public(space), access, public(holder)).unwrap();
    assert_eq!(waiting.signer(), &public(space));
    let signature = secret(space).sign(waiting.message()).to_bytes();
    waiting.signed(signature).unwrap()
}

fn passed(from: &Permit, signer: u8, reach: &Reach, to: u8) -> Permit {
    let waiting = from.narrow(reach, public(to)).unwrap();
    assert_eq!(waiting.signer(), &public(signer));
    let signature = secret(signer).sign(waiting.message()).to_bytes();
    waiting.signed(signature).unwrap()
}

fn place(parts: &[&str]) -> Place {
    Place::new(parts).unwrap()
}

fn month(writer: Option<u8>, place: Place) -> Reach {
    Reach {
        writer: writer.map(public),
        place,
        from_ms: JOINED,
        until_ms: Some(ENDS),
    }
}

/// Shared data, O-PC, T-PC, then Turnstone on T-PC writing as itself.
fn app_permit() -> Permit {
    let root = opened(space(), Access::Write, O_PC_KEY);
    let machine = passed(&root, O_PC_KEY, &month(None, Place::everything()), T_PC_KEY);
    let app = month(Some(T_PC_APP), place(&["turnstone"]));
    passed(&machine, T_PC_KEY, &app, T_PC_APP)
}

fn persona(tags: &[(&str, u8)]) -> PersonaDocument {
    let document = PersonaDocument::new(public(PERSONA))
        .with_purpose_key(SHARED_DATA_KEY, public(space()))
        .unwrap();
    tags.iter().fold(document, |document, (tag, key)| {
        document.with_device(tag, public(*key)).unwrap()
    })
}

fn signed_persona(document: &PersonaDocument, created: &str) -> String {
    let signed = document
        .sign(created, |hash| {
            Ok::<_, ()>(secret(PERSONA).sign(hash).to_bytes())
        })
        .unwrap();
    serde_json::to_string(&signed).unwrap()
}

fn directory() -> Directory {
    let listing = persona(&[(O_PC, O_PC_KEY), (T_PC, T_PC_KEY)]);
    let mut directory = Directory::new();
    directory
        .take_persona(&signed_persona(&listing, "2026-12-24T00:00:00Z"))
        .unwrap();
    let device = DeviceDocument::new(&listing, T_PC)
        .and_then(|device| device.with_key(Role::Author, "turnstone", public(T_PC_APP)))
        .unwrap();
    let signed = device
        .sign("2026-12-24T00:00:00Z", |hash| {
            Ok::<_, ()>(secret(T_PC_KEY).sign(hash).to_bytes())
        })
        .unwrap();
    directory
        .take_device(&serde_json::to_string(&signed).unwrap())
        .unwrap();
    directory
}

fn listed(directory: &Directory) -> ListedMachines<'_> {
    ListedMachines::new(directory, persona_uuid(&public(PERSONA)))
}

fn sent(
    permit: &Permit,
    writer: u8,
    place: &Place,
    at_ms: u64,
    now_ms: u64,
) -> Result<(), Refused> {
    let edit = Edit {
        writer: public(writer),
        place,
        at_ms,
    };
    let directory = directory();
    admit_edit(
        &edit,
        permit,
        &listed(&directory),
        Rules::OWN_MACHINES,
        now_ms,
    )
}

#[test]
fn an_edit_from_a_joined_machine_is_taken() {
    let tab = place(&["turnstone", "sessions"]);
    let at = JOINED + DAY;
    assert_eq!(sent(&app_permit(), T_PC_APP, &tab, at, at), Ok(()));
}

#[test]
fn an_edit_dated_before_the_end_but_arriving_after_it_waits_for_renewal() {
    let tab = place(&["turnstone", "sessions"]);
    let back_dated = ENDS - DAY;
    let permit = app_permit();
    assert_eq!(sent(&permit, T_PC_APP, &tab, back_dated, ENDS - 1), Ok(()));
    assert_eq!(
        sent(&permit, T_PC_APP, &tab, back_dated, ENDS),
        Err(Refused::Ended)
    );

    let longer = |writer, place| Reach {
        until_ms: Some(ENDS + 30 * DAY),
        ..month(writer, place)
    };
    let root = opened(space(), Access::Write, O_PC_KEY);
    let machine = passed(
        &root,
        O_PC_KEY,
        &longer(None, Place::everything()),
        T_PC_KEY,
    );
    let app = longer(Some(T_PC_APP), place(&["turnstone"]));
    let renewed = passed(&machine, T_PC_KEY, &app, T_PC_APP);
    assert_eq!(
        sent(&renewed, T_PC_APP, &tab, back_dated, ENDS + DAY),
        Ok(())
    );
}

#[test]
fn a_dropped_machine_is_refused_before_its_permission_ends() {
    let mut directory = directory();
    let tab = place(&["turnstone"]);
    let edit = Edit {
        writer: public(T_PC_APP),
        place: &tab,
        at_ms: JOINED + DAY,
    };
    let ask = |directory: &Directory| {
        let rules = Rules::OWN_MACHINES;
        admit_edit(
            &edit,
            &app_permit(),
            &listed(directory),
            rules,
            JOINED + 2 * DAY,
        )
    };
    assert_eq!(ask(&directory), Ok(()));

    let without = signed_persona(&persona(&[(O_PC, O_PC_KEY)]), "2026-12-25T00:00:00Z");
    directory.take_persona(&without).unwrap();
    assert_eq!(ask(&directory), Err(Refused::NotListed(1)));
}

#[test]
fn a_copied_data_key_cannot_let_a_stranger_in() {
    let tab = place(&["turnstone"]);
    let forged = opened(space(), Access::Write, STRANGER);
    let at = JOINED + DAY;
    assert_eq!(
        sent(&forged, STRANGER, &tab, at, at),
        Err(Refused::NotListed(0))
    );

    let gift = passed(
        &forged,
        STRANGER,
        &month(None, Place::everything()),
        T_PC_APP,
    );
    assert_eq!(
        sent(&gift, T_PC_APP, &tab, at, at),
        Err(Refused::NotListed(0))
    );
}

#[test]
fn every_other_refusal() {
    let permit = app_permit();
    let tab = place(&["turnstone"]);
    let at = JOINED + DAY;
    let elsewhere = place(&["turnstones"]);
    assert_eq!(
        sent(&permit, T_PC_APP, &elsewhere, at, at),
        Err(Refused::OutsidePlace)
    );
    assert_eq!(
        sent(&permit, T_PC_KEY, &tab, at, at),
        Err(Refused::NotTheHolder)
    );
    let early = JOINED - 1;
    assert_eq!(
        sent(&permit, T_PC_APP, &tab, early, at),
        Err(Refused::OutsideDates)
    );
    assert_eq!(
        sent(&permit, T_PC_APP, &tab, ENDS, at),
        Err(Refused::OutsideDates)
    );
    assert_eq!(
        sent(&permit, T_PC_APP, &tab, at, early),
        Err(Refused::NotBegun)
    );

    let root = opened(space(), Access::Write, O_PC_KEY);
    let as_o_pc = month(Some(O_PC_KEY), Place::everything());
    let wrong_writer = passed(&root, O_PC_KEY, &as_o_pc, T_PC_KEY);
    assert_eq!(
        sent(&wrong_writer, T_PC_KEY, &tab, at, at),
        Err(Refused::OtherWriter)
    );

    let reading = opened(space(), Access::Read, O_PC_KEY);
    assert_eq!(
        sent(&reading, O_PC_KEY, &tab, at, at),
        Err(Refused::WrongAccess)
    );

    let other = opened(owner_seed(space() + 1), Access::Write, O_PC_KEY);
    assert_eq!(
        sent(&other, O_PC_KEY, &tab, at, at),
        Err(Refused::OtherData)
    );

    let everything = month(None, Place::everything());
    let round = (0..5).fold(root, |permit, turn| {
        let (from, to) = match turn % 2 {
            0 => (O_PC_KEY, T_PC_KEY),
            _ => (T_PC_KEY, O_PC_KEY),
        };
        passed(&permit, from, &everything, to)
    });
    assert_eq!(
        sent(&round, T_PC_KEY, &tab, at, at),
        Err(Refused::TooManyHolders)
    );

    let edit = Edit {
        writer: public(T_PC_APP),
        place: &tab,
        at_ms: at,
    };
    let nobody = Directory::new();
    assert_eq!(
        admit_edit(&edit, &permit, &listed(&nobody), Rules::OWN_MACHINES, at),
        Err(Refused::NoSharedData)
    );
}

#[test]
fn a_machine_passes_reading_on_to_a_friend_who_cannot_pass_it_further() {
    let root = opened(space(), Access::Read, O_PC_KEY);
    let machine = passed(&root, O_PC_KEY, &month(None, Place::everything()), T_PC_KEY);
    let shared = Reach {
        until_ms: Some(JOINED + 7 * DAY),
        ..month(None, place(&["turnstone", "shared"]))
    };
    let friend = passed(&machine, T_PC_KEY, &shared, FRIEND);
    let directory = directory();
    let at = JOINED + DAY;
    let ask = |reader, permit: &Permit, rules| {
        admit_reader(public(reader), permit, &listed(&directory), rules, at)
    };
    assert_eq!(
        ask(FRIEND, &friend, Rules::AND_A_FRIEND),
        Ok(shared.clone())
    );
    assert_eq!(
        ask(FRIEND, &friend, Rules::OWN_MACHINES),
        Err(Refused::NotListed(2))
    );

    let further = passed(&friend, FRIEND, &shared, STRANGER);
    assert_eq!(
        ask(STRANGER, &further, Rules::AND_A_FRIEND),
        Err(Refused::NotListed(2))
    );
}

/// Removing a machine ends what it gave out, unless another machine gives it afresh.
#[test]
fn a_friend_can_be_kept_when_the_machine_that_shared_is_dropped() {
    let root = opened(space(), Access::Read, O_PC_KEY);
    let machine = passed(&root, O_PC_KEY, &month(None, Place::everything()), T_PC_KEY);
    let shared = month(None, place(&["turnstone", "shared"]));
    let through_t_pc = passed(&machine, T_PC_KEY, &shared, FRIEND);
    let through_o_pc = passed(&root, O_PC_KEY, &shared, FRIEND);

    let mut directory = directory();
    let without = signed_persona(&persona(&[(O_PC, O_PC_KEY)]), "2026-12-25T00:00:00Z");
    directory.take_persona(&without).unwrap();
    let ask = |permit: &Permit| {
        let machines = listed(&directory);
        admit_reader(public(FRIEND), permit, &machines, Rules::AND_A_FRIEND, JOINED + DAY)
    };
    assert_eq!(ask(&through_t_pc), Err(Refused::NotListed(1)));
    assert_eq!(ask(&through_o_pc), Ok(shared));
}

#[test]
fn a_permission_only_narrows() {
    let permit = app_permit();
    let wider = [
        month(Some(T_PC_APP), Place::everything()),
        month(None, place(&["turnstone"])),
        Reach {
            until_ms: None,
            ..month(Some(T_PC_APP), place(&["turnstone"]))
        },
    ];
    for reach in wider {
        assert_eq!(
            permit.narrow(&reach, public(FRIEND)).unwrap_err(),
            PermitFault::Wider
        );
    }
    let empty = Reach {
        until_ms: Some(JOINED),
        ..month(Some(T_PC_APP), place(&["turnstone"]))
    };
    assert_eq!(
        permit.narrow(&empty, public(FRIEND)).unwrap_err(),
        PermitFault::BadDates
    );
}

#[test]
fn a_signature_from_another_key_makes_nothing() {
    let waiting = open_space(public(space()), Access::Write, public(O_PC_KEY)).unwrap();
    let wrong = secret(STRANGER).sign(waiting.message()).to_bytes();
    assert_eq!(waiting.signed(wrong), Err(PermitFault::Invalid));

    let machine = month(None, Place::everything());
    let root = opened(space(), Access::Write, O_PC_KEY);
    let waiting = root.narrow(&machine, public(T_PC_KEY)).unwrap();
    assert_eq!(waiting.clone().signed([0; 64]), Err(PermitFault::Invalid));
    let wrong = secret(STRANGER).sign(waiting.message()).to_bytes();
    assert_eq!(waiting.signed(wrong), Err(PermitFault::Invalid));
}

#[test]
fn bytes_come_back_whole() {
    let permit = app_permit();
    let bytes = permit.to_bytes();
    assert_eq!(Permit::from_bytes(&bytes).as_ref(), Ok(&permit));
    assert_eq!(
        permit.holders().collect::<Vec<_>>(),
        [O_PC_KEY, T_PC_KEY, T_PC_APP].map(public)
    );
    assert_eq!(permit.reach(), month(Some(T_PC_APP), place(&["turnstone"])));

    let trailing = [bytes.as_slice(), &[0]].concat();
    assert_eq!(Permit::from_bytes(&trailing), Err(PermitFault::Invalid));
    assert_eq!(Permit::from_bytes(&[]), Err(PermitFault::Invalid));
    let large = vec![0; MAX_PERMIT_BYTES + 1];
    assert_eq!(Permit::from_bytes(&large), Err(PermitFault::TooLarge));
}

#[test]
fn a_shortened_permission_is_refused() {
    let bytes = app_permit().to_bytes();
    for at in 0..bytes.len() {
        assert!(Permit::from_bytes(&bytes[..at]).is_err(), "cut at {at}");
    }
}

#[test]
fn a_changed_permission_is_never_mistaken_for_the_first() {
    let permit = app_permit();
    let bytes = permit.to_bytes();
    for at in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert_ne!(
            Permit::from_bytes(&changed).as_ref(),
            Ok(&permit),
            "byte {at}"
        );
    }
}

#[test]
fn a_key_that_cannot_own_data_is_refused() {
    let communal = (100..)
        .find(|seed| public(*seed)[31] & 1 == 0)
        .map(public)
        .unwrap();
    let refused = open_space(communal, Access::Write, public(O_PC_KEY)).unwrap_err();
    assert_eq!(refused, PermitFault::NotAnOwnerKey);
}
