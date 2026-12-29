use super::*;
use ostiary::declaration::{AppIdentity, LinuxLaunch, NamePattern, WindowsAppIdentity};

#[test]
fn migration_preserves_exact_limits_and_refusals_and_never_reimports() {
    let root = tempfile::tempdir().unwrap();
    let machine = Uuid::new_v4();
    let profile = ProfileId("local".into());
    let named = grant();
    let mut denied = grant();
    denied.app = AppId::new("denied");
    let mut unknown = grant();
    unknown.app = AppId::new("name-only");
    unknown.identity = None;
    let migrate = || {
        Approvals::migrate(
            root.path(),
            &profile,
            machine,
            &[named.clone(), denied.clone(), unknown.clone()],
            std::slice::from_ref(&denied.app),
        )
        .unwrap()
    };
    let mut moved = migrate();
    assert_eq!(moved.approved().len(), 1);
    assert_eq!(moved.get(&named.app).unwrap().grant, named);
    assert!(moved.refused(&denied.app));
    assert!(moved.get(&unknown.app).is_none() && !moved.refused(&unknown.app));
    moved.remove(&named.app);
    moved.save().unwrap();
    assert!(migrate().approved().is_empty());
}

fn grant() -> AppGrant {
    let mut grant = AppGrant::new(AppId::new("knot-editor"));
    grant.routes.push(NamePattern::exact("custody"));
    grant.identity = Some(AppIdentity {
        linux: Some(LinuxLaunch {
            executable: "/opt/knot/knot".into(),
            args: Vec::new(),
        }),
        windows: Some(WindowsAppIdentity {
            image: r"C:\Knot\knot.exe".into(),
        }),
        ..AppIdentity::default()
    });
    grant
}

#[test]
fn approvals_are_local_to_the_machine_and_profile_and_the_record_stays_empty_after_removal() {
    let root = tempfile::tempdir().unwrap();
    let machine = Uuid::new_v4();
    let profile = ProfileId("first".into());
    let read = || Approvals::read(root.path(), &profile, machine).unwrap();
    let grant = grant();
    let mut held = read();
    assert!(!held.initialized());
    held.approve(grant.clone(), Duration::UntilRemoved).unwrap();
    held.save().unwrap();
    assert_eq!(read().active(&Login::default()).next(), Some(&grant));
    assert!(
        Approvals::read(root.path(), &ProfileId("second".into()), machine)
            .unwrap()
            .approved()
            .is_empty()
    );
    assert!(
        Approvals::read(root.path(), &profile, Uuid::new_v4())
            .unwrap()
            .approved()
            .is_empty()
    );
    let mut stale = read();
    let mut fresh = read();
    fresh.remove(&grant.app);
    fresh.save().unwrap();
    stale
        .approve(grant.clone(), Duration::UntilRemoved)
        .unwrap();
    assert!(stale.save().is_err());
    assert!(read().initialized());
    assert!(read().approved().is_empty());
}

#[test]
fn a_new_login_or_a_change_to_what_is_allowed_needs_a_fresh_answer() {
    let root = tempfile::tempdir().unwrap();
    let profile = ProfileId("user".into());
    let machine = Uuid::new_v4();
    let read = || Approvals::read(root.path(), &profile, machine).unwrap();
    let grant = grant();
    let mut held = read();
    held.approve(grant.clone(), Duration::UntilRemoved).unwrap();
    held.set_duration(&grant.app, Duration::EachLogin).unwrap();
    held.save().unwrap();
    let mut login = Login::default();
    assert!(read().active(&login).next().is_none());
    login.answer(read().get(&grant.app).unwrap(), false);
    assert_eq!(login.allows(read().get(&grant.app).unwrap()), Some(false));
    assert!(read().active(&login).next().is_none());
    let mut login = Login::default();
    assert_eq!(login.allows(read().get(&grant.app).unwrap()), None);
    login.answer(read().get(&grant.app).unwrap(), true);
    assert_eq!(read().active(&login).next(), Some(&grant));
    assert!(read().active(&Login::default()).next().is_none());
    let mut changed = read();
    changed.remove(&grant.app);
    changed.approve(grant.clone(), Duration::EachLogin).unwrap();
    changed.save().unwrap();
    assert_eq!(login.allows(read().get(&grant.app).unwrap()), None);
    let mut held = read();
    held.refuse(grant.app.clone());
    held.save().unwrap();
    assert!(read().refused(&grant.app));
    assert!(read().get(&grant.app).is_none());
}

#[test]
fn a_name_or_relative_path_cannot_authorize_a_program_and_bad_records_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let machine = Uuid::new_v4();
    let profile = ProfileId("owner".into());
    let read = || Approvals::read(root.path(), &profile, machine);
    let mut held = read().unwrap();
    let mut unpinned = grant();
    unpinned.identity = None;
    assert!(held.approve(unpinned, Duration::UntilRemoved).is_err());
    let mut relative = grant();
    let pins = relative.identity.as_mut().unwrap();
    pins.linux.as_mut().unwrap().executable = "knot".into();
    pins.windows.as_mut().unwrap().image = "knot.exe".into();
    assert!(held.approve(relative, Duration::UntilRemoved).is_err());
    let path = held.path.clone();
    held.approve(grant(), Duration::UntilRemoved).unwrap();
    held.save().unwrap();
    let mut record = read().unwrap().record;
    record.approved.push(record.approved[0].clone());
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    assert!(read().is_err());
    record.approved.pop();
    record.machine = Uuid::new_v4();
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    assert!(read().is_err());
    std::fs::write(&path, b"{").unwrap();
    assert!(read().is_err());
}
