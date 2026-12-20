use std::path::PathBuf;

use castellan::view::{
    CarryView, DeviceGrantView, DeviceView, IdentitySurfaceSnapshot,
    ProfileView, VaultLockView, VaultProtectionView, VaultView,
};

fn carry() -> CarryView {
    CarryView {
        recovery_policy: Some("two-of-three".into()),
        personas: vec!["work".into(), "home".into()],
        devices: vec![
            DeviceView {
                device_id: "device-a".into(),
                label: "ThinkPad".into(),
                mode: "full".into(),
                exposure: "trusted".into(),
                public_key_fingerprint: "SHA256:devicea".into(),
                revoked: false,
                grant_ref: Some("grant-a".into()),
            },
            DeviceView {
                device_id: "device-b".into(),
                label: "Old phone".into(),
                mode: "limited".into(),
                exposure: "exposed".into(),
                public_key_fingerprint: "SHA256:deviceb".into(),
                revoked: true,
                grant_ref: None,
            },
        ],
        grants: vec![DeviceGrantView {
            device_id: "device-a".into(),
            grant_ref: Some("grant-a".into()),
            signature_valid: Some(true),
            issued_at_ms: 1_690_000_000_000,
            expires_at_ms: Some(1_790_000_000_000),
            personas: vec!["work".into()],
            scopes: vec!["sign".into(), "sync".into()],
            attenuations: vec!["no-export".into()],
            wrapped_epoch_count: 2,
        }],
        unavailable: vec![],
    }
}

fn unlocked() -> IdentitySurfaceSnapshot {
    IdentitySurfaceSnapshot {
        vault: VaultView {
            protection: VaultProtectionView::OsProtected,
            lock: VaultLockView::Unlocked,
            profile_mismatch: None,
        },
        profiles: vec![
            ProfileView {
                id: "work".into(),
                display_name: "Work".into(),
                selected: true,
                slot_count: 3,
                master_public_fingerprint: "SHA256:masterwork".into(),
            },
            ProfileView {
                id: "home".into(),
                display_name: "Home".into(),
                selected: false,
                slot_count: 0,
                master_public_fingerprint: "SHA256:masterhome".into(),
            },
        ],
        carry: carry(),
    }
}

fn locked_kept() -> IdentitySurfaceSnapshot {
    let mut snapshot = unlocked();
    snapshot.vault = VaultView {
        protection: VaultProtectionView::Passphrase,
        lock: VaultLockView::Locked,
        profile_mismatch: None,
    };
    snapshot.carry = CarryView {
        unavailable: vec!["identity wallet manifest is absent".into()],
        ..CarryView::default()
    };
    snapshot
}

fn ephemeral() -> IdentitySurfaceSnapshot {
    IdentitySurfaceSnapshot {
        vault: VaultView {
            protection: VaultProtectionView::Ephemeral,
            lock: VaultLockView::Unlocked,
            profile_mismatch: None,
        },
        profiles: vec![],
        carry: CarryView::default(),
    }
}

fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join(name)
}

fn check(name: &str, snapshot: &IdentitySurfaceSnapshot) {
    let pretty = snapshot.to_public_json().unwrap().into_bytes();
    let compact = serde_json::to_vec(snapshot).unwrap();
    for (form, bytes) in [("pretty", pretty), ("compact", compact)] {
        let path = golden(&format!("snapshot_{name}.{form}.json"));
        if std::env::var_os("CASTELLAN_BLESS_GOLDEN").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            continue;
        }
        let pinned = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert!(
            pinned == bytes,
            "{name} ({form}) differs from {}:\n{}",
            path.display(),
            String::from_utf8_lossy(&bytes)
        );
    }
}

#[test]
fn the_unlocked_snapshot_is_byte_identical() {
    check("unlocked", &unlocked());
}

#[test]
fn the_locked_kept_snapshot_is_byte_identical() {
    check("locked_kept", &locked_kept());
}

#[test]
fn the_ephemeral_snapshot_is_byte_identical() {
    check("ephemeral", &ephemeral());
}
