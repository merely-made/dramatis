// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The refusal for a device whose only grant predates the certificate format.
//!
//! Such a grant lives at `identity/grants/<device_id>.cbor`, beside the
//! certificate sets at `identity/grants/<device_id>/`. Nothing reads or
//! re-issues it (Graphshell long-runs D77): the device is refused by name at
//! the seams that need its certificates, and the file is left alone.

use std::path::Path;

use crate::wallet_store::device_grant_path;

use super::DeviceId;

/// The error text for a device with no grant certificates: names the old
/// grant file when one is there, so the refusal does not read as corruption.
pub fn legacy_grant_hint(data_root: &Path, device_id: DeviceId) -> String {
    let path = device_grant_path(data_root, device_id);
    if path.exists() {
        format!(
            "{} is in an old form this build does not read (a device grant from before the \
             certificate format); it is left as it is, and device {} has no grant certificates",
            path.display(),
            device_id.as_uuid()
        )
    } else {
        format!(
            "device grant certificates missing for {}",
            device_id.as_uuid()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use crate::wallet_store::save_device_grant;

    #[test]
    fn an_old_grant_file_is_named_and_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let bytes = b"pre-certificate grant bytes";
        save_device_grant(root.path(), fixture_device(), bytes).unwrap();
        let path = device_grant_path(root.path(), fixture_device());

        let hint = legacy_grant_hint(root.path(), fixture_device());
        assert!(hint.contains(&path.display().to_string()), "{hint}");
        assert!(hint.contains("old form this build does not read"), "{hint}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "the old file is left as it is");
    }

    #[test]
    fn a_device_with_no_old_file_reads_as_missing_certificates() {
        let root = tempfile::tempdir().unwrap();
        let hint = legacy_grant_hint(root.path(), fixture_device());
        assert!(hint.contains("certificates missing"), "{hint}");
    }
}
