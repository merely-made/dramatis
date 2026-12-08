// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A persona's signed public documents (persona document plan, phase Pub):
//! the persona document and each device's, as the JSON text that was signed.
//! Nothing here is secret, and nothing here checks a proof; readers do.
//!
//! ```text
//! personas/<persona_id>/documents/
//! ├── persona.json
//! └── device-<tag>.json
//! ```

use std::path::{Path, PathBuf};
use std::{fs, io};

use personae::PersonaId;

use super::io::save_bytes_atomic;
use crate::PERSONAS_DIR;

/// Directory under `personas/<id>/` holding the signed documents.
pub const PERSONA_DOCUMENTS_DIR: &str = "documents";
/// The persona document's filename.
pub const PERSONA_DOCUMENT_FILENAME: &str = "persona.json";

fn documents_dir(data_root: &Path, persona: PersonaId) -> PathBuf {
    data_root
        .join(PERSONAS_DIR)
        .join(persona.as_uuid().to_string())
        .join(PERSONA_DOCUMENTS_DIR)
}

/// `<data_root>/personas/<persona_id>/documents/persona.json`
pub fn persona_document_path(data_root: &Path, persona: PersonaId) -> PathBuf {
    documents_dir(data_root, persona).join(PERSONA_DOCUMENT_FILENAME)
}

/// `<data_root>/personas/<persona_id>/documents/device-<tag>.json`. The tag
/// is a device's own, already checked by whoever made or verified it.
pub fn device_document_path(data_root: &Path, persona: PersonaId, tag: &str) -> PathBuf {
    documents_dir(data_root, persona).join(format!("device-{tag}.json"))
}

/// The signed document at `path`, or `None` when absent.
///
/// # Errors
///
/// Any failure to read but the file's absence.
pub fn load_document(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Every device document's text under `persona`, in file-name order.
///
/// # Errors
///
/// A directory or file that cannot be read.
pub fn list_device_documents(data_root: &Path, persona: PersonaId) -> io::Result<Vec<String>> {
    let entries = match fs::read_dir(documents_dir(data_root, persona)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let name = path.file_name().and_then(|name| name.to_str());
        if name.is_some_and(|name| name.starts_with("device-") && name.ends_with(".json")) {
            paths.push(path);
        }
    }
    paths.sort();
    paths.iter().map(fs::read_to_string).collect()
}

/// Write a signed document's text at `path` atomically.
///
/// # Errors
///
/// The write's own failure.
pub fn save_document(path: &Path, text: &str) -> io::Result<()> {
    save_bytes_atomic(path, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    #[test]
    fn a_document_round_trips_and_an_absent_one_reads_as_none() {
        let root = temp_data_root("documents");
        let persona = PersonaId::new();
        let path = device_document_path(&root, persona, "abcdefghijk23456");
        assert!(path.ends_with("documents/device-abcdefghijk23456.json"));
        assert_eq!(load_document(&path).unwrap(), None);
        assert!(list_device_documents(&root, persona).unwrap().is_empty());
        save_document(&path, "{\"id\":\"one\"}").unwrap();
        save_document(&path, "{\"id\":\"two\"}").unwrap();
        assert_eq!(
            load_document(&path).unwrap().as_deref(),
            Some("{\"id\":\"two\"}")
        );
        let persona_path = persona_document_path(&root, persona);
        assert_eq!(persona_path.parent(), path.parent());
        // The listing is the device documents alone, in name order.
        save_document(&persona_path, "{\"id\":\"persona\"}").unwrap();
        let earlier = device_document_path(&root, persona, "aaaaaaaaaaaaaaaa");
        save_document(&earlier, "{\"id\":\"zero\"}").unwrap();
        assert_eq!(
            list_device_documents(&root, persona).unwrap(),
            ["{\"id\":\"zero\"}", "{\"id\":\"two\"}"]
        );
        let _ = fs::remove_dir_all(root);
    }
}
