// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Reading input text strictly: no duplicate keys, no numbers.
//!
//! `serde_json` keeps the last of two duplicate keys, so the text is first
//! walked by a visitor that only records keys; RFC 8785 §3.1 forbids
//! duplicates. Numbers are refused on the parsed value, so JCS's number rules
//! (RFC 8785 §3.2.2.3) are never reached.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::DocumentError;

/// Parse `text` as a JSON object, refusing duplicate keys and numbers.
pub(crate) fn parse_object(text: &str) -> Result<Map<String, Value>, DocumentError> {
    let duplicate = RefCell::new(None);
    let mut reader = serde_json::Deserializer::from_str(text);
    if let Err(error) = (KeyCheck {
        duplicate: &duplicate,
    })
    .deserialize(&mut reader)
    {
        return Err(match duplicate.into_inner() {
            Some(key) => DocumentError::DuplicateKey(key),
            None => DocumentError::Json(error.to_string()),
        });
    }
    let value: Value =
        serde_json::from_str(text).map_err(|error| DocumentError::Json(error.to_string()))?;
    match value {
        Value::Object(object) => {
            refuse_numbers(&object)?;
            Ok(object)
        },
        _ => Err(DocumentError::NotAnObject),
    }
}

/// Refuse any number anywhere in `object`.
pub(crate) fn refuse_numbers(object: &Map<String, Value>) -> Result<(), DocumentError> {
    fn walk(value: &Value) -> Result<(), DocumentError> {
        match value {
            Value::Number(_) => Err(DocumentError::NumberPresent),
            Value::Array(items) => items.iter().try_for_each(walk),
            Value::Object(object) => object.values().try_for_each(walk),
            Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        }
    }
    object.values().try_for_each(walk)
}

/// Walks a JSON value, failing at the first object key seen twice.
#[derive(Clone, Copy)]
struct KeyCheck<'a> {
    duplicate: &'a RefCell<Option<String>>,
}

impl<'de> DeserializeSeed<'de> for KeyCheck<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, reader: D) -> Result<(), D::Error> {
        reader.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for KeyCheck<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        while items.next_element_seed(self)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<(), A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = entries.next_key::<String>()? {
            if seen.contains(&key) {
                *self.duplicate.borrow_mut() = Some(key);
                return Err(de::Error::custom("duplicate object key"));
            }
            seen.insert(key);
            entries.next_value_seed(self)?;
        }
        Ok(())
    }
}
