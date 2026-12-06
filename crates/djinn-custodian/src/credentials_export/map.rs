// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! One catalog item as one Bitwarden entry. The nearest type takes the
//! fields it has a place for; every other field of every credential lands in
//! `fields`, so nothing the catalog held is dropped.

use castellan::export::{ExportedItem, ExportedSecret};
use chatelaine::{CredentialKind, ItemState, OtpAlgorithm, OtpCodeStyle, OtpMode};
use serde_json::{Map, Value};

use super::bitwarden::{self as bw, Entry, Field};

/// A credential with its secret decoded.
struct Part<'a> {
    kind: &'a CredentialKind,
    json: Map<String, Value>,
    otp: Option<(&'a [u8], Option<u64>)>,
    raw: Option<&'a [u8]>,
}

pub(super) fn entry(exported: &ExportedItem, persona: &str, folder: Option<String>) -> Entry {
    let item = &exported.item;
    let mut parts: Vec<Part> = Vec::new();
    let mut links = Vec::new();
    for credential in &item.credentials {
        let secret = exported.secrets.iter().find(|(id, _)| *id == credential.id).map(|(_, s)| s);
        let mut part = Part { kind: &credential.kind, json: Map::new(), otp: None, raw: None };
        match secret {
            Some(ExportedSecret::Otp { secret, counter }) => part.otp = Some((secret, *counter)),
            Some(ExportedSecret::Bytes(bytes)) => match (&credential.kind, serde_json::from_slice::<Value>(bytes)) {
                (CredentialKind::Secret { .. }, _) => part.raw = Some(bytes),
                (_, Ok(Value::Object(map))) => part.json = map,
                _ => part.raw = Some(bytes),
            },
            None => {},
        }
        if let CredentialKind::ItemReference(link) = &credential.kind {
            links.push(link.item.to_string());
        }
        parts.push(part);
    }
    let has = |f: fn(&CredentialKind) -> bool| parts.iter().position(|p| f(p.kind));
    let login = has(|k| matches!(k, CredentialKind::BasicAuth { .. } | CredentialKind::GeneratedPassword));
    let card = has(|k| matches!(k, CredentialKind::CreditCard { .. }));
    let identity = has(|k| matches!(k, CredentialKind::PersonName | CredentialKind::Address));
    let otp_only = parts.iter().any(|p| p.otp.is_some()) && parts.iter().all(|p| p.otp.is_some() || matches!(p.kind, CredentialKind::ItemReference(_)));
    let mut out = Entry {
        id: item.id.to_string(),
        organization_id: None,
        folder_id: folder,
        r#type: bw::NOTE,
        reprompt: 0,
        name: item.title.clone(),
        notes: item.subtitle.clone(),
        favorite: item.favorite,
        fields: Vec::new(),
        login: None,
        secure_note: None,
        card: None,
        identity: None,
        collection_ids: None,
    };
    let primary = login.or(card).or(identity);
    match (primary, otp_only) {
        (Some(at), _) => match parts[at].kind {
            CredentialKind::CreditCard { .. } => out.card = Some(card_of(&mut parts[at])),
            CredentialKind::PersonName | CredentialKind::Address => out.identity = Some(identity_of(&mut parts[at])),
            _ => out.login = Some(login_of(&mut parts[at])),
        },
        (None, true) => {
            let account = parts.iter().find_map(|p| match p.kind {
                CredentialKind::Otp { account, .. } => Some(account.clone()),
                _ => None,
            });
            out.login = Some(bw::Login { username: account, ..Default::default() });
        },
        (None, false) => out.secure_note = Some(bw::SecureNote { r#type: 0 }),
    }
    out.r#type = match (&out.login, &out.card, &out.identity) {
        (Some(_), ..) => bw::LOGIN,
        (_, Some(_), _) => bw::CARD,
        (_, _, Some(_)) => bw::IDENTITY,
        _ => bw::NOTE,
    };
    if let Some(login) = &mut out.login {
        login.uris = item.scope.iter().flat_map(|s| s.urls.iter()).map(|uri| bw::Uri { r#match: None, uri: uri.clone() }).collect();
    } else if let Some(scope) = &item.scope {
        for url in &scope.urls {
            out.fields.push(text("url", url));
        }
    }
    let single = parts.len() == 1;
    let mut totp_taken = false;
    for part in &mut parts {
        let cxf = part.kind.cxf_type().unwrap_or("secret").to_string();
        if let Some((seed, counter)) = part.otp {
            let CredentialKind::Otp { account, issuer, algorithm, code_style, mode } = part.kind else { continue };
            let uri = otp_uri(seed, counter, account, issuer.as_deref(), *algorithm, *code_style, *mode);
            match (&mut out.login, mode) {
                (Some(login), OtpMode::Totp { .. }) if !totp_taken => {
                    login.totp = Some(uri);
                    totp_taken = true;
                },
                _ => out.fields.push(hidden(if matches!(mode, OtpMode::Hotp) { "otpauth-hotp" } else { "otpauth" }, uri)),
            }
            continue;
        }
        if let Some(raw) = part.raw {
            leftover_raw(&mut out, part.kind, raw, single, &cxf);
            continue;
        }
        if matches!(part.kind, CredentialKind::Note) {
            if let Some(content) = take(&mut part.json, "content") {
                out.notes = Some(match out.notes.take() {
                    Some(old) => format!("{old}\n\n{content}"),
                    None => content,
                });
            }
        }
        let json = std::mem::take(&mut part.json);
        flatten(&json, if single { "" } else { &cxf }, &mut out.fields);
    }
    for link in links {
        out.fields.push(text("item-reference", &link));
    }
    if !item.tags.is_empty() {
        out.fields.push(text("tags", &item.tags.join(", ")));
    }
    out.fields.push(text("castellan-persona", persona));
    if item.state == ItemState::Quarantined {
        out.fields.push(text("castellan-state", "quarantined"));
    }
    out
}

fn text(name: &str, value: &str) -> Field {
    Field { name: name.into(), value: value.into(), r#type: bw::FIELD_TEXT, linked_id: None }
}

fn hidden(name: &str, value: String) -> Field {
    Field { name: name.into(), value, r#type: bw::FIELD_HIDDEN, linked_id: None }
}

/// A CXF editable field's value, or a bare string; the key is removed.
fn take(json: &mut Map<String, Value>, key: &str) -> Option<String> {
    let value = json.remove(key)?;
    let value = match value {
        Value::Object(mut o) => o.remove("value")?,
        other => other,
    };
    match value {
        Value::String(s) if !s.is_empty() => Some(s),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn login_of(part: &mut Part) -> bw::Login {
    bw::Login { uris: Vec::new(), username: take(&mut part.json, "username"), password: take(&mut part.json, "password"), totp: None }
}

fn card_of(part: &mut Part) -> bw::Card {
    let j = &mut part.json;
    let (year, month) = take(j, "expiryDate")
        .map(|d| {
            let mut it = d.splitn(2, '-');
            let year = it.next().map(str::to_string);
            let month = it.next().map(|m| m.trim_start_matches('0').to_string());
            (year, month)
        })
        .unwrap_or((None, None));
    bw::Card {
        cardholder_name: take(j, "fullName"),
        brand: take(j, "cardType"),
        number: take(j, "number"),
        exp_month: month,
        exp_year: year,
        code: take(j, "verificationNumber"),
    }
}

fn identity_of(part: &mut Part) -> bw::Identity {
    let j = &mut part.json;
    let prefix = take(j, "surnamePrefix");
    let surname = take(j, "surname");
    bw::Identity {
        title: take(j, "title"),
        first_name: take(j, "given"),
        middle_name: take(j, "given2"),
        last_name: match (prefix, surname) {
            (Some(p), Some(s)) => Some(format!("{p} {s}")),
            (p, s) => p.or(s),
        },
        address1: take(j, "streetAddress"),
        city: take(j, "city"),
        state: take(j, "territory"),
        postal_code: take(j, "postalCode"),
        country: take(j, "country"),
        phone: take(j, "tel"),
    }
}

/// Every remaining leaf as a custom field; concealed values are hidden.
fn flatten(json: &Map<String, Value>, prefix: &str, out: &mut Vec<Field>) {
    for (key, value) in json {
        if key == "type" && prefix.is_empty() && value.is_string() {
            continue;
        }
        leaf(&join(prefix, key), key, value, out);
    }
}

fn join(prefix: &str, key: &str) -> String {
    if prefix.is_empty() { key.to_string() } else { format!("{prefix}.{key}") }
}

fn leaf(path: &str, key: &str, value: &Value, out: &mut Vec<Field>) {
    const SECRET_KEYS: [&str; 7] = ["password", "key", "number", "pin", "verificationNumber", "passphrase", "privateKey"];
    match value {
        Value::Null => {},
        Value::Object(o) => {
            let concealed = o.get("fieldType").and_then(Value::as_str) == Some("concealed-string");
            match o.get("value") {
                Some(inner) if !inner.is_object() && !inner.is_array() => {
                    let name = o.get("label").and_then(Value::as_str).filter(|l| !l.is_empty()).map_or_else(|| path.to_string(), |l| join(path.rsplit_once('.').map_or("", |p| p.0), l));
                    push(out, &name, inner, concealed);
                },
                _ => {
                    for (k, v) in o {
                        leaf(&join(path, k), k, v, out);
                    }
                },
            }
        },
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                leaf(&format!("{path}[{i}]"), key, v, out);
            }
        },
        scalar => push(out, path, scalar, SECRET_KEYS.contains(&key)),
    }
}

fn push(out: &mut Vec<Field>, name: &str, value: &Value, concealed: bool) {
    let value = match value {
        Value::String(s) => s.clone(),
        Value::Null => return,
        other => other.to_string(),
    };
    out.push(Field { name: name.into(), value, r#type: if concealed { bw::FIELD_HIDDEN } else { bw::FIELD_TEXT }, linked_id: None });
}

/// A credential whose payload is not a CXF object: a Secret Service secret,
/// or bytes that did not parse. UTF-8 goes in the notes of a note, else a
/// hidden field; anything else is base64.
fn leftover_raw(out: &mut Entry, kind: &CredentialKind, raw: &[u8], single: bool, cxf: &str) {
    if let CredentialKind::Secret { content_type, attributes } = kind {
        out.fields.push(text("content-type", content_type));
        for (k, v) in attributes {
            out.fields.push(text(&format!("attribute.{k}"), v));
        }
    }
    match std::str::from_utf8(raw) {
        Ok(s) if single && out.notes.is_none() && out.r#type == bw::NOTE => out.notes = Some(s.to_string()),
        Ok(s) => out.fields.push(hidden(&format!("{cxf}.secret"), s.to_string())),
        Err(_) => out.fields.push(hidden(&format!("{cxf}.secret-base64"), base64(raw))),
    }
}

fn base64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// RFC 4648 base32, upper case, unpadded.
pub(super) fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

fn encode(text: &str) -> String {
    text.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// The `otpauth://` URI, or `steam://SECRET` for Steam Guard (Bitwarden's
/// spelling). A counter-based item carries its next counter.
fn otp_uri(seed: &[u8], counter: Option<u64>, account: &str, issuer: Option<&str>, algorithm: OtpAlgorithm, style: OtpCodeStyle, mode: OtpMode) -> String {
    let secret = base32(seed);
    if style == OtpCodeStyle::SteamGuard {
        return format!("steam://{secret}");
    }
    let label = match issuer {
        Some(issuer) => format!("{}:{}", encode(issuer), encode(account)),
        None => encode(account),
    };
    let digits = match style {
        OtpCodeStyle::Decimal { digits } => digits,
        OtpCodeStyle::SteamGuard => 5,
    };
    let mut uri = match mode {
        OtpMode::Totp { period, .. } => format!("otpauth://totp/{label}?secret={secret}&algorithm={algorithm}&digits={digits}&period={period}"),
        OtpMode::Hotp => format!("otpauth://hotp/{label}?secret={secret}&algorithm={algorithm}&digits={digits}&counter={}", counter.unwrap_or(0)),
    };
    if let Some(issuer) = issuer {
        uri.push_str(&format!("&issuer={}", encode(issuer)));
    }
    uri
}
