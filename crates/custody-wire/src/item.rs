//! D48. Only the single-item, unmarked Knot request may span frames. The
//! writer lock covers the entire transfer. No partial operation enters the
//! custodian, and the driver never holds the core lock while reading pieces.
use crate::frame::{FrameError, decode, read_message, write_message};
use crate::{ClientMessage, EpochKeyRequest, Operation, Secret};
use dramatis::epoch::{KeyMatch, UnmarkedKind};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

pub const MAX_ITEM_BYTES: usize = 256 * 1024 * 1024;
const PIECE: usize = crate::limits::MAX_FRAME_BYTES as usize / 2;
const VAULT: &str = "mere.knot.persona-vault.root.v1";

#[derive(Serialize, Deserialize)]
enum HeaderTag {
    #[serde(rename = "unmarked-item-v1")]
    Item,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    #[serde(rename = "type")]
    tag: HeaderTag,
    id: u64,
    instance: String,
    generation: u64,
    persona: String,
    device_label: Option<String>,
    kind: UnmarkedKind,
    binding_len: u32,
    sealed_len: u32,
    digest: [u8; 32],
}

#[derive(Serialize, Deserialize)]
enum PieceTag {
    #[serde(rename = "unmarked-piece-v1")]
    Piece,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Piece {
    #[serde(rename = "type")]
    tag: PieceTag,
    id: u64,
    offset: u32,
    data: Secret,
}

fn invalid() -> FrameError {
    io::Error::new(io::ErrorKind::InvalidData, "invalid unmarked item transfer").into()
}

fn bounded(binding: usize, sealed: usize) -> Result<(), FrameError> {
    // These two fields use base64 at the app door as well. The app frame
    // additionally accounts for the rest of its actual request.
    let size = binding
        .div_ceil(3)
        .saturating_add(sealed.div_ceil(3))
        .saturating_mul(4);
    if sealed == 0 || size > MAX_ITEM_BYTES {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn send<W: Write + ?Sized>(
    writer: &mut W,
    message: &ClientMessage,
) -> Result<(), FrameError> {
    let ClientMessage::Request {
        id,
        instance,
        generation,
        operation:
            Operation::EpochKeys {
                persona,
                device_label,
                keys,
            },
    } = message
    else {
        return write_message(writer, message);
    };
    let [key] = keys.as_slice() else {
        return write_message(writer, message);
    };
    let Some(
        item @ KeyMatch::Item {
            kind,
            binding,
            sealed,
        },
    ) = &key.unmarked
    else {
        return write_message(writer, message);
    };
    if key.context != VAULT || key.device_bound || key.public_only || key.generation.is_some() {
        return Err(invalid());
    }
    bounded(binding.len(), sealed.len())?;
    if binding.len() + sealed.len() <= PIECE {
        return write_message(writer, message);
    }
    let Some(KeyMatch::Matched { digest }) = item.receipt() else {
        return Err(invalid());
    };
    let start = Start {
        tag: HeaderTag::Item,
        id: *id,
        generation: *generation,
        instance: instance.clone(),
        persona: persona.clone(),
        device_label: device_label.clone(),
        kind: *kind,
        digest,
        binding_len: binding.len() as u32,
        sealed_len: sealed.len() as u32,
    };
    write_message(writer, &start)?;
    let mut offset = 0;
    for part in binding.chunks(PIECE).chain(sealed.chunks(PIECE)) {
        write_message(
            writer,
            &Piece {
                tag: PieceTag::Piece,
                id: *id,
                offset,
                data: Secret::copy_from(part),
            },
        )?;
        offset += part.len() as u32;
    }
    Ok(())
}

impl Start {
    pub fn parse(body: &[u8]) -> Result<Self, FrameError> {
        let start: Self = decode(body)?;
        bounded(start.binding_len as usize, start.sealed_len as usize)?;
        Ok(start)
    }

    pub fn receive<R: Read + ?Sized>(self, reader: &mut R) -> Result<ClientMessage, FrameError> {
        let mut offset = 0;
        let mut field = |len: u32| -> Result<std::sync::Arc<[u8]>, FrameError> {
            let mut data = Zeroizing::new(Vec::new());
            while data.len() < len as usize {
                let part: Piece = read_message(reader)?.ok_or_else(invalid)?;
                let expected = PIECE.min(len as usize - data.len());
                if part.id != self.id
                    || part.offset != offset
                    || part.data.expose().len() != expected
                {
                    return Err(invalid());
                }
                data.try_reserve(expected).map_err(|_| invalid())?;
                data.extend_from_slice(part.data.expose());
                offset += expected as u32;
            }
            Ok(data.as_slice().into())
        };
        let item = KeyMatch::Item {
            kind: self.kind,
            binding: field(self.binding_len)?,
            sealed: field(self.sealed_len)?,
        };
        if item.receipt()
            != Some(KeyMatch::Matched {
                digest: self.digest,
            })
        {
            return Err(invalid());
        }
        Ok(ClientMessage::Request {
            id: self.id,
            instance: self.instance,
            generation: self.generation,
            operation: Operation::EpochKeys {
                persona: self.persona,
                device_label: self.device_label,
                keys: vec![EpochKeyRequest {
                    context: VAULT.into(),
                    device_bound: false,
                    public_only: false,
                    generation: None,
                    unmarked: Some(item),
                }],
            },
        })
    }
}

#[cfg(test)]
mod tests;
