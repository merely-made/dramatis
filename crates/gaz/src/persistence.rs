use core::fmt;

use muniment::{Backend, Codec, SlotStore, StoreError};

use crate::{ContactBook, PersonaScope, ScopeMismatch};

#[derive(Debug, Clone, PartialEq)]
pub enum PersistenceError {
    Store(StoreError),
    Scope(ScopeMismatch),
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Scope(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for PersistenceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Scope(error) => Some(error),
        }
    }
}

impl From<StoreError> for PersistenceError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<ScopeMismatch> for PersistenceError {
    fn from(error: ScopeMismatch) -> Self {
        Self::Scope(error)
    }
}

fn slot_key(scope: &PersonaScope) -> String {
    format!("personas/{}/contacts", scope.as_str())
}

pub async fn save_book<B: Backend, C: Codec>(
    slots: &SlotStore<B, C>,
    book: &ContactBook,
) -> Result<(), PersistenceError> {
    slots.save(&slot_key(book.scope()), book).await?;
    Ok(())
}

pub async fn load_book<B: Backend, C: Codec>(
    slots: &SlotStore<B, C>,
    expected_scope: &PersonaScope,
) -> Result<ContactBook, PersistenceError> {
    let book = slots
        .load::<ContactBook>(&slot_key(expected_scope))
        .await?
        .unwrap_or_else(|| ContactBook::new(expected_scope.clone()));
    book.verify_scope(expected_scope)?;
    Ok(book)
}

#[cfg(test)]
#[path = "persistence_tests.rs"]
mod tests;
