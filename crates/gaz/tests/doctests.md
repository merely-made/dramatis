```rust
use gaz::{ContactBook, EndpointKind, HandleKind, LocalId, PersonaScope};
use gaz::intake::{AddressIntake, EndpointClaim, HandleClaim, NewLocalContact};
let mut book = ContactBook::new(PersonaScope::new("work"));
let claims = AddressIntake {
    handle: HandleClaim { kind: HandleKind::Acct, value: "acct:alice@example.org".into() },
    handles: vec![],
    endpoints: vec![EndpointClaim { kind: EndpointKind::Http, address: "https://example.org/alice".into() }],
};
let first = book.intake_addresses(&claims, Some(NewLocalContact {
    id: LocalId::from_random([1;16]), petname: "Alice".into(),
}))?;
assert!(first.created);
assert!(!book.intake_addresses(&claims, None)?.changed());
Ok::<(), gaz::intake::IntakeError>(())
```

```rust
use gaz::{Contact, TypedKey};
use gaz::jscontact::JsContactFormat;
let format = JsContactFormat::new("example.org")?;
let contact = Contact::new("Alice", TypedKey::ed25519([1; 32]));
let backup = format.export_contact(&contact)?;
assert_eq!(format.restore_contact(&backup)?, contact);
let peer = format.import(&backup, None)?;
assert_eq!(peer.contact.petname, "Alice");
Ok::<(), gaz::jscontact::ExchangeError>(())
```

```rust
use gaz::{Anchor, Contact, ContactBook, Endpoint, EndpointKind, Handle, PersonaScope, TypedKey};

let mut book = ContactBook::new(PersonaScope::new("work"));
let alice_key = TypedKey::ed25519([1u8; 32]);

book.insert(
    Contact::new("Alice", alice_key)
        .with_handle(Handle::acct("acct:Alice@example.org"))
        .with_endpoint(Endpoint::new(EndpointKind::Misfin, "alice@example.org")),
);

book.mark_contacted(&Anchor::Key(alice_key), 1_754_000_000_000);

assert_eq!(book.recent(5)[0].petname, "Alice");
assert!(book.by_handle("alice@example.org").is_some());
assert_eq!(book.by_key(&alice_key).count(), 1);
```

```rust
use gaz::{Contact, ContactBook, PersonaScope, TypedKey, load_book, save_book};
use muniment::{JsonCodec, MemoryBackend, SlotStore};

pollster::block_on(async {
let slots = SlotStore::<_, JsonCodec>::new(MemoryBackend::new());
let scope = PersonaScope::new("work");
let mut book = ContactBook::new(scope.clone());
book.insert(Contact::new("Alice", TypedKey::ed25519([1; 32])));
save_book(&slots, &book).await.unwrap();
let loaded = load_book(&slots, &scope).await.unwrap();
assert_eq!(loaded, book);
});
```
