```rust
use personae::{IdentityProvider, InMemoryProvider};

let provider = InMemoryProvider::random();
let _master_pubkey = provider.master_public_key();

let cabal_salt = b"my-cabal-key-32-byte-salt-here.";
let cabal_keypair = provider.derive_keypair(cabal_salt).unwrap();

let msg = b"hello, cabal";
let sig = cabal_keypair.sign(msg);
assert!(cabal_keypair.public_key().verify(msg, &sig));
```
