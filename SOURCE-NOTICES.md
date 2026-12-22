# Source notices

Each notice applies to the repository-relative paths listed below it.

## Notice 1

```text
Copyright 2026 Mark Alan Boykin
This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0. If a copy of the MPL was not distributed with this
file, You can obtain one at https://mozilla.org/MPL/2.0/.
SPDX-License-Identifier: MPL-2.0
```

- `crates/castellan-client/src/custody.rs`
- `crates/castellan-client/src/custody/codec.rs`
- `crates/castellan-client/src/custody/documents.rs`
- `crates/castellan-client/src/custody/envelope_tests.rs`
- `crates/castellan-client/src/custody/material.rs`
- `crates/castellan-client/src/custody/pairing.rs`
- `crates/castellan-client/src/custody/tests.rs`
- `crates/castellan-client/src/custody_client.rs`
- `crates/castellan-client/src/custody_client/blocking.rs`
- `crates/castellan-client/src/custody_client/connection_tests.rs`
- `crates/castellan-client/src/custody_client/documents.rs`
- `crates/castellan-client/src/custody_client/pairing.rs`
- `crates/castellan-client/src/custody_client/refresh.rs`
- `crates/castellan-client/src/custody_client/roster.rs`
- `crates/castellan-client/src/custody_client/tests.rs`
- `crates/castellan-client/src/custody_identity.rs`
- `crates/castellan-client/src/custody_identity/connection.rs`
- `crates/castellan-client/src/custody_identity/device.rs`
- `crates/castellan-client/src/custody_identity/device_tests.rs`
- `crates/castellan-client/src/custody_identity/epoch_tests.rs`
- `crates/castellan-client/src/custody_identity/payload.rs`
- `crates/castellan-client/src/custody_identity/watcher.rs`
- `crates/castellan-client/src/lib.rs`
- `crates/castellan/install-agent-windows.ps1`
- `crates/castellan/src/authority.rs`
- `crates/castellan/src/authority/credentials.rs`
- `crates/castellan/src/authority/lifecycle.rs`
- `crates/castellan/src/authority/profiles.rs`
- `crates/castellan/src/authority/tests.rs`
- `crates/castellan/src/authority/tests/records.rs`
- `crates/castellan/src/authority_lock_tests.rs`
- `crates/castellan/src/custody.rs`
- `crates/castellan/src/custody/auto_unlock_provider.rs`
- `crates/castellan/src/custody/bootstrap.rs`
- `crates/castellan/src/custody/os_kek.rs`
- `crates/castellan/src/custody/padlock.rs`
- `crates/castellan/src/custody/padlock/reader.rs`
- `crates/castellan/src/custody/padlock/slot.rs`
- `crates/castellan/src/custody/padlock/tests_profile.rs`
- `crates/castellan/src/custody/padlock/tests_published.rs`
- `crates/castellan/src/custody/passphrase_root.rs`
- `crates/castellan/src/custody/passphrase_storage.rs`
- `crates/castellan/src/custody/passphrase_storage/tests.rs`
- `crates/castellan/src/custody/profile_wire.rs`
- `crates/castellan/src/custody/roster.rs`
- `crates/castellan/src/custody/sealed_profile_storage.rs`
- `crates/castellan/src/custody/sealed_provider.rs`
- `crates/castellan/src/custody/ssh_face.rs`
- `crates/castellan/src/custody/ssh_krl.rs`
- `crates/castellan/src/custody/ssh_mint.rs`
- `crates/castellan/src/custody/startup_unlock.rs`
- `crates/castellan/src/custody/unlock.rs`
- `crates/castellan/src/custody/vault.rs`
- `crates/castellan/src/custody/vault/adapters.rs`
- `crates/castellan/src/custody/vault/enrolled_profile_tests.rs`
- `crates/castellan/src/custody/vault/lock_tests.rs`
- `crates/castellan/src/custody/vault/memory.rs`
- `crates/castellan/src/custody/vault/profile_master.rs`
- `crates/castellan/src/custody/vault/public_view_tests.rs`
- `crates/castellan/src/custody/vault/retained_public_profile.rs`
- `crates/castellan/src/custody/vault/slot_map.rs`
- `crates/castellan/src/custody/vault/tests.rs`
- `crates/castellan/src/custody/vault_commands/certs.rs`
- `crates/castellan/src/custody/vault_commands/mod.rs`
- `crates/castellan/src/custody/vault_commands/tests.rs`
- `crates/castellan/src/custody/wallet.rs`
- `crates/castellan/src/custody/wallet/at_rest.rs`
- `crates/castellan/src/custody/wallet/at_rest_tests.rs`
- `crates/castellan/src/custody/wallet/bootstrap.rs`
- `crates/castellan/src/custody/wallet/carry.rs`
- `crates/castellan/src/custody/wallet/carry_tests.rs`
- `crates/castellan/src/custody/wallet/devices.rs`
- `crates/castellan/src/custody/wallet/enroll.rs`
- `crates/castellan/src/custody/wallet/epochs.rs`
- `crates/castellan/src/custody/wallet/issue.rs`
- `crates/castellan/src/custody/wallet/masters.rs`
- `crates/castellan/src/custody/wallet/padlock_file.rs`
- `crates/castellan/src/custody/wallet/refresh.rs`
- `crates/castellan/src/custody/wallet/refresh_message.rs`
- `crates/castellan/src/custody/wallet/refresh_message_tests.rs`
- `crates/castellan/src/custody/wallet/revocation_tests.rs`
- `crates/castellan/src/custody/wallet/revoke.rs`
- `crates/castellan/src/custody/wallet/root.rs`
- `crates/castellan/src/custody/wallet/root_slots.rs`
- `crates/castellan/src/custody/wallet/root_tests.rs`
- `crates/castellan/src/custody/wallet/sealer.rs`
- `crates/castellan/src/custody/wallet/secrets.rs`
- `crates/castellan/src/custody/wallet/store_test_support.rs`
- `crates/castellan/src/custody/wallet/test_support.rs`
- `crates/castellan/src/custody/wallet/trust_tests.rs`
- `crates/castellan/src/custody/wallet/validate_tests.rs`
- `crates/castellan/src/custody/wallet/wrapping.rs`
- `crates/castellan/src/lib.rs`
- `crates/castellan/src/lock.rs`
- `crates/castellan/src/sealed_storage.rs`
- `crates/castellan/src/view.rs`
- `crates/castellan/tests/fixtures/padlock/crosscheck.py`
- `crates/castellan/tests/residue/mod.rs`
- `crates/castellan/tests/sealed_contacts.rs`
- `crates/castellan/tests/sealed_webfinger_intake.rs`
- `crates/castellan/tests/snapshot_golden.rs`
- `crates/castellan/tests/vault_residue.rs`
- `crates/custody-wire/src/client.rs`
- `crates/custody-wire/src/contract.rs`
- `crates/custody-wire/src/contract/unassociated.rs`
- `crates/custody-wire/src/face.rs`
- `crates/custody-wire/src/frame.rs`
- `crates/custody-wire/src/lib.rs`
- `crates/custody-wire/src/pairing.rs`
- `crates/custody-wire/src/peer.rs`
- `crates/custody-wire/src/place.rs`
- `crates/custody-wire/src/secret.rs`
- `crates/custody-wire/src/tests.rs`
- `crates/custody-wire/src/transport.rs`
- `crates/djinn-custodian/build-macos.sh`
- `crates/djinn-custodian/install-macos.sh`
- `crates/djinn-custodian/native.h`
- `crates/djinn-custodian/src/adoption.rs`
- `crates/djinn-custodian/src/bin/djinn-custodian.rs`
- `crates/djinn-custodian/src/client_file.rs`
- `crates/djinn-custodian/src/consent.rs`
- `crates/djinn-custodian/src/consent/polkit.rs`
- `crates/djinn-custodian/src/core.rs`
- `crates/djinn-custodian/src/core/actions.rs`
- `crates/djinn-custodian/src/core/admission.rs`
- `crates/djinn-custodian/src/core/admission/approval.rs`
- `crates/djinn-custodian/src/core/device.rs`
- `crates/djinn-custodian/src/core/exhaustion_tests.rs`
- `crates/djinn-custodian/src/core/pairing.rs`
- `crates/djinn-custodian/src/delegation.rs`
- `crates/djinn-custodian/src/driver.rs`
- `crates/djinn-custodian/src/fixture.rs`
- `crates/djinn-custodian/src/host.rs`
- `crates/djinn-custodian/src/host/device.rs`
- `crates/djinn-custodian/src/host/pairing.rs`
- `crates/djinn-custodian/src/host/publish.rs`
- `crates/djinn-custodian/src/host/refresh.rs`
- `crates/djinn-custodian/src/host/unassociated.rs`
- `crates/djinn-custodian/src/lib.rs`
- `crates/djinn-custodian/src/platform/hello.rs`
- `crates/djinn-custodian/src/platform/linux.rs`
- `crates/djinn-custodian/src/platform/macos.rs`
- `crates/djinn-custodian/src/platform/macos/consent.rs`
- `crates/djinn-custodian/src/platform/macos/envelope.rs`
- `crates/djinn-custodian/src/platform/mod.rs`
- `crates/djinn-custodian/src/platform/windows.rs`
- `crates/djinn-custodian/src/policy.rs`
- `crates/djinn-custodian/src/policy/djinn.rs`
- `crates/djinn-custodian/src/policy/platform.rs`
- `crates/djinn-custodian/src/policy/salt_rule.rs`
- `crates/djinn-custodian/src/setup.rs`
- `crates/djinn-custodian/src/synthetic.rs`
- `crates/djinn-custodian/src/synthetic/native.rs`
- `crates/djinn-custodian/src/synthetic/tests.rs`
- `crates/djinn-custodian/src/tests.rs`
- `crates/djinn-custodian/src/tests/adopt_beside_tests.rs`
- `crates/djinn-custodian/src/tests/adopt_sealed_tests.rs`
- `crates/djinn-custodian/src/tests/adopt_split_tests.rs`
- `crates/djinn-custodian/src/tests/carry_tests.rs`
- `crates/djinn-custodian/src/tests/device_key_tests.rs`
- `crates/djinn-custodian/src/tests/document_tests.rs`
- `crates/djinn-custodian/src/tests/driver_tests.rs`
- `crates/djinn-custodian/src/tests/enrol_document_tests.rs`
- `crates/djinn-custodian/src/tests/envelope_policy_tests.rs`
- `crates/djinn-custodian/src/tests/h2_tests.rs`
- `crates/djinn-custodian/src/tests/pairing_tests.rs`
- `crates/djinn-custodian/src/tests/refresh_tests.rs`
- `crates/djinn-custodian/src/tests/roster_device_tests.rs`
- `crates/djinn-custodian/src/tests/take_document_tests.rs`
- `crates/djinn-custodian/src/tests/unassociated_tests.rs`
- `crates/djinn-custodian/src/tests/wallet_tests.rs`
- `crates/djinn-custodian/src/wallet.rs`
- `crates/djinn-custodian/src/wallet/adopt.rs`
- `crates/djinn-custodian/src/wallet/adopt_sealed.rs`
- `crates/djinn-custodian/src/wallet/adopt_split.rs`
- `crates/djinn-custodian/src/wallet/device.rs`
- `crates/djinn-custodian/src/wallet/documents.rs`
- `crates/djinn-custodian/src/wallet/pairing.rs`
- `crates/djinn-custodian/src/wallet/publish.rs`
- `crates/djinn-custodian/src/wallet/refresh.rs`
- `crates/djinn-custodian/src/wallet/root_admin.rs`
- `crates/djinn-custodian/src/wallet/roster.rs`
- `crates/djinn-custodian/tests/envelope.rs`
- `crates/djinn-custodian/tests/process.rs`
- `crates/djinn-custodian/tests/protected.rs`
- `crates/dramatis-resident/src/custodian.rs`
- `crates/dramatis-resident/src/custody.rs`
- `crates/dramatis-resident/src/custody/device.rs`
- `crates/dramatis-resident/src/custody/operations.rs`
- `crates/dramatis-resident/src/custody/pairing.rs`
- `crates/dramatis-resident/src/custody/refresh.rs`
- `crates/dramatis-resident/src/custody_host.rs`
- `crates/dramatis-resident/src/custody_host/device_keys.rs`
- `crates/dramatis-resident/src/custody_host/in_process.rs`
- `crates/dramatis-resident/src/custody_host/remote.rs`
- `crates/dramatis-resident/src/custody_host/remote/devices.rs`
- `crates/dramatis-resident/src/custody_host/remote/documents.rs`
- `crates/dramatis-resident/src/custody_host/remote/pairing.rs`
- `crates/dramatis-resident/src/custody_host/remote/resident.rs`
- `crates/dramatis-resident/src/custody_host/remote/wallet_keys.rs`
- `crates/dramatis-resident/src/enrollment.rs`
- `crates/dramatis-resident/src/identity.rs`
- `crates/dramatis-resident/src/identity_ui.rs`
- `crates/dramatis-resident/src/keeper.rs`
- `crates/dramatis-resident/src/lib.rs`
- `crates/dramatis-resident/src/native.rs`
- `crates/dramatis-resident/src/profile.rs`
- `crates/dramatis-resident/src/startup_vault.rs`
- `crates/dramatis-resident/src/startup_vault/tests.rs`
- `crates/dramatis-resident/tests/compact_status.rs`
- `crates/dramatis-resident/tests/device_keys.rs`
- `crates/dramatis-resident/tests/locked_start.rs`
- `crates/dramatis-resident/tests/named_delegation.rs`
- `crates/dramatis-resident/tests/pairing.rs`
- `crates/dramatis-resident/tests/wallet_place.rs`
- `crates/dramatis-surface/src/cards.rs`
- `crates/dramatis-surface/src/intents.rs`
- `crates/dramatis-surface/src/lib.rs`
- `crates/dramatis-surface/src/state.rs`
- `crates/dramatis-surface/src/surface.rs`
- `crates/dramatis-surface/src/worker.rs`
- `crates/dramatis-surface/tests/state.rs`
- `crates/dramatis-surface/tests/surface.rs`
- `crates/dramatis/src/birth.rs`
- `crates/dramatis/src/birth_tests.rs`
- `crates/dramatis/src/intents.rs`
- `crates/dramatis/src/lib.rs`
- `crates/dramatis/src/receipts.rs`
- `crates/dramatis/src/resources.rs`
- `crates/dramatis/src/resources_tests.rs`
- `crates/dramatis/src/roster.rs`
- `crates/dramatis/src/subject.rs`
- `crates/dramatis/src/subject_tests.rs`
- `crates/dramatis/src/validation.rs`
- `crates/dramatis/src/view.rs`
- `crates/gaz/src/anchor.rs`
- `crates/gaz/src/book.rs`
- `crates/gaz/src/contact.rs`
- `crates/gaz/src/contact_tests.rs`
- `crates/gaz/src/endpoint.rs`
- `crates/gaz/src/handle.rs`
- `crates/gaz/src/intake/acct.rs`
- `crates/gaz/src/intake/apply.rs`
- `crates/gaz/src/intake/mod.rs`
- `crates/gaz/src/intake/tests.rs`
- `crates/gaz/src/jscontact/card.rs`
- `crates/gaz/src/jscontact/exchange.rs`
- `crates/gaz/src/jscontact/mod.rs`
- `crates/gaz/src/jscontact/strict_json.rs`
- `crates/gaz/src/jscontact/tests.rs`
- `crates/gaz/src/lib.rs`
- `crates/gaz/src/persistence.rs`
- `crates/gaz/src/persistence_tests.rs`
- `crates/gaz/src/proof.rs`
- `crates/gaz/src/proof_tests.rs`
- `crates/gaz/src/trust.rs`
- `crates/gazette/src/intake.rs`
- `crates/gazette/src/intake/tests.rs`
- `crates/gazette/src/lib.rs`
- `identity/crates/insigne/src/association.rs`
- `identity/crates/insigne/src/attestation.rs`
- `identity/crates/insigne/src/check.rs`
- `identity/crates/insigne/src/delegation.rs`
- `identity/crates/insigne/src/document/controlled.rs`
- `identity/crates/insigne/src/document/dated.rs`
- `identity/crates/insigne/src/document/datetime.rs`
- `identity/crates/insigne/src/document/device.rs`
- `identity/crates/insigne/src/document/did_key.rs`
- `identity/crates/insigne/src/document/directory.rs`
- `identity/crates/insigne/src/document/error.rs`
- `identity/crates/insigne/src/document/json.rs`
- `identity/crates/insigne/src/document/mod.rs`
- `identity/crates/insigne/src/document/names.rs`
- `identity/crates/insigne/src/document/persona.rs`
- `identity/crates/insigne/src/document/persona_error.rs`
- `identity/crates/insigne/src/document/suite.rs`
- `identity/crates/insigne/src/document/verify.rs`
- `identity/crates/insigne/src/encoding.rs`
- `identity/crates/insigne/src/key.rs`
- `identity/crates/insigne/src/lib.rs`
- `identity/crates/insigne/src/persona_id.rs`
- `identity/crates/insigne/tests/document_common/mod.rs`
- `identity/crates/insigne/tests/document_cross_check.rs`
- `identity/crates/insigne/tests/document_device.rs`
- `identity/crates/insigne/tests/document_directory.rs`
- `identity/crates/insigne/tests/document_persona.rs`
- `identity/crates/insigne/tests/document_refusals.rs`
- `identity/crates/insigne/tests/document_resolver.rs`
- `identity/crates/insigne/tests/document_spec_example.rs`
- `identity/crates/insigne/tests/ed25519_speccheck.rs`
- `identity/crates/insigne/tests/persona_common/mod.rs`
- `identity/crates/insigne/tests/pre_move_personae.rs`
- `identity/crates/notochord/src/authority.rs`
- `identity/crates/notochord/src/chain.rs`
- `identity/crates/notochord/src/facts.rs`
- `identity/crates/notochord/src/handshake.rs`
- `identity/crates/notochord/src/handshake/transcript.rs`
- `identity/crates/notochord/src/io.rs`
- `identity/crates/notochord/src/lib.rs`
- `identity/crates/notochord/src/owner.rs`
- `identity/crates/notochord/src/policy.rs`
- `identity/crates/notochord/src/secure.rs`
- `identity/crates/notochord/src/types.rs`
- `identity/crates/notochord/tests/handshake.rs`
- `identity/crates/notochord/tests/matrix.rs`
- `identity/crates/notochord/tests/over_transport.rs`
- `identity/crates/notochord/tests/secure_channel.rs`
- `identity/crates/notochord/tests/secure_channel/principals.rs`
- `identity/crates/personae/src/carry/grant/mod.rs`
- `identity/crates/personae/src/carry/grant/revoke.rs`
- `identity/crates/personae/src/carry/mod.rs`
- `identity/crates/personae/src/carry/refs.rs`
- `identity/crates/personae/src/carry/scope.rs`
- `identity/crates/personae/src/carry/tests.rs`
- `identity/crates/personae/src/delegation.rs`
- `identity/crates/personae/src/device.rs`
- `identity/crates/personae/src/device_in_memory.rs`
- `identity/crates/personae/src/enroll.rs`
- `identity/crates/personae/src/error.rs`
- `identity/crates/personae/src/keypair.rs`
- `identity/crates/personae/src/lib.rs`
- `identity/crates/personae/src/provider.rs`
- `identity/crates/personae/src/retained.rs`
- `identity/crates/personae/src/reticulum.rs`
- `identity/crates/personae/src/seal.rs`
- `identity/crates/personae/src/sealed_record_storage.rs`
- `identity/crates/personae/src/sealed_record_storage/filesystem.rs`
- `identity/crates/personae/src/sealed_record_storage/freshness.rs`
- `identity/crates/personae/src/sealed_record_storage_tests.rs`
- `identity/crates/personae/src/ssh_ca.rs`
- `identity/crates/personae/src/ssh_ca/tests.rs`
- `identity/crates/personae/src/ssh_face.rs`
- `identity/crates/personae/src/ssh_krl.rs`
- `identity/crates/personae/src/startup_unlock.rs`
- `identity/crates/personae/src/unassociated.rs`
- `identity/crates/personae/src/vault.rs`
- `identity/crates/personae/src/zeroizing_json.rs`
- `identity/crates/personae/tests/ssh_ca_live.rs`
- `crates/sporran/src/codicil_seal.rs`
- `crates/sporran/src/device_settings_store.rs`
- `crates/sporran/src/lib.rs`
- `crates/sporran/src/notochord_policy_store.rs`
- `crates/sporran/src/station_grant/error.rs`
- `crates/sporran/src/station_grant/mod.rs`
- `crates/sporran/src/station_grant/tests.rs`
- `crates/sporran/src/wallet_grant/certificate.rs`
- `crates/sporran/src/wallet_grant/certificate/tests.rs`
- `crates/sporran/src/wallet_grant/enroll.rs`
- `crates/sporran/src/wallet_grant/epochs.rs`
- `crates/sporran/src/wallet_grant/errors.rs`
- `crates/sporran/src/wallet_grant/mod.rs`
- `crates/sporran/src/wallet_grant/old_grant.rs`
- `crates/sporran/src/wallet_grant/pairing.rs`
- `crates/sporran/src/wallet_grant/pairing/tests.rs`
- `crates/sporran/src/wallet_grant/records.rs`
- `crates/sporran/src/wallet_grant/refresh.rs`
- `crates/sporran/src/wallet_grant/revocation.rs`
- `crates/sporran/src/wallet_grant/test_support.rs`
- `crates/sporran/src/wallet_grant/trust.rs`
- `crates/sporran/src/wallet_grant/types.rs`
- `crates/sporran/src/wallet_grant/validate.rs`
- `crates/sporran/src/wallet_sealed_backend.rs`
- `crates/sporran/src/wallet_sealed_backend_tests.rs`
- `crates/sporran/src/wallet_store/devices.rs`
- `crates/sporran/src/wallet_store/documents.rs`
- `crates/sporran/src/wallet_store/io.rs`
- `crates/sporran/src/wallet_store/manifests.rs`
- `crates/sporran/src/wallet_store/mod.rs`
- `crates/sporran/src/wallet_store/paths.rs`
- `crates/sporran/src/wallet_store/test_support.rs`
- `testing/macos-castellan-custodian-h1/Fixture.swift`
- `testing/macos-castellan-custodian-h1/Injection.c`
- `testing/macos-castellan-custodian-h1/InjectionControl.c`
- `testing/macos-castellan-custodian-h1/bootstrap_receiver.py`
- `testing/macos-castellan-custodian-h1/install_fixture.py`
- `testing/macos-castellan-custodian-h1/run.py`
- `testing/macos-castellan-custodian-h1/test_castellan_gates.py`
- `testing/macos-castellan-custodian-h1/test_evidence_gates.py`
- `testing/macos-castellan-custodian-h1/test_receiver_setup.py`

## Notice 2

```text
Copyright 2026 Mark Alan Boykin
SPDX-License-Identifier: MPL-2.0
```

- `crates/castellan-client/src/custody_payload.rs`
- `crates/castellan/tests/profile_storage.rs`
- `crates/castellan/tests/wallet_authority.rs`
- `crates/custody-wire/examples/macos_certificate_peer.rs`
- `crates/custody-wire/examples/macos_wrong_server.rs`
- `crates/custody-wire/src/transport/windows.rs`
- `crates/djinn-custodian/src/core/consent.rs`
- `crates/djinn-custodian/src/core/lifetime.rs`
- `crates/djinn-custodian/src/policy/signed.rs`
- `crates/djinn-custodian/src/tests/lifetime_tests.rs`
- `crates/djinn-custodian/src/tests/ssh_certificate_tests.rs`
- `crates/djinn-custodian/src/tests/unlock_consent_tests.rs`
- `crates/dramatis-resident/src/custody/payload.rs`

## Notice 3

```text
SPDX-License-Identifier: MPL-2.0
```

- `crates/castellan/src/custody/atomic_secret_file.rs`
- `crates/castellan/src/custody/passphrase_change_tests.rs`
- `crates/dramatis/src/authentication.rs`

## Notice 4

```text
Copyright 2026 Mark Alan Boykin
This Source Code Form is subject to the Mozilla Public
License, v. 2.0. If a copy of the MPL was not distributed with this
file, You can obtain one at https://mozilla.org/MPL/2.0/.
SPDX-License-Identifier: MPL-2.0
```

- `testing/macos-castellan-custodian-h1/RustBridge.swift`
- `testing/macos-castellan-custodian-h1/build_rust.py`

## Notice 5

```text
Vectors copied from `cases.json` of
https://github.com/novifinancial/ed25519-speccheck (main, read
2026-12-04), Copyright the ed25519-speccheck authors, licensed under the
Apache License, Version 2.0 (https://www.apache.org/licenses/LICENSE-2.0).
```

- `identity/crates/insigne/tests/ed25519_speccheck.rs`
