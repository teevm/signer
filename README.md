# signer

Signer is an ICP canister that returns a public key and a signature for one caller, one identifier, and one 32-byte digest. It does not store signing keys. The production canister is `7rqb7-fqaaa-aaaay-aafsa-cai` on subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`. That canister has no module yet. This repository does not install it.

The Candid service is `signer.did`.

## Calls

`sign` takes `scheme`, `identifier`, `digest`, and `payment`. `scheme` is `schnorr-secp256k1` or `fn-dsa-1024-v0-4-0`. `identifier` is at most 128 bytes and is stored as given. `digest` is 32 bytes. The caller is `msg_caller`. The anonymous principal `2vxsx-fae` is rejected.

`sign` with `fn-dsa-1024-v0-4-0`, and `fn_dsa_public_key`, trap with `not-ready` before payment while the hedge secret is unset. Schnorr does not wait for it.

`schnorr_public_key` takes an identifier and returns the 32-byte x-only BIP-340 key. It does not sign and it does not charge.

`fn_dsa_public_key` takes an identifier and a payment. It returns the 1793-byte FN-DSA-1024 public key and charges the same USD price as a signature, because it uses vetKD.

`prices` is a free query. Each paid method costs `25000000` microcents, which is $0.25. Mainnet `sign_with_schnorr` and `vetkd_derive_key` on `key_1` cost `26153846153` cycles, about $0.036 when 1 XDR is $1.37. $0.25 is more than six times that cost.

`derivation_origin` is a free query. It returns `https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net`.

## Keys

Schnorr derivation is three blobs: `teevm/signer/v0`, the caller principal bytes, and the identifier. The management canister signs with `bip340secp256k1`. The returned public key drops the SEC1 prefix from the 33-byte key. The signature is 64 bytes over the 32-byte digest. Verify it with k256 `verify_raw`.

FN-DSA uses vetKD context `teevm/signer/v0/fn-dsa-1024-v0-4-0`. The vetKD input is a big-endian `u32` length of the principal, the principal bytes, then the identifier. `VetKey::derive_symmetric_key` with domain `teevm/signer/v0/fn-dsa-1024-v0-4-0/seed` produces a 32-byte seed. That seed is mixed with S by `BLAKE3-KDF("teevm/signer/v0/fn-dsa-1024-v0-4-0/hedge", seed || S)`. `fn-dsa` 0.4.0 generates the key from the hedged seed. Signing seeds RustCrypto `chacha20` 0.10.2, adapted to `rand_core` 0.6, with the nonce `BLAKE3-KDF("teevm/signer/v0/signing-aux", raw_rand)`. fn-dsa then hedges that stream with `SHAKE256(hashed signing key || mu || rng seed)`. The signature uses an empty context and `HASH_ID_RAW`. Verify with `fn-dsa-vrfy` 0.4.0 the same way. The derived vetKD public key is cached after the first fetch. The transport secret and the nonce are created after that fetch and live across `vetkd_derive_key` only.

The same caller, identifier, and S always produce the same FN-DSA public key. A different caller, identifier, scheme, or S produces a different key. Two FN-DSA signatures of one digest differ, because each call draws a new `raw_rand`. The same signing key, digest, and nonce produce the same signature.

## Hedge secret

S is 32 bytes. A controller calls `provisioning_key`, which draws an ephemeral MLKEM1024-P384 key from `raw_rand` and returns the 1665-byte public key. The controller seals S to that key and calls `provision` with the 1713-byte ciphertext. `hedge_status` reports `WaitingForProvisioningKey`, then `AwaitingSecret`, then `Ready`. `Ready` includes the check value `BLAKE3-KDF("teevm/v0/hedge-check", S)`.

The ciphertext is the teeVM hedge-provision envelope. HPKE base mode, MLKEM1024-P384, HKDF-SHA256, and ChaCha20-Poly1305. The info is `teevm/v0/hedge-provision`, then a big-endian `u32` length of the canister principal bytes, then those bytes, then SHA-256 of the provisioning public key. Sealing the same S again, to a freshly drawn provisioning key, returns `Ready` and the same check value. A different S is refused. The provisioning key is dropped when `provision` succeeds.

S is written once to stable memory. A reinstall clears it and changes every FN-DSA key. An upgrade keeps stable memory, so it keeps S. A controller who installs new code can read S. `skip_pre_upgrade` skips the old module's pre-upgrade hook, so that hook cannot hide S.

Production key names are `key_1` for Schnorr and vetKD. A build can set `SCHNORR_KEY_NAME` and `VETKD_KEY_NAME`. PocketIC tests set `dfx_test_key` and `test_key_1`.

## Payment

`payment` on each paid call is one of `credits`, `cycles-ledger`, or `attached-cycles`. The canister uses that value and does not combine paths.

`credits` is the primary path. The signer calls `charge` on the USD-credit ledger named at install, for `msg_caller`, before vetKD or Schnorr. The debit records a reservation for this canister and that account. After the call, the signer calls `settle` with that reservation. Success passes `used` equal to the charge. Failure passes `used` of 0, and `settle` credits the difference back. The ledger id is an install argument and there is no method that changes it.

`cycles-ledger` is the fallback. The caller first calls `icrc2_approve` on the cycles ledger `um5iw-rqaaa-aaaaq-qaaba-cai` for the signer. The signer then calls `icrc2_transfer_from` from the caller account to its own account, and `withdraw` of the management-canister cost to itself, before vetKD or Schnorr. The transfer amount is the management cost plus one ledger fee. The user also pays the transfer fee. Both fees are the live `icrc1_fee` (100000000 cycles on the current ledger). Withdraw is per call, not batched. Install can replace the cycles ledger id for tests. Production leaves it unset and the default is `um5iw-rqaaa-aaaaq-qaaba-cai`.

`attached-cycles` is for a canister caller. The signer accepts the management-canister cost with `msg_cycles_accept` and does not call either ledger. Ingress cannot attach cycles, so an Internet Identity user cannot use this path.

The signer also refuses a paid call when its liquid cycle balance is under the floor. The floor is 1000000000000 cycles. A credit charge must leave the floor plus the management cost. Attached cycles and a cycles-ledger withdraw must leave the floor, because those paths add the management cost before it is spent.

## Internet Identity

Principals from Internet Identity depend on the derivation origin. A frontend must pass this exact value:

```text
derivationOrigin: "https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net"
```

Internet Identity treats `ic0.app`, `icp0.io`, and `icp.net` as the same host. If the frontend origin changes, the principal changes, and every key for that user changes.

The signer is that derivation origin. It serves `GET /.well-known/ii-alternative-origins` from `http_request` with status 200, `Content-Type: application/json`, and `Access-Control-Allow-Origin: *`. The body is `{"alternativeOrigins":[...]}`. The response is certified for HTTP gateway verification version 2. There is no redirect. The list is an install argument, may be empty, and no method changes it. The signer does not serve `/.well-known/ii-derivation-origin`. That file belongs on an alternative frontend, and it should contain the URL above.

Only list origins you control. Each listed origin can ask Internet Identity for delegations of the principals derived for `https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net`.

## Install later

Do not install this module until security review. `scripts/install.sh` refuses to install. `canister_ids.json` already names `7rqb7-fqaaa-aaaay-aafsa-cai`, so a later `dfx deploy --network ic` targets that canister instead of creating one. The controller is `5677n-v4qmr-2ht3n-ldxbg-jwcql-ec5kn-mg7pf-kazuh-rzzad-4ev5h-uae`. Leave that controller in place until the reviewed install.

After review, install once, with the credit ledger id and the alternative-origin list. A controller then provisions S before any FN-DSA call. Then set the freezing threshold to `315360000` seconds before any blackhole step in `SECURITY.md`. A reinstall wipes stable memory, including S, and can change the init arguments. An upgrade keeps stable memory, including S.

Build without `SCHNORR_KEY_NAME` or `VETKD_KEY_NAME` so both names stay `key_1`.

## Tests

```text
cargo test --lib
cargo test --test pocket -- --test-threads=1
```

The PocketIC test builds the canister with `dfx_test_key` and `test_key_1`.
