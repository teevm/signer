# Security

Signer derives keys from `msg_caller` and an identifier. It does not store signing keys, vetKD seeds, or transport secrets. It stores one 32-byte hedge secret, S, in stable memory after a controller provisions it. A deleted canister cannot be recreated with the same id, so deletion destroys every key this canister can derive. A reinstall keeps the canister id and clears S, so the FN-DSA keys change.

## Who can sign

Every update uses `msg_caller`. The request does not contain a principal to sign for. The anonymous principal is rejected before payment or key derivation. `provisioning_key`, `provision`, and `hedge_status` accept only a controller, and they reject the anonymous principal. No method changes the ledger ids, the key names, or the alternative-origin list.

## Schnorr

`schnorr-secp256k1` asks the management canister for a BIP-340 signature. The secret is a threshold key on the fiduciary subnet. The signer canister never receives that secret. The usual ICP assumption applies: fewer than one third of that subnet is corrupt.

The returned key is the 32-byte x coordinate. The signature is BIP-340 over the raw 32-byte digest. Check it with k256 `verify_raw`.

## FN-DSA

`fn-dsa-1024-v0-4-0` is not a threshold signature. vetKD returns an encrypted key. The derived vetKD public key depends only on this canister, the key name, and the fixed context, so the first call fetches it and later calls reuse that public value. No transport secret exists during that fetch. After it, `raw_rand` seeds a fresh transport key and the signing nonce `BLAKE3-KDF("teevm/signer/v0/signing-aux", raw_rand)`. Those two values live across the `vetkd_derive_key` await and are dropped in the execution that follows it. That execution decrypts the vetKD result, mixes the seed with S, generates the FN-DSA key, signs, and drops the signing secret. The FN-DSA seed and signing key do not exist across an await. While S is unset, `sign` for this scheme and `fn_dsa_public_key` trap with `not-ready` before payment.

The vetKD seed exists in the memory of every replica that executes the call, inside a `Zeroizing` buffer that is dropped before signing returns. S is stored in stable memory. A call reads it into a `Zeroizing` buffer after `vetkd_derive_key` returns and drops that buffer in the same execution. The stable-structures cell does not keep a heap copy. Those replicas are on the confidential subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`, which uses AMD SEV-SNP. The hedged FN-DSA key depends on both the vetKD seed and S. `BLAKE3-KDF("teevm/signer/v0/fn-dsa-1024-v0-4-0/hedge", vetKD seed || S)` is treated as a dual PRF. The HKDF label that takes the seed from the vetKey is the separate string `teevm/signer/v0/fn-dsa-1024-v0-4-0/seed`. The KDF output stays pseudorandom while either half is secret. That argument is heuristic. A discrete-log break on the vetKD BLS12-381 key yields the vetKD seed and does not yield the FN-DSA key while S remains secret. A leak of the hedged signing key is permanent. This does not change the FN-DSA-1024 scheme, and it does not apply to Schnorr.

The signing RNG is RustCrypto `chacha20` 0.10.2, adapted to `rand_core` 0.6, seeded with that nonce and wiped on drop. fn-dsa 0.4.0 hedges the stream internally with `SHAKE256(hashed signing key || mu || rng seed)`. The same key, digest, and nonce produce the same signature. A new `raw_rand` produces a new nonce, so a second signature of the same digest uses a different salt. Two signatures of one GPV hash point leak the secret (ePrint 2007/432).

S is sealed to an ephemeral MLKEM1024-P384 key drawn from `raw_rand`, with the teeVM hedge-provision envelope, and stored once. `provision` of the same S returns the check value `BLAKE3-KDF("teevm/v0/hedge-check", S)`. A different S is refused. The key pair that opened S is dropped. A controller chooses S and keeps the backup. An upgrade keeps stable memory, including S, whether or not the module exports an upgrade hook. A controller can install new code and read S. `skip_pre_upgrade` skips the old module's pre-upgrade hook, so that hook cannot hide S. A reinstall clears S. Trust for the hedged key is the SEV-SNP subnet, the vetKD threshold key, and the controller who provisions S. A recorded `provision` message carries ciphertext, not S. A break that also yields the random-beacon secret can recompute that ephemeral key and open a recorded ciphertext.

The signature uses fn-dsa 0.4.0, an empty context, and `HASH_ID_RAW` on the 32-byte digest. Check it with fn-dsa-vrfy 0.4.0. This is not the final FIPS 206 encoding.

## The credit ledger is only a gate

The primary payment is `charge` on the teeVM USD-credit ledger, for `msg_caller`, before vetKD or Schnorr. The debit records a reservation. The signer then calls `settle` with `reserved` equal to that debit. Success passes `used` equal to the debit. Failure passes `used` of 0, which credits the debit back. A failed `settle` leaves the reservation in place. Key derivation does not use the ledger principal, the ledger balance, or any principal supplied by the ledger. A buggy or malicious ledger can allow unpaid calls or refuse calls. It cannot move a key to another principal.

The ledger allows `charge` and `settle` from the canister named by `PUBLIC_CANISTER_ID:teevm` and from canister principals a controller has passed to `authorize_charger`. It will reject the signer until a controller authorizes `7rqb7-fqaaa-aaaay-aafsa-cai`. This repository does not change teeVM.

The `cycles-ledger` payment exists because the signer will be blackholed. If the credit ledger is upgraded so `charge` no longer matches, or it stops accepting the signer, a user can still pay through the cycles ledger. That path does not change which principal the key is derived for.

## Cycles

Paid calls are refused when the liquid balance is below 1000000000000 cycles, before a credit debit or a cycles-ledger pull. Credit payments do not refill that balance. Cycle top-ups do.

Before blackhole, set the freezing threshold to `315360000` seconds. That is about ten years of storage reserve, so the canister freezes while it still holds cycles. Top up through CycleOps. The later controller should be the blackholed CycleOps balance checker, and only that controller. Confirm its module hash before the transfer. This tree does not set the threshold, does not change the controller, and does not blackhole the canister. The controller now is `5677n-v4qmr-2ht3n-ldxbg-jwcql-ec5kn-mg7pf-kazuh-rzzad-4ev5h-uae`.

A drained canister that is then deleted loses every derived key.

## Alternative origins

Internet Identity will issue principals for `https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net` to a frontend whose origin is listed in the certified `/.well-known/ii-alternative-origins` document on that URL. The list is fixed at install. Each listed origin can obtain those delegations. List only origins Ivan controls. An empty list means no other origin can use this derivation origin.

The signer does not serve `/.well-known/ii-derivation-origin`. Frontends pass `derivationOrigin: "https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net"`.
