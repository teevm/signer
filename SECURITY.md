# Security

Signer derives keys from `msg_caller` and an identifier. It does not store signing keys, seeds, or transport secrets. A deleted canister cannot be recreated with the same id, so deletion destroys every key this canister can derive.

## Who can sign

Every update uses `msg_caller`. The request does not contain a principal to sign for. The anonymous principal is rejected before payment or key derivation. There is no controller-only method and no method that changes the ledger ids, the key names, or the alternative-origin list.

## Schnorr

`schnorr-secp256k1` asks the management canister for a BIP-340 signature. The secret is a threshold key on the fiduciary subnet. The signer canister never receives that secret. The usual ICP assumption applies: fewer than one third of that subnet is corrupt.

The returned key is the 32-byte x coordinate. The signature is BIP-340 over the raw 32-byte digest. Check it with k256 `verify_raw`.

## FN-DSA

`fn-dsa-1024-v0-4-0` is not a threshold signature. vetKD returns an encrypted key. After `vetkd_derive_key`, one synchronous stretch decrypts it, checks it against the vetKD public key, derives the seed, generates the FN-DSA key, signs, and drops the secret. `raw_rand` runs first and seeds a fresh transport key. The only await while the transport secret exists is `vetkd_derive_key`. The FN-DSA seed and signing key do not exist across an await.

The plaintext seed exists in the memory of every replica that executes the call. Those replicas are on the confidential subnet `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`, which uses AMD SEV-SNP. Secrecy is the vetKD threshold BLS key plus the TEE on every replica. The key is deterministic. A leak of the seed or the signing key is permanent.

The signature uses fn-dsa 0.4.0, an empty context, and `HASH_ID_RAW` on the 32-byte digest. Check it with fn-dsa-vrfy 0.4.0. This is not the final FIPS 206 encoding.

## The credit ledger is only a gate

The primary payment is `charge` on the teeVM USD-credit ledger, for `msg_caller`, before vetKD or Schnorr. A failed signature calls `credit_unused` for the same amount. Key derivation does not use the ledger principal, the ledger balance, or any principal supplied by the ledger. A buggy or malicious ledger can allow unpaid calls or refuse calls. It cannot move a key to another principal.

Today that ledger allows `charge` and `credit_unused` only from the principal in `PUBLIC_CANISTER_ID:teevm`. It will reject the signer until it also allows `7rqb7-fqaaa-aaaay-aafsa-cai`. This repository does not change teeVM.

The `cycles-ledger` payment exists because the signer will be blackholed. If the credit ledger is upgraded so `charge` no longer matches, or it stops accepting the signer, a user can still pay through the cycles ledger. That path does not change which principal the key is derived for.

## Cycles

Paid calls are refused when the liquid balance is below 1000000000000 cycles, before a credit debit or a cycles-ledger pull. Credit payments do not refill that balance. Cycle top-ups do.

Before blackhole, set the freezing threshold to `315360000` seconds. That is about ten years of storage reserve, so the canister freezes while it still holds cycles. Top up through CycleOps. The later controller should be the blackholed CycleOps balance checker, and only that controller. Confirm its module hash before the transfer. This tree does not set the threshold, does not change the controller, and does not blackhole the canister. The controller now is `5677n-v4qmr-2ht3n-ldxbg-jwcql-ec5kn-mg7pf-kazuh-rzzad-4ev5h-uae`.

A drained canister that is then deleted loses every derived key.

## Alternative origins

Internet Identity will issue principals for `https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net` to a frontend whose origin is listed in the certified `/.well-known/ii-alternative-origins` document on that URL. The list is fixed at install. Each listed origin can obtain those delegations. List only origins Ivan controls. An empty list means no other origin can use this derivation origin.

The signer does not serve `/.well-known/ii-derivation-origin`. Frontends pass `derivationOrigin: "https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net"`.
