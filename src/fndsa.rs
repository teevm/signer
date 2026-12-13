use std::mem;

use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator as _, KeyPairGenerator1024,
    SigningKey as _, SigningKey1024, VerifyingKey as _, VerifyingKey1024, DOMAIN_NONE,
    FN_DSA_LOGN_1024, HASH_ID_RAW,
};
use ic_cdk_management_canister::{
    raw_rand, vetkd_derive_key, vetkd_public_key, VetKDCurve, VetKDDeriveKeyArgs, VetKDKeyId,
    VetKDPublicKeyArgs,
};
use ic_vetkeys::{DerivedPublicKey, EncryptedVetKey, TransportSecretKey, VetKey};
use serde_bytes::ByteBuf;
use zeroize::Zeroizing;

use crate::chacha20::ZeroizingChaCha20;
use crate::derive::{FnDsaDerivation, SEED_DOMAIN};
use crate::{Digest, Fail, SignError, SignResult, VETKD_KEY_NAME};

const PUBLIC_KEY_LEN: usize = 1793;
const SIGNATURE_LEN: usize = 1280;
const SIGNING_AUX_DOMAIN: &str = "teevm/signer/v0/signing-aux";
const SIGNING_SEED_CONTEXT: &str = "teevm/signer/v0/fn-dsa-0.4.0/signing-seed";

/// `BLAKE3-KDF("teevm/signer/v0/signing-aux", tape)`.
fn signing_nonce(tape: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(SIGNING_AUX_DOMAIN);
    hasher.update(tape);
    *hasher.finalize().as_bytes()
}

/// `BLAKE3-KDF(SEED_DOMAIN, vetKD seed || S)`.
fn hedge_seed(seed: &[u8; 32], hedge: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(SEED_DOMAIN);
    hasher.update(seed);
    hasher.update(hedge);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// `BLAKE3-KDF("teevm/signer/v0/fn-dsa-0.4.0/signing-seed", signing key || digest || nonce || domain)`.
fn signing_rng_seed(secret_key: &[u8], message: &[u8], nonce: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(SIGNING_SEED_CONTEXT);
    hasher.update(secret_key);
    hasher.update(message);
    hasher.update(nonce);
    hasher.update(DOMAIN_NONE.0);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

struct Opened {
    public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
}

impl Opened {
    fn sign_digest(&mut self, digest: &[u8], nonce: &[u8; 32]) -> Result<Vec<u8>, String> {
        let mut key =
            SigningKey1024::decode(&self.secret_key).ok_or("malformed FN-DSA signing key")?;
        let rng_seed = signing_rng_seed(&self.secret_key, digest, nonce);
        let mut rng = ZeroizingChaCha20::from_seed(&rng_seed);
        let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
        key.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, digest, &mut signature)
            .ok_or("FN-DSA sign failed")?;
        let verifying =
            VerifyingKey1024::decode(&self.public_key).ok_or("malformed FN-DSA public key")?;
        if !verifying.verify(&signature, &DOMAIN_NONE, &HASH_ID_RAW, digest) {
            return Err("FN-DSA signature did not verify".to_string());
        }
        if signature.len() != SIGNATURE_LEN {
            return Err(format!("signature length {}", signature.len()));
        }
        Ok(signature)
    }
}

fn opened_from_hedged_seed(seed: &[u8; 32]) -> Result<Opened, String> {
    let mut rng = ZeroizingChaCha20::from_seed(seed);
    let mut secret_key = Zeroizing::new(vec![0u8; sign_key_size(FN_DSA_LOGN_1024)]);
    let mut public_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
    KeyPairGenerator1024::default().keygen(
        FN_DSA_LOGN_1024,
        &mut rng,
        &mut secret_key,
        &mut public_key,
    );
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(format!("public key length {}", public_key.len()));
    }
    Ok(Opened {
        public_key,
        secret_key,
    })
}

fn opened_from_parts(vetkey_seed: &[u8; 32], hedge: &[u8; 32]) -> Result<Opened, String> {
    let hedged = hedge_seed(vetkey_seed, hedge);
    opened_from_hedged_seed(&hedged)
}

fn opened_from_vetkey(vetkey: VetKey, hedge: &[u8; 32]) -> Result<Opened, String> {
    let material = Zeroizing::new(vetkey.derive_symmetric_key(SEED_DOMAIN, 32));
    drop(vetkey);
    let seed: [u8; 32] = material
        .as_slice()
        .try_into()
        .map_err(|_| "seed length".to_string())?;
    opened_from_parts(&seed, hedge)
}

fn key_id() -> VetKDKeyId {
    VetKDKeyId {
        curve: VetKDCurve::Bls12_381_G2,
        name: VETKD_KEY_NAME.to_string(),
    }
}

async fn open(derived: FnDsaDerivation) -> Result<(Opened, [u8; 32]), SignError> {
    let raw = Zeroizing::new(
        raw_rand()
            .await
            .map_err(|err| SignError::Call(err.to_string()))?,
    );
    let tape32: Result<[u8; 32], _> = raw.as_slice().try_into();
    let tape = Zeroizing::new(
        tape32.map_err(|_| SignError::Call(format!("raw_rand returned {} bytes", raw.len())))?,
    );
    drop(raw);
    let nonce = signing_nonce(&tape);
    let transport = TransportSecretKey::from_seed(tape.to_vec()).map_err(SignError::Call)?;
    drop(tape);
    let id = key_id();
    let derived_public = vetkd_public_key(&VetKDPublicKeyArgs {
        canister_id: None,
        context: derived.context.to_vec(),
        key_id: id.clone(),
    })
    .await
    .map_err(|err| SignError::Call(err.to_string()))?;
    let encrypted = vetkd_derive_key(&VetKDDeriveKeyArgs {
        input: derived.input.clone(),
        context: derived.context.to_vec(),
        transport_public_key: transport.public_key(),
        key_id: id,
    })
    .await
    .map_err(|err| SignError::Call(err.to_string()))?;
    let hedge = crate::hedge::load().ok_or(SignError::from(Fail::NotReady))?;
    let opened = decrypt_and_open(
        transport,
        &derived_public.public_key,
        &encrypted.encrypted_key,
        &derived.input,
        hedge.as_bytes(),
    )?;
    Ok((opened, nonce))
}

fn decrypt_and_open(
    transport: TransportSecretKey,
    derived_public_key: &[u8],
    encrypted_key: &[u8],
    input: &[u8],
    hedge: &[u8; 32],
) -> Result<Opened, SignError> {
    let derived_public_key = DerivedPublicKey::deserialize(derived_public_key)
        .map_err(|err| SignError::Call(format!("{err:?}")))?;
    let encrypted = EncryptedVetKey::deserialize(encrypted_key).map_err(SignError::Call)?;
    let vetkey = encrypted
        .decrypt_and_verify(&transport, &derived_public_key, input)
        .map_err(SignError::Call)?;
    drop(transport);
    opened_from_vetkey(vetkey, hedge).map_err(SignError::Call)
}

pub async fn public_key(derived: FnDsaDerivation) -> Result<ByteBuf, SignError> {
    let (mut opened, _nonce) = open(derived).await?;
    let public_key = mem::take(&mut opened.public_key);
    drop(opened);
    Ok(ByteBuf::from(public_key))
}

pub async fn sign(derived: FnDsaDerivation, digest: &Digest) -> Result<SignResult, SignError> {
    let (mut opened, nonce) = open(derived).await?;
    let signature = opened.sign_digest(digest.as_bytes(), &nonce);
    let public_key = mem::take(&mut opened.public_key);
    drop(opened);
    Ok(SignResult {
        public_key: ByteBuf::from(public_key),
        signature: ByteBuf::from(signature.map_err(SignError::Call)?),
    })
}

#[cfg(test)]
mod tests {
    use fn_dsa_vrfy::{
        DomainContext, VerifyingKey1024 as VrfyKey1024, DOMAIN_NONE as VRFY_DOMAIN_NONE,
        HASH_ID_RAW as VRFY_HASH_ID_RAW,
    };

    use super::*;

    const VETKEY_SEED: [u8; 32] = [0x11; 32];
    const HEDGE: [u8; 32] = [0x22; 32];
    const NONCE: [u8; 32] = [0x33; 32];

    #[test]
    fn hedged_signature_verifies_and_tracks_seed_s_message_and_nonce() {
        let digest = [0x42; 32];
        let (public_key, signature, rng) = sign_parts(&VETKEY_SEED, &HEDGE, &digest, &NONCE);
        let again = sign_parts(&VETKEY_SEED, &HEDGE, &digest, &NONCE);
        assert_eq!(public_key, again.0);
        assert_eq!(signature, again.1);
        assert_eq!(rng, again.2);
        assert_eq!(public_key.len(), PUBLIC_KEY_LEN);
        assert_eq!(signature.len(), SIGNATURE_LEN);

        let other_seed = sign_parts(&[0x12; 32], &HEDGE, &digest, &NONCE);
        assert_ne!(public_key, other_seed.0);
        let other_hedge = sign_parts(&VETKEY_SEED, &[0x23; 32], &digest, &NONCE);
        assert_ne!(public_key, other_hedge.0);
        assert_ne!(rng, other_hedge.2);
        let other_digest = sign_parts(&VETKEY_SEED, &HEDGE, &[0x43; 32], &NONCE);
        assert_eq!(public_key, other_digest.0);
        assert_ne!(signature, other_digest.1);
        assert_ne!(rng, other_digest.2);
        let other_nonce = sign_parts(&VETKEY_SEED, &HEDGE, &digest, &[0x34; 32]);
        assert_eq!(public_key, other_nonce.0);
        assert_ne!(signature, other_nonce.1);
        assert_ne!(rng, other_nonce.2);

        let key = VrfyKey1024::decode(&public_key).expect("verifying key");
        assert!(key.verify(&signature, &VRFY_DOMAIN_NONE, &VRFY_HASH_ID_RAW, &digest));
        assert!(key.verify(
            &other_digest.1,
            &VRFY_DOMAIN_NONE,
            &VRFY_HASH_ID_RAW,
            &[0x43; 32]
        ));
        assert!(!key.verify(
            &signature,
            &DomainContext(b"teevm/v0/public-keys"),
            &VRFY_HASH_ID_RAW,
            &digest
        ));
        assert!(!key.verify(
            &signature,
            &VRFY_DOMAIN_NONE,
            &VRFY_HASH_ID_RAW,
            &[0x43; 32]
        ));
    }

    #[test]
    fn signing_nonce_is_not_the_tape() {
        let tape = [0x58; 32];
        let nonce = signing_nonce(&tape);
        assert_ne!(nonce, tape);
        assert_eq!(signing_nonce(&tape), nonce);
        assert_ne!(signing_nonce(&[0x59; 32]), nonce);
    }

    fn sign_parts(
        vetkey_seed: &[u8; 32],
        hedge: &[u8; 32],
        digest: &[u8; 32],
        nonce: &[u8; 32],
    ) -> (Vec<u8>, Vec<u8>, [u8; 64]) {
        let mut opened = opened_from_parts(vetkey_seed, hedge).unwrap();
        let rng_seed = signing_rng_seed(&opened.secret_key, digest, nonce);
        let mut rng = ZeroizingChaCha20::from_seed(&rng_seed);
        let mut rng_bytes = [0u8; 64];
        rand_core::RngCore::fill_bytes(&mut rng, &mut rng_bytes);
        let signature = opened.sign_digest(digest, nonce).unwrap();
        let public_key = mem::take(&mut opened.public_key);
        drop(opened);
        (public_key, signature, rng_bytes)
    }
}
