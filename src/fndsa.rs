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
use rand_chacha::{
    rand_core::{CryptoRng, RngCore, SeedableRng},
    ChaCha20Rng,
};
use serde_bytes::ByteBuf;
use zeroize::{Zeroize, Zeroizing};

use crate::derive::{FnDsaDerivation, SEED_DOMAIN};
use crate::{Digest, SignError, SignResult, VETKD_KEY_NAME};

const PUBLIC_KEY_LEN: usize = 1793;
const SIGNATURE_LEN: usize = 1280;

struct WipedChaCha(ChaCha20Rng);

impl WipedChaCha {
    fn from_seed(seed: [u8; 32]) -> Self {
        Self(ChaCha20Rng::from_seed(seed))
    }
}

impl Drop for WipedChaCha {
    fn drop(&mut self) {
        let len = mem::size_of_val(&self.0);
        // SAFETY: ChaCha20Rng in rand_chacha 0.3 is a BlockRng of plain words. It owns no
        // allocation, so writing zeros through this byte slice does not free a pointer.
        unsafe {
            let bytes =
                std::slice::from_raw_parts_mut(std::ptr::from_mut(&mut self.0).cast::<u8>(), len);
            bytes.zeroize();
        }
    }
}

impl RngCore for WipedChaCha {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_chacha::rand_core::Error> {
        self.0.try_fill_bytes(dest)
    }
}

impl CryptoRng for WipedChaCha {}

struct Opened {
    public_key: Vec<u8>,
    secret_key: Zeroizing<Vec<u8>>,
    rng: WipedChaCha,
}

impl Opened {
    fn sign_digest(&mut self, digest: &[u8]) -> Result<Vec<u8>, String> {
        let mut key =
            SigningKey1024::decode(&self.secret_key).ok_or("malformed FN-DSA signing key")?;
        let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
        key.sign(
            &mut self.rng,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            digest,
            &mut signature,
        )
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

fn opened_from_seed(seed: [u8; 32]) -> Result<Opened, String> {
    let mut seed = Zeroizing::new(seed);
    let mut rng = WipedChaCha::from_seed(*seed);
    seed.zeroize();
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
        rng,
    })
}

fn opened_from_vetkey(vetkey: VetKey) -> Result<Opened, String> {
    let material = Zeroizing::new(vetkey.derive_symmetric_key(SEED_DOMAIN, 32));
    drop(vetkey);
    let seed: [u8; 32] = material
        .as_slice()
        .try_into()
        .map_err(|_| "seed length".to_string())?;
    opened_from_seed(seed)
}

fn key_id() -> VetKDKeyId {
    VetKDKeyId {
        curve: VetKDCurve::Bls12_381_G2,
        name: VETKD_KEY_NAME.to_string(),
    }
}

async fn open(derived: FnDsaDerivation) -> Result<Opened, SignError> {
    let rand = raw_rand()
        .await
        .map_err(|err| SignError::Call(err.to_string()))?;
    let id = key_id();
    let derived_public = vetkd_public_key(&VetKDPublicKeyArgs {
        canister_id: None,
        context: derived.context.to_vec(),
        key_id: id.clone(),
    })
    .await
    .map_err(|err| SignError::Call(err.to_string()))?;
    let transport = TransportSecretKey::from_seed(rand).map_err(SignError::Call)?;
    let encrypted = vetkd_derive_key(&VetKDDeriveKeyArgs {
        input: derived.input.clone(),
        context: derived.context.to_vec(),
        transport_public_key: transport.public_key(),
        key_id: id,
    })
    .await
    .map_err(|err| SignError::Call(err.to_string()))?;
    decrypt_and_open(
        transport,
        &derived_public.public_key,
        &encrypted.encrypted_key,
        &derived.input,
    )
    .map_err(SignError::Call)
}

fn decrypt_and_open(
    transport: TransportSecretKey,
    derived_public_key: &[u8],
    encrypted_key: &[u8],
    input: &[u8],
) -> Result<Opened, String> {
    let derived_public_key =
        DerivedPublicKey::deserialize(derived_public_key).map_err(|err| format!("{err:?}"))?;
    let encrypted = EncryptedVetKey::deserialize(encrypted_key)?;
    let vetkey = encrypted.decrypt_and_verify(&transport, &derived_public_key, input)?;
    drop(transport);
    opened_from_vetkey(vetkey)
}

pub async fn public_key(derived: FnDsaDerivation) -> Result<ByteBuf, SignError> {
    let mut opened = open(derived).await?;
    let public_key = mem::take(&mut opened.public_key);
    drop(opened);
    Ok(ByteBuf::from(public_key))
}

pub async fn sign(derived: FnDsaDerivation, digest: &Digest) -> Result<SignResult, SignError> {
    let mut opened = open(derived).await?;
    let signature = opened.sign_digest(digest.as_bytes());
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

    #[test]
    fn seed_signs_under_empty_context_and_is_deterministic() {
        let digest = [0x42; 32];
        let (public_key, signature) = sign_seed([0x11; 32], &digest);
        let again = sign_seed([0x11; 32], &digest);
        assert_eq!(public_key, again.0);
        assert_eq!(signature, again.1);
        assert_eq!(public_key.len(), PUBLIC_KEY_LEN);
        assert_eq!(signature.len(), SIGNATURE_LEN);

        let other_seed = sign_seed([0x12; 32], &digest);
        assert_ne!(public_key, other_seed.0);
        let other_digest = sign_seed([0x11; 32], &[0x43; 32]);
        assert_eq!(public_key, other_digest.0);
        assert_ne!(signature, other_digest.1);

        let key = VrfyKey1024::decode(&public_key).expect("verifying key");
        assert!(key.verify(&signature, &VRFY_DOMAIN_NONE, &VRFY_HASH_ID_RAW, &digest));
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

    fn sign_seed(seed: [u8; 32], digest: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let mut opened = opened_from_seed(seed).unwrap();
        let signature = opened.sign_digest(digest).unwrap();
        let public_key = mem::take(&mut opened.public_key);
        drop(opened);
        (public_key, signature)
    }
}
