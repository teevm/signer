//! The operator's hedge secret S.
//!
//! Wire format matches teeVM: single-shot HPKE (RFC 9180) base mode with MLKEM1024-P384,
//! HKDF-SHA256, and ChaCha20-Poly1305. `encapsulated key (1665 bytes) || ciphertext (32 bytes
//! plus a 16-byte tag)`. The `info` binds the canister and the provisioning public key.

use std::borrow::Cow;
use std::cell::RefCell;

use candid::{CandidType, Principal};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::MlKem1024P384, rand_core::CryptoRng,
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable,
};
use ic_cdk_management_canister::raw_rand;
use ic_stable_structures::memory_manager::{MemoryId, MemoryManager, VirtualMemory};
use ic_stable_structures::storable::Bound;
use ic_stable_structures::{Cell, DefaultMemoryImpl, Storable};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SECRET_LEN: usize = 32;
pub const PROVISION_PUBLIC_KEY_LEN: usize = 1665;
pub const PROVISION_CIPHERTEXT_LEN: usize = ENCAPPED_KEY_LEN + SECRET_LEN + 16;

const HEDGE_CHECK_CONTEXT: &str = "teevm/v0/hedge-check";
const PROVISION_INFO_PREFIX: &[u8] = b"teevm/v0/hedge-provision";
const HEDGE_MEMORY: MemoryId = MemoryId::new(0);
const HEDGE_UNSET: u8 = 0;
const HEDGE_PROVISIONED: u8 = 1;

type Kem = MlKem1024P384;
type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
type PublicKey = <Kem as hpke::Kem>::PublicKey;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;
type Memory = VirtualMemory<DefaultMemoryImpl>;

const ENCAPPED_KEY_LEN: usize = 1665;

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum HedgeState {
    WaitingForProvisioningKey,
    AwaitingSecret,
    Ready,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HedgeStatus {
    pub state: HedgeState,
    pub check_value: Option<ByteBuf>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum HedgeError {
    NotReady,
    Unauthorized,
    DecryptionFailed,
    InvalidArgument(String),
}

pub struct HedgeSecret(Zeroizing<[u8; SECRET_LEN]>);

impl HedgeSecret {
    pub fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
enum HedgeRecord {
    Unset,
    Provisioned([u8; SECRET_LEN]),
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct StoredHedgeRecord {
    bytes: [u8; 33],
    len: u8,
}

impl Default for StoredHedgeRecord {
    fn default() -> Self {
        Self::from_record(&HedgeRecord::Unset)
    }
}

impl StoredHedgeRecord {
    fn from_record(record: &HedgeRecord) -> Self {
        let mut bytes = [0u8; 33];
        let len = match record {
            HedgeRecord::Unset => {
                bytes[0] = HEDGE_UNSET;
                1
            }
            HedgeRecord::Provisioned(secret) => {
                bytes[0] = HEDGE_PROVISIONED;
                bytes[1..33].copy_from_slice(secret);
                33
            }
        };
        Self { bytes, len }
    }

    fn to_record(&self) -> HedgeRecord {
        match &self.bytes[..usize::from(self.len)] {
            [] | [HEDGE_UNSET] => HedgeRecord::Unset,
            [HEDGE_PROVISIONED, secret @ ..] => HedgeRecord::Provisioned(
                secret
                    .try_into()
                    .expect("a provisioned hedge record holds 32 bytes"),
            ),
            _ => panic!("stable memory holds a hedge record this canister encoded"),
        }
    }
}

impl Storable for StoredHedgeRecord {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(&self.bytes[..usize::from(self.len)])
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes[..usize::from(self.len)].to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let slice = bytes.as_ref();
        match slice {
            [] | [HEDGE_UNSET] => Self::from_record(&HedgeRecord::Unset),
            [HEDGE_PROVISIONED, secret @ ..] => {
                let secret: [u8; SECRET_LEN] = secret
                    .try_into()
                    .expect("a provisioned hedge record holds 32 bytes");
                Self::from_record(&HedgeRecord::Provisioned(secret))
            }
            _ => panic!("stable memory holds a hedge record this canister encoded"),
        }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 33,
        is_fixed_size: false,
    };
}

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    static HEDGE: RefCell<Cell<StoredHedgeRecord, Memory>> = RefCell::new(Cell::init(
        MEMORY_MANAGER.with(|memory| memory.borrow().get(HEDGE_MEMORY)),
        StoredHedgeRecord::default(),
    ));

    static PROVISIONING_KEY: RefCell<ProvisioningKeyState> =
        const { RefCell::new(ProvisioningKeyState::Missing) };
}

enum ProvisioningKeyState {
    Missing,
    Generating,
    Ready(Box<EphemeralProvisioningKey>),
}

struct GenerateGuard;

impl Drop for GenerateGuard {
    fn drop(&mut self) {
        PROVISIONING_KEY.with(|state| {
            let mut state = state.borrow_mut();
            if matches!(*state, ProvisioningKeyState::Generating) {
                *state = ProvisioningKeyState::Missing;
            }
        });
    }
}

/// `BLAKE3-KDF("teevm/v0/hedge-check", S)`.
pub fn check_value(secret: &[u8; SECRET_LEN]) -> [u8; 32] {
    blake3::derive_key(HEDGE_CHECK_CONTEXT, secret)
}

/// `b"teevm/v0/hedge-provision" || u32be(canister_id.len()) || canister_id || SHA-256(provisioning_pk)`.
pub fn provision_info(canister_id: &[u8], provisioning_pk: &[u8]) -> Vec<u8> {
    let id_len = u32::try_from(canister_id.len()).expect("a principal fits in a u32");
    let pk_digest = Sha256::digest(provisioning_pk);
    let mut info =
        Vec::with_capacity(PROVISION_INFO_PREFIX.len() + 4 + canister_id.len() + pk_digest.len());
    info.extend_from_slice(PROVISION_INFO_PREFIX);
    info.extend_from_slice(&id_len.to_be_bytes());
    info.extend_from_slice(canister_id);
    info.extend_from_slice(pk_digest.as_slice());
    info
}

pub struct EphemeralProvisioningKey {
    private_key: PrivateKey,
    public_key: Vec<u8>,
}

impl EphemeralProvisioningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let private_key =
            PrivateKey::from_bytes(seed).expect("MLKEM1024-P384 private key seed is 32 bytes");
        let public_key = Kem::sk_to_pk(&private_key).to_bytes().to_vec();
        assert_eq!(public_key.len(), PROVISION_PUBLIC_KEY_LEN);
        Self {
            private_key,
            public_key,
        }
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn open(
        &self,
        canister_id: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, HedgeError> {
        if sealed.len() != PROVISION_CIPHERTEXT_LEN {
            return Err(wrong_length(sealed.len()));
        }
        let (encapped, ciphertext) = sealed
            .split_at_checked(ENCAPPED_KEY_LEN)
            .ok_or(HedgeError::DecryptionFailed)?;
        let encapped =
            EncappedKey::from_bytes(encapped).map_err(|_| HedgeError::DecryptionFailed)?;
        let plaintext = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
                &OpModeR::Base,
                &self.private_key,
                &encapped,
                &provision_info(canister_id, &self.public_key),
                ciphertext,
                &[],
            )
            .map_err(|_| HedgeError::DecryptionFailed)?,
        );
        if plaintext.len() != SECRET_LEN {
            return Err(HedgeError::DecryptionFailed);
        }
        let mut secret = Zeroizing::new([0; SECRET_LEN]);
        secret.copy_from_slice(&plaintext);
        Ok(secret)
    }
}

pub fn seal_provision<R: CryptoRng>(
    provisioning_pk: &[u8],
    canister_id: &[u8],
    secret: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, hpke::HpkeError> {
    let public_key = PublicKey::from_bytes(provisioning_pk)?;
    let (encapped, ciphertext) =
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeS::Base,
            &public_key,
            &provision_info(canister_id, provisioning_pk),
            secret,
            &[],
            rng,
        )?;
    Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Accept {
    Store,
    Already,
}

fn accept(record: &HedgeRecord, secret: &[u8; SECRET_LEN]) -> Result<Accept, HedgeError> {
    match record {
        HedgeRecord::Unset => Ok(Accept::Store),
        HedgeRecord::Provisioned(stored) => {
            if bool::from(secret.ct_eq(stored)) {
                Ok(Accept::Already)
            } else {
                Err(HedgeError::InvalidArgument(
                    "hedge secret already set".to_string(),
                ))
            }
        }
    }
}

fn wrong_length(got: usize) -> HedgeError {
    HedgeError::InvalidArgument(format!(
        "the sealed hedge secret must be {PROVISION_CIPHERTEXT_LEN} bytes, got {got}"
    ))
}

fn ready_status(secret: &[u8; SECRET_LEN]) -> HedgeStatus {
    HedgeStatus {
        state: HedgeState::Ready,
        check_value: Some(ByteBuf::from(check_value(secret).to_vec())),
    }
}

fn current_record() -> HedgeRecord {
    HEDGE.with(|cell| cell.borrow().get().to_record())
}

fn set_hedge_secret(secret: &[u8; SECRET_LEN]) {
    let stored = StoredHedgeRecord::from_record(&HedgeRecord::Provisioned(*secret));
    HEDGE.with(|cell| {
        let mut old = cell.borrow_mut().set(stored);
        old.zeroize();
    });
}

pub fn is_ready() -> bool {
    matches!(current_record(), HedgeRecord::Provisioned(_))
}

pub fn load() -> Option<HedgeSecret> {
    match current_record() {
        HedgeRecord::Provisioned(secret) => Some(HedgeSecret(Zeroizing::new(secret))),
        HedgeRecord::Unset => None,
    }
}

fn require_controller() -> Result<(), HedgeError> {
    let caller = ic_cdk::api::msg_caller();
    if caller == Principal::anonymous() || !ic_cdk::api::is_controller(&caller) {
        Err(HedgeError::Unauthorized)
    } else {
        Ok(())
    }
}

pub async fn provisioning_key() -> Result<Vec<u8>, HedgeError> {
    require_controller()?;
    let held = PROVISIONING_KEY.with(|state| match &*state.borrow() {
        ProvisioningKeyState::Ready(key) => Some(Ok(key.public_key().to_vec())),
        ProvisioningKeyState::Generating => Some(Err(HedgeError::NotReady)),
        ProvisioningKeyState::Missing => None,
    });
    if let Some(held) = held {
        return held;
    }
    PROVISIONING_KEY.with(|state| *state.borrow_mut() = ProvisioningKeyState::Generating);
    let _guard = GenerateGuard;
    let seed = random_32().await?;
    let key = EphemeralProvisioningKey::from_seed(&seed);
    let public_key = key.public_key().to_vec();
    PROVISIONING_KEY.with(|state| *state.borrow_mut() = ProvisioningKeyState::Ready(Box::new(key)));
    Ok(public_key)
}

pub fn provision(sealed: &[u8]) -> Result<HedgeStatus, HedgeError> {
    require_controller()?;
    let canister_id = ic_cdk::api::canister_self();
    let secret = open_with_current_key(canister_id.as_slice(), sealed)?;
    let decision = accept(&current_record(), &secret)?;
    if decision == Accept::Store {
        set_hedge_secret(&secret);
    }
    PROVISIONING_KEY.with(|state| *state.borrow_mut() = ProvisioningKeyState::Missing);
    Ok(ready_status(&secret))
}

pub fn status() -> Result<HedgeStatus, HedgeError> {
    require_controller()?;
    Ok(view_status())
}

fn view_status() -> HedgeStatus {
    match current_record() {
        HedgeRecord::Provisioned(secret) => ready_status(&secret),
        HedgeRecord::Unset => {
            let drawn = PROVISIONING_KEY
                .with(|state| matches!(*state.borrow(), ProvisioningKeyState::Ready(_)));
            HedgeStatus {
                state: if drawn {
                    HedgeState::AwaitingSecret
                } else {
                    HedgeState::WaitingForProvisioningKey
                },
                check_value: None,
            }
        }
    }
}

fn open_with_current_key(
    canister_id: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<[u8; SECRET_LEN]>, HedgeError> {
    if sealed.len() != PROVISION_CIPHERTEXT_LEN {
        return Err(wrong_length(sealed.len()));
    }
    PROVISIONING_KEY.with(|state| match &*state.borrow() {
        ProvisioningKeyState::Ready(key) => key.open(canister_id, sealed),
        ProvisioningKeyState::Missing | ProvisioningKeyState::Generating => {
            Err(HedgeError::NotReady)
        }
    })
}

async fn random_32() -> Result<Zeroizing<[u8; 32]>, HedgeError> {
    let bytes = Zeroizing::new(
        raw_rand()
            .await
            .map_err(|err| HedgeError::InvalidArgument(format!("raw_rand: {err}")))?,
    );
    let array: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        HedgeError::InvalidArgument(format!("raw_rand returned {} bytes", bytes.len()))
    })?;
    Ok(Zeroizing::new(array))
}

#[cfg(test)]
mod tests {
    use rand_chacha_010::{rand_core::SeedableRng, ChaCha20Rng};
    use sha2::{Digest, Sha256};

    use super::*;

    const S: [u8; 32] = [0x11; 32];
    const CANISTER_ID: [u8; 10] = [0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x07, 0x01, 0x01];

    fn provisioning_key() -> EphemeralProvisioningKey {
        EphemeralProvisioningKey::from_seed(&[0x21; 32])
    }

    fn sealed_to(key: &EphemeralProvisioningKey, canister_id: &[u8], secret: &[u8]) -> Vec<u8> {
        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        seal_provision(key.public_key(), canister_id, secret, &mut rng).unwrap()
    }

    #[test]
    fn check_value_matches_the_pinned_vector() {
        assert_eq!(
            hex::encode(check_value(&S)),
            "9d5eafac1c55ca76d5e2bdf178d9d57be3e678c18dce73367b4a0cb326ee6d4e"
        );
        assert_ne!(check_value(&[0x12; 32]), check_value(&S));
    }

    #[test]
    fn provisioning_matches_the_pinned_vector() {
        let key = provisioning_key();
        assert_eq!(key.public_key().len(), PROVISION_PUBLIC_KEY_LEN);
        assert_eq!(
            hex::encode(Sha256::digest(key.public_key())),
            "5ca047c1fad63c251bea993c6573e03641607da598ba91e28f4ed46d92911beb"
        );
        assert_eq!(
            hex::encode(provision_info(&CANISTER_ID, key.public_key())),
            "746565766d2f76302f68656467652d70726f766973696f6e0000000a000000000200000701015ca047c1fad63c251bea993c6573e03641607da598ba91e28f4ed46d92911beb"
        );

        let sealed = sealed_to(&key, &CANISTER_ID, &S);
        assert_eq!(PROVISION_CIPHERTEXT_LEN, 1713);
        assert_eq!(sealed.len(), PROVISION_CIPHERTEXT_LEN);
        assert_eq!(
            hex::encode(&sealed[..16]),
            "eabca5f9bef13d4e8ea371179b2e41b6"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&sealed)),
            "ea1df296b7e5b689a00329c8a6312db5bcf0807a713fef2d2baa368515192923"
        );
        assert_eq!(*key.open(&CANISTER_ID, &sealed).unwrap(), S);
    }

    #[test]
    fn open_rejects_a_wrong_length_and_a_flipped_byte() {
        let key = provisioning_key();
        let sealed = sealed_to(&key, &CANISTER_ID, &S);
        assert!(matches!(
            key.open(&CANISTER_ID, &sealed[..1712]),
            Err(HedgeError::InvalidArgument(_))
        ));
        let mut tampered = sealed.clone();
        tampered[sealed.len() - 1] ^= 1;
        assert_eq!(
            key.open(&CANISTER_ID, &tampered).unwrap_err(),
            HedgeError::DecryptionFailed
        );
    }

    #[test]
    fn accept_is_write_once() {
        assert_eq!(accept(&HedgeRecord::Unset, &S).unwrap(), Accept::Store);
        let record = HedgeRecord::Provisioned(S);
        assert_eq!(accept(&record, &S).unwrap(), Accept::Already);
        assert!(matches!(
            accept(&record, &[0x12; 32]),
            Err(HedgeError::InvalidArgument(_))
        ));
    }

    #[test]
    fn encoding_roundtrips_without_printing_the_secret() {
        let stored = StoredHedgeRecord::from_record(&HedgeRecord::Unset);
        assert!(matches!(
            StoredHedgeRecord::from_bytes(Cow::Owned(stored.to_bytes().into_owned())).to_record(),
            HedgeRecord::Unset
        ));
        let stored = StoredHedgeRecord::from_record(&HedgeRecord::Provisioned(S));
        let encoded = stored.to_bytes().into_owned();
        assert_eq!(encoded[0], HEDGE_PROVISIONED);
        match StoredHedgeRecord::from_bytes(Cow::Owned(encoded)).to_record() {
            HedgeRecord::Provisioned(secret) => assert_eq!(secret, S),
            HedgeRecord::Unset => panic!("provisioned record decoded as unset"),
        }
    }
}
