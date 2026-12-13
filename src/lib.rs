#[cfg(target_family = "wasm")]
use ic_dummy_getrandom_for_wasm as _;

use candid::{CandidType, Principal};
use serde::Deserialize;
use serde_bytes::ByteBuf;

pub const MAX_IDENTIFIER_LEN: usize = 128;
pub const DIGEST_LEN: usize = 32;

mod chacha20;
mod cycles;
mod derive;
mod fndsa;
mod hedge;
mod http;
mod identity;
mod install;
mod origins;
mod payment;
mod prices;
mod schnorr;
mod key_names {
    include!(concat!(env!("OUT_DIR"), "/key_names.rs"));
}

pub use hedge::{check_value, seal_provision, HedgeError, HedgeState, HedgeStatus};
pub use identity::{CANISTER_ID, CONTROLLER_ID, DERIVATION_ORIGIN, SUBNET_ID};
pub use key_names::{SCHNORR_KEY_NAME, VETKD_KEY_NAME};

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    #[serde(rename = "fn-dsa-1024-v0-4-0")]
    FnDsa1024V040,
    #[serde(rename = "schnorr-secp256k1")]
    SchnorrSecp256k1,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payment {
    #[serde(rename = "credits")]
    Credits,
    #[serde(rename = "cycles-ledger")]
    CyclesLedger,
    #[serde(rename = "attached-cycles")]
    AttachedCycles,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignArgs {
    pub scheme: Scheme,
    pub identifier: ByteBuf,
    pub digest: ByteBuf,
    pub payment: Payment,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyArgs {
    pub identifier: ByteBuf,
    pub payment: Payment,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    pub schnorr_sign: u64,
    pub fn_dsa_sign: u64,
    pub fn_dsa_public_key: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct InitArgs {
    credits_ledger: Principal,
    cycles_ledger: Option<Principal>,
    alternative_origins: Option<Vec<String>>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignResult {
    pub public_key: ByteBuf,
    pub signature: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identifier(Vec<u8>);

impl Identifier {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest([u8; DIGEST_LEN]);

impl Digest {
    pub fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignRequest {
    pub scheme: Scheme,
    pub caller: Principal,
    pub identifier: Identifier,
    pub digest: Digest,
    pub payment: Payment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    Anonymous,
    Identifier,
    Digest,
    Cycles,
    Floor,
    Signing,
    Payment,
    NotReady,
}

impl Fail {
    pub fn label(self) -> &'static str {
        match self {
            Self::Anonymous => "anonymous",
            Self::Identifier => "identifier",
            Self::Digest => "digest",
            Self::Cycles => "cycles",
            Self::Floor => "floor",
            Self::Signing => "signing",
            Self::Payment => "payment",
            Self::NotReady => "not-ready",
        }
    }

    pub fn reject(self) -> ! {
        ic_cdk::trap(self.label());
    }
}

pub enum SignError {
    Reject(Fail),
    Call(String),
}

impl From<Fail> for SignError {
    fn from(fail: Fail) -> Self {
        Self::Reject(fail)
    }
}

fn reply<T>(result: Result<T, SignError>) -> T {
    match result {
        Ok(value) => value,
        Err(SignError::Reject(fail)) => fail.reject(),
        Err(SignError::Call(message)) => ic_cdk::trap(format!("signing: {message}")),
    }
}

pub fn parse_caller(caller: Principal) -> Result<(), Fail> {
    if caller == Principal::anonymous() {
        Err(Fail::Anonymous)
    } else {
        Ok(())
    }
}

pub fn parse_identifier(bytes: &[u8]) -> Result<Identifier, Fail> {
    if bytes.len() > MAX_IDENTIFIER_LEN {
        Err(Fail::Identifier)
    } else {
        Ok(Identifier(bytes.to_vec()))
    }
}

pub fn parse_digest(bytes: &[u8]) -> Result<Digest, Fail> {
    let digest: [u8; DIGEST_LEN] = bytes.try_into().map_err(|_| Fail::Digest)?;
    Ok(Digest(digest))
}

pub fn parse_sign_args(caller: Principal, args: &SignArgs) -> Result<SignRequest, Fail> {
    parse_caller(caller)?;
    Ok(SignRequest {
        scheme: args.scheme,
        caller,
        identifier: parse_identifier(&args.identifier)?,
        digest: parse_digest(&args.digest)?,
        payment: args.payment,
    })
}

fn message_caller() -> Principal {
    ic_cdk::api::msg_caller()
}

#[ic_cdk::init]
fn init(args: InitArgs) {
    let origins = match origins::parse(args.alternative_origins.unwrap_or_default()) {
        Ok(origins) => origins,
        Err(message) => ic_cdk::trap(message),
    };
    install::set(
        args.credits_ledger,
        args.cycles_ledger
            .unwrap_or_else(install::default_cycles_ledger),
    );
    http::certify(&origins);
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct HttpRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: ByteBuf,
    certificate_version: Option<u16>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct HttpResponse {
    status_code: u16,
    headers: Vec<(String, String)>,
    body: ByteBuf,
    upgrade: Option<bool>,
}

#[ic_cdk::query]
fn http_request(request: HttpRequest) -> HttpResponse {
    let (status_code, headers, body) = http::respond(&request.method, &request.url);
    HttpResponse {
        status_code,
        headers,
        body: ByteBuf::from(body),
        upgrade: None,
    }
}

#[ic_cdk::query]
fn derivation_origin() -> String {
    identity::DERIVATION_ORIGIN.to_string()
}

#[ic_cdk::query]
fn prices() -> Prices {
    Prices {
        schnorr_sign: prices::SCHNORR_SIGN,
        fn_dsa_sign: prices::FN_DSA_SIGN,
        fn_dsa_public_key: prices::FN_DSA_PUBLIC_KEY,
    }
}

#[ic_cdk::update]
async fn sign(args: SignArgs) -> SignResult {
    let request = match parse_sign_args(message_caller(), &args) {
        Ok(request) => request,
        Err(fail) => fail.reject(),
    };
    if let Err(fail) = require_falcon_hedge(request.scheme) {
        fail.reject();
    }
    let (usd, meter) = match request.scheme {
        Scheme::SchnorrSecp256k1 => (prices::SCHNORR_SIGN, payment::Meter::Schnorr),
        Scheme::FnDsa1024V040 => (prices::FN_DSA_SIGN, payment::Meter::VetKd),
    };
    let receipt = match payment::collect(request.caller, request.payment, usd, meter).await {
        Ok(receipt) => receipt,
        Err(error) => reply(Err(error)),
    };
    let identifier = request.identifier.as_bytes();
    let result = match request.scheme {
        Scheme::SchnorrSecp256k1 => {
            let path = derive::schnorr_derivation_path(&request.caller, identifier);
            schnorr::sign(path, &request.digest).await
        }
        Scheme::FnDsa1024V040 => {
            let derived = derive::fn_dsa_derivation(&request.caller, identifier);
            fndsa::sign(derived, &request.digest).await
        }
    };
    let used = if result.is_ok() { usd } else { 0 };
    receipt.settle(used).await;
    reply(result)
}

#[ic_cdk::update]
async fn schnorr_public_key(identifier: ByteBuf) -> ByteBuf {
    let caller = message_caller();
    let identifier = match parse_caller(caller).and_then(|()| parse_identifier(&identifier)) {
        Ok(identifier) => identifier,
        Err(fail) => fail.reject(),
    };
    reply(
        schnorr::public_key(derive::schnorr_derivation_path(
            &caller,
            identifier.as_bytes(),
        ))
        .await,
    )
}

#[ic_cdk::update]
async fn fn_dsa_public_key(args: PublicKeyArgs) -> ByteBuf {
    let caller = message_caller();
    let identifier = match parse_caller(caller).and_then(|()| parse_identifier(&args.identifier)) {
        Ok(identifier) => identifier,
        Err(fail) => fail.reject(),
    };
    if !hedge::is_ready() {
        Fail::NotReady.reject();
    }
    let receipt = match payment::collect(
        caller,
        args.payment,
        prices::FN_DSA_PUBLIC_KEY,
        payment::Meter::VetKd,
    )
    .await
    {
        Ok(receipt) => receipt,
        Err(error) => reply(Err(error)),
    };
    let result = fndsa::public_key(derive::fn_dsa_derivation(&caller, identifier.as_bytes())).await;
    let used = if result.is_ok() {
        prices::FN_DSA_PUBLIC_KEY
    } else {
        0
    };
    receipt.settle(used).await;
    reply(result)
}

fn require_falcon_hedge(scheme: Scheme) -> Result<(), Fail> {
    match scheme {
        Scheme::SchnorrSecp256k1 => Ok(()),
        Scheme::FnDsa1024V040 if hedge::is_ready() => Ok(()),
        Scheme::FnDsa1024V040 => Err(Fail::NotReady),
    }
}

pub type ProvisioningKeyResult = Result<ByteBuf, HedgeError>;
pub type ProvisionResult = Result<HedgeStatus, HedgeError>;
pub type HedgeStatusResult = Result<HedgeStatus, HedgeError>;

#[ic_cdk::update]
async fn provisioning_key() -> ProvisioningKeyResult {
    hedge::provisioning_key().await.map(ByteBuf::from)
}

#[ic_cdk::update]
fn provision(sealed: ByteBuf) -> ProvisionResult {
    hedge::provision(&sealed)
}

#[ic_cdk::update]
fn hedge_status() -> HedgeStatusResult {
    hedge::status()
}

#[cfg(test)]
fn service_did() -> String {
    candid::export_service!();
    __export_service()
}

#[cfg(test)]
mod tests {
    use candid::{Decode, Encode, Principal};

    use super::*;

    fn user() -> Principal {
        Principal::from_slice(&[1, 2, 3, 4])
    }

    #[test]
    fn anonymous_is_the_empty_principal() {
        assert_eq!(Principal::anonymous().to_text(), "2vxsx-fae");
        assert_eq!(parse_caller(Principal::anonymous()), Err(Fail::Anonymous));
        assert_eq!(parse_caller(user()), Ok(()));
    }

    #[test]
    fn identifier_keeps_bytes_and_rejects_overlong_input() {
        let raw = b" AbC\0\xff";
        let identifier = parse_identifier(raw).unwrap();
        assert_eq!(identifier.as_bytes(), raw);

        let max = vec![0x61; MAX_IDENTIFIER_LEN];
        assert_eq!(parse_identifier(&max).unwrap().as_bytes(), max.as_slice());
        let over = vec![0x61; MAX_IDENTIFIER_LEN + 1];
        assert_eq!(parse_identifier(&over), Err(Fail::Identifier));
    }

    #[test]
    fn digest_is_exactly_32_bytes() {
        assert_eq!(parse_digest(&[0; 31]), Err(Fail::Digest));
        assert_eq!(parse_digest(&[0; 33]), Err(Fail::Digest));
        let digest = parse_digest(&[7; 32]).unwrap();
        assert_eq!(digest.as_bytes(), &[7; 32]);
    }

    #[test]
    fn sign_args_parse_at_the_boundary() {
        let args = SignArgs {
            scheme: Scheme::SchnorrSecp256k1,
            identifier: ByteBuf::from(b"id".to_vec()),
            digest: ByteBuf::from(vec![9; 32]),
            payment: Payment::Credits,
        };
        let request = parse_sign_args(user(), &args).unwrap();
        assert_eq!(request.scheme, Scheme::SchnorrSecp256k1);
        assert_eq!(request.caller, user());
        assert_eq!(request.identifier.as_bytes(), b"id");
        assert_eq!(request.digest.as_bytes(), &[9; 32]);
        assert_eq!(request.payment, Payment::Credits);

        let anonymous = parse_sign_args(Principal::anonymous(), &args);
        assert_eq!(anonymous, Err(Fail::Anonymous));
    }

    #[test]
    fn scheme_candid_labels_round_trip() {
        for scheme in [Scheme::FnDsa1024V040, Scheme::SchnorrSecp256k1] {
            let bytes = Encode!(&scheme).unwrap();
            let decoded = Decode!(&bytes, Scheme).unwrap();
            assert_eq!(decoded, scheme);
        }
    }

    #[test]
    fn not_ready_label_is_stable() {
        assert_eq!(Fail::NotReady.label(), "not-ready");
    }

    #[test]
    fn production_key_names_default_to_key_1() {
        assert_eq!(SCHNORR_KEY_NAME, "key_1");
        assert_eq!(VETKD_KEY_NAME, "key_1");
    }

    #[test]
    fn candid_file_matches_the_service() {
        let exported = super::service_did();
        let checked_in = include_str!("../signer.did");
        assert_eq!(exported.trim(), checked_in.trim());
    }
}
