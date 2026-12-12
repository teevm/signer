use candid::{CandidType, Principal};
use serde::Deserialize;
use serde_bytes::ByteBuf;

pub const MAX_IDENTIFIER_LEN: usize = 128;
pub const DIGEST_LEN: usize = 32;

mod derive;
mod schnorr;
mod key_names {
    include!(concat!(env!("OUT_DIR"), "/key_names.rs"));
}

pub use key_names::{SCHNORR_KEY_NAME, VETKD_KEY_NAME};

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    #[serde(rename = "fn-dsa-1024-v0-4-0")]
    FnDsa1024V040,
    #[serde(rename = "schnorr-secp256k1")]
    SchnorrSecp256k1,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignArgs {
    pub scheme: Scheme,
    pub identifier: ByteBuf,
    pub digest: ByteBuf,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    Anonymous,
    Identifier,
    Digest,
    Cycles,
    Floor,
    Signing,
    Unimplemented,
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
            Self::Unimplemented => "unimplemented",
        }
    }

    pub fn reject(self) -> ! {
        ic_cdk::trap(self.label());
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
    })
}

fn message_caller() -> Principal {
    ic_cdk::api::msg_caller()
}

#[ic_cdk::update]
async fn sign(args: SignArgs) -> SignResult {
    let request = match parse_sign_args(message_caller(), &args) {
        Ok(request) => request,
        Err(fail) => fail.reject(),
    };
    let identifier = request.identifier.as_bytes();
    match request.scheme {
        Scheme::SchnorrSecp256k1 => {
            let path = derive::schnorr_derivation_path(&request.caller, identifier);
            match schnorr::sign(path, &request.digest).await {
                Ok(result) => result,
                Err(message) => ic_cdk::trap(format!("signing: {message}")),
            }
        }
        Scheme::FnDsa1024V040 => {
            let derived = derive::fn_dsa_derivation(&request.caller, identifier);
            sign_fn_dsa(derived, request.digest)
        }
    }
}

fn sign_fn_dsa(derived: derive::FnDsaDerivation, digest: Digest) -> SignResult {
    let _ = (derived.context, derived.input, digest);
    Fail::Unimplemented.reject()
}

#[ic_cdk::update]
async fn schnorr_public_key(identifier: ByteBuf) -> ByteBuf {
    let caller = message_caller();
    let identifier = match parse_caller(caller).and_then(|()| parse_identifier(&identifier)) {
        Ok(identifier) => identifier,
        Err(fail) => fail.reject(),
    };
    match schnorr::public_key(derive::schnorr_derivation_path(
        &caller,
        identifier.as_bytes(),
    ))
    .await
    {
        Ok(key) => key,
        Err(message) => ic_cdk::trap(format!("signing: {message}")),
    }
}

#[ic_cdk::update]
fn fn_dsa_public_key(identifier: ByteBuf) -> ByteBuf {
    let caller = message_caller();
    let identifier = match parse_caller(caller).and_then(|()| parse_identifier(&identifier)) {
        Ok(identifier) => identifier,
        Err(fail) => fail.reject(),
    };
    fn_dsa_public_key_at(derive::fn_dsa_derivation(&caller, identifier.as_bytes()))
}

fn fn_dsa_public_key_at(derived: derive::FnDsaDerivation) -> ByteBuf {
    let _ = (derived.context, derived.input);
    Fail::Unimplemented.reject()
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
        };
        let request = parse_sign_args(user(), &args).unwrap();
        assert_eq!(request.scheme, Scheme::SchnorrSecp256k1);
        assert_eq!(request.caller, user());
        assert_eq!(request.identifier.as_bytes(), b"id");
        assert_eq!(request.digest.as_bytes(), &[9; 32]);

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
