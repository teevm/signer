use ic_cdk_management_canister::{
    schnorr_public_key, sign_with_schnorr, SchnorrAlgorithm, SchnorrKeyId, SchnorrPublicKeyArgs,
    SignWithSchnorrArgs,
};
use serde_bytes::ByteBuf;

use crate::{Digest, Fail, SignError, SignResult, SCHNORR_KEY_NAME};

pub fn x_only_public_key(sec1: &[u8]) -> Result<[u8; 32], Fail> {
    if sec1.len() != 33 || (sec1[0] != 0x02 && sec1[0] != 0x03) {
        return Err(Fail::Signing);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&sec1[1..]);
    Ok(key)
}

fn key_id() -> SchnorrKeyId {
    SchnorrKeyId {
        algorithm: SchnorrAlgorithm::Bip340secp256k1,
        name: SCHNORR_KEY_NAME.to_string(),
    }
}

pub async fn public_key(path: Vec<Vec<u8>>) -> Result<ByteBuf, SignError> {
    let result = schnorr_public_key(&SchnorrPublicKeyArgs {
        canister_id: None,
        derivation_path: path,
        key_id: key_id(),
    })
    .await
    .map_err(|err| SignError::Call(err.to_string()))?;
    let key = x_only_public_key(&result.public_key).map_err(|_| {
        SignError::Call(format!(
            "expected a 33-byte SEC1 key, got {}",
            result.public_key.len()
        ))
    })?;
    Ok(ByteBuf::from(key.to_vec()))
}

pub async fn sign(path: Vec<Vec<u8>>, digest: &Digest) -> Result<SignResult, SignError> {
    let public_key = public_key(path.clone()).await?;
    let args = SignWithSchnorrArgs {
        message: digest.as_bytes().to_vec(),
        derivation_path: path,
        key_id: key_id(),
        aux: None,
    };
    let signed = sign_with_schnorr(&args)
        .await
        .map_err(|err| SignError::Call(err.to_string()))?;
    if signed.signature.len() != 64 {
        return Err(SignError::Call(format!(
            "signature length {}",
            signed.signature.len()
        )));
    }
    Ok(SignResult {
        public_key,
        signature: ByteBuf::from(signed.signature),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x_only_drops_the_sec1_prefix() {
        let mut even = [0u8; 33];
        even[0] = 0x02;
        even[1] = 0x11;
        even[32] = 0x22;
        assert_eq!(x_only_public_key(&even).unwrap()[0], 0x11);
        assert_eq!(x_only_public_key(&even).unwrap()[31], 0x22);

        let mut odd = even;
        odd[0] = 0x03;
        assert_eq!(x_only_public_key(&odd).unwrap()[0], 0x11);
        assert_eq!(x_only_public_key(&even[..32]), Err(Fail::Signing));
        even[0] = 0x04;
        assert_eq!(x_only_public_key(&even), Err(Fail::Signing));
    }
}
