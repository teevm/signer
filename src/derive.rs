use candid::Principal;

pub const SCHNORR_DOMAIN: &[u8] = b"teevm/signer/v0";
pub const VETKD_CONTEXT: &[u8] = b"teevm/signer/v0/fn-dsa-1024-v0-4-0";
pub const SEED_DOMAIN: &str = "teevm/signer/v0/fn-dsa-1024-v0-4-0/seed";
/// BLAKE3 context for mixing S with the vetKD seed. Distinct from [`SEED_DOMAIN`], which is the
/// ic-vetkeys HKDF label.
pub const HEDGE_DOMAIN: &str = "teevm/signer/v0/fn-dsa-1024-v0-4-0/hedge";

pub fn schnorr_derivation_path(caller: &Principal, identifier: &[u8]) -> Vec<Vec<u8>> {
    vec![
        SCHNORR_DOMAIN.to_vec(),
        caller.as_slice().to_vec(),
        identifier.to_vec(),
    ]
}

pub struct FnDsaDerivation {
    pub context: &'static [u8],
    pub input: Vec<u8>,
}

pub fn fn_dsa_derivation(caller: &Principal, identifier: &[u8]) -> FnDsaDerivation {
    FnDsaDerivation {
        context: VETKD_CONTEXT,
        input: vetkd_input(caller, identifier),
    }
}

pub fn vetkd_input(caller: &Principal, identifier: &[u8]) -> Vec<u8> {
    let principal = caller.as_slice();
    let len = u32::try_from(principal.len()).expect("a principal is at most 29 bytes");
    let mut input = Vec::with_capacity(4 + principal.len() + identifier.len());
    input.extend_from_slice(&len.to_be_bytes());
    input.extend_from_slice(principal);
    input.extend_from_slice(identifier);
    input
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(bytes: &[u8]) -> Principal {
        Principal::from_slice(bytes)
    }

    #[test]
    fn schnorr_path_is_three_unnormalized_blobs() {
        let caller = principal(&[0x0a, 0x0b]);
        let identifier = b" AbC\0";
        let path = schnorr_derivation_path(&caller, identifier);
        assert_eq!(
            path,
            vec![
                SCHNORR_DOMAIN.to_vec(),
                caller.as_slice().to_vec(),
                identifier.to_vec(),
            ]
        );
    }

    #[test]
    fn vetkd_input_prefixes_the_principal_length() {
        let caller = principal(&[0x0a, 0x0b]);
        let identifier = b" AbC\0";
        let input = vetkd_input(&caller, identifier);
        assert_eq!(&input[..4], &2u32.to_be_bytes());
        assert_eq!(&input[4..6], caller.as_slice());
        assert_eq!(&input[6..], identifier);
    }

    #[test]
    fn derivation_is_injective_across_principals_and_identifiers() {
        let short = principal(&[1]);
        let long = principal(&[1, 2]);
        let empty = principal(&[]);
        assert_ne!(
            schnorr_derivation_path(&short, &[2, 3]),
            schnorr_derivation_path(&long, &[3])
        );
        assert_ne!(
            schnorr_derivation_path(&short, b"a"),
            schnorr_derivation_path(&short, b"b")
        );
        assert_ne!(
            schnorr_derivation_path(&short, b"a"),
            schnorr_derivation_path(&long, b"a")
        );
        assert_ne!(vetkd_input(&short, &[2, 3]), vetkd_input(&long, &[3]));
        assert_ne!(vetkd_input(&short, b"a"), vetkd_input(&short, b"b"));
        assert_ne!(vetkd_input(&short, b"a"), vetkd_input(&long, b"a"));
        assert_ne!(vetkd_input(&empty, &[0, 0, 0, 1]), vetkd_input(&short, &[]));
    }

    #[test]
    fn scheme_inputs_use_different_domain_bytes() {
        assert_ne!(SCHNORR_DOMAIN, VETKD_CONTEXT);
        let caller = principal(&[9]);
        let path = schnorr_derivation_path(&caller, b"id");
        let input = vetkd_input(&caller, b"id");
        assert_ne!(path[0].as_slice(), input.as_slice());
        assert_ne!(SEED_DOMAIN, HEDGE_DOMAIN);
    }
}
