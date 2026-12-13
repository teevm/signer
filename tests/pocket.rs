use std::path::PathBuf;
use std::process::Command;

use candid::{CandidType, Decode, Encode, Int, Nat, Principal};
use fn_dsa_vrfy::{DomainContext, VerifyingKey as _, VerifyingKey1024, DOMAIN_NONE, HASH_ID_RAW};
use k256::schnorr::{Signature, VerifyingKey};
use pocket_ic::{CanisterSettings, PocketIc, PocketIcBuilder, RejectResponse};
use rand_chacha_010::{rand_core::SeedableRng, ChaCha20Rng};
use serde::Deserialize;
use serde_bytes::ByteBuf;
use signer::{check_value, seal_provision, HedgeError, HedgeState, HedgeStatus};

const DERIVATION_ORIGIN: &str = "https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net";
const CREDIT_PRICE: u64 = 25_000_000;
const CYCLES_FEE: u128 = 100_000_000;
const TEST_KEY_COST: u128 = 10_000_000_000;

#[derive(CandidType, Deserialize, Clone, Copy, Debug)]
enum Payment {
    #[serde(rename = "credits")]
    Credits,
    #[serde(rename = "cycles-ledger")]
    CyclesLedger,
    #[serde(rename = "attached-cycles")]
    AttachedCycles,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug)]
enum Scheme {
    #[serde(rename = "fn-dsa-1024-v0-4-0")]
    FnDsa,
    #[serde(rename = "schnorr-secp256k1")]
    Schnorr,
}

#[derive(CandidType, Deserialize)]
struct SignArgs {
    scheme: Scheme,
    identifier: ByteBuf,
    digest: ByteBuf,
    payment: Payment,
}

#[derive(CandidType, Deserialize)]
struct PublicKeyArgs {
    identifier: ByteBuf,
    payment: Payment,
}

#[derive(CandidType, Deserialize, Debug)]
struct SignResult {
    public_key: ByteBuf,
    signature: ByteBuf,
}

#[derive(CandidType, Deserialize)]
struct InitArgs {
    credits_ledger: Principal,
    cycles_ledger: Option<Principal>,
    alternative_origins: Option<Vec<String>>,
}

#[derive(CandidType, Deserialize)]
struct HttpRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: ByteBuf,
    certificate_version: Option<u16>,
}

#[derive(CandidType, Deserialize, Debug)]
struct HttpResponse {
    status_code: u16,
    headers: Vec<(String, String)>,
    body: ByteBuf,
    upgrade: Option<bool>,
}

#[derive(CandidType, Deserialize)]
struct Prices {
    schnorr_sign: u64,
    fn_dsa_sign: u64,
    fn_dsa_public_key: u64,
}

#[derive(CandidType)]
struct ChargeRequest {
    account: Principal,
    amount: Nat,
}

#[derive(CandidType, Deserialize, Debug)]
enum LedgerError {
    Unauthorized(String),
    InvalidArgument(String),
    NoAccount,
    NotAccepted(String),
    PaymentFailed(String),
    NothingToClaim,
    PurchaseTooSmall(Nat),
}

#[derive(CandidType)]
struct Account {
    owner: Principal,
    subaccount: Option<Vec<u8>>,
}

#[derive(CandidType)]
struct ApproveArgs {
    from_subaccount: Option<Vec<u8>>,
    spender: Account,
    amount: Nat,
    expected_allowance: Option<Nat>,
    expires_at: Option<u64>,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

fn wasm(manifest: &str, package: &str, env: &[(&str, &str)]) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target = std::env::temp_dir().join("signer-pocket-wasm");
    let mut command = Command::new(env!("CARGO"));
    command
        .current_dir(&root)
        .arg("build")
        .arg("--release")
        .arg("--target")
        .arg("wasm32-unknown-unknown")
        .arg("--manifest-path")
        .arg(root.join(manifest))
        .env("CARGO_TARGET_DIR", &target)
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    for (key, value) in env {
        command.env(key, value);
    }
    let status = command.status().expect("cargo build");
    assert!(status.success(), "{package} wasm build failed");
    let file = package.replace('-', "_");
    std::fs::read(target.join(format!("wasm32-unknown-unknown/release/{file}.wasm"))).unwrap()
}

fn pic_with_keys() -> (PocketIc, Principal) {
    let pic = PocketIcBuilder::new()
        .with_test_threshold_keys_subnet()
        .with_application_subnet()
        .build();
    let subnet = pic.topology().get_app_subnets()[0];
    (pic, subnet)
}

fn install_signer(
    pic: &PocketIc,
    subnet: Principal,
    credits: Principal,
    cycles: Principal,
    origins: Vec<String>,
    canister_cycles: u128,
) -> Principal {
    let signer = pic
        .create_canister_with_params(
            Some(user(9)),
            pocket_ic::CreateCanisterParams {
                cycles: Some(canister_cycles),
                settings: Some(CanisterSettings {
                    freezing_threshold: Some(Nat::from(0u8)),
                    ..CanisterSettings::default()
                }),
                placement: Some(pocket_ic::CreateCanisterPlacement::SubnetId(subnet)),
            },
        )
        .unwrap();
    let wasm = wasm(
        "Cargo.toml",
        "signer",
        &[
            ("SCHNORR_KEY_NAME", "dfx_test_key"),
            ("VETKD_KEY_NAME", "test_key_1"),
        ],
    );
    let arg = Encode!(&InitArgs {
        credits_ledger: credits,
        cycles_ledger: Some(cycles),
        alternative_origins: Some(origins),
    })
    .unwrap();
    pic.install_canister(signer, wasm, arg, Some(user(9)));
    signer
}

fn update<T: for<'de> Deserialize<'de> + CandidType>(
    pic: &PocketIc,
    canister: Principal,
    sender: Principal,
    method: &str,
    arg: Vec<u8>,
) -> T {
    let bytes = pic
        .update_call(canister, sender, method, arg)
        .unwrap_or_else(|err| panic!("{method} from {sender}: {}", err.reject_message));
    Decode!(&bytes, T).unwrap()
}

fn query<T: for<'de> Deserialize<'de> + CandidType>(
    pic: &PocketIc,
    canister: Principal,
    sender: Principal,
    method: &str,
    arg: Vec<u8>,
) -> T {
    let bytes = pic
        .query_call(canister, sender, method, arg)
        .unwrap_or_else(|err| panic!("{method}: {}", err.reject_message));
    Decode!(&bytes, T).unwrap()
}

fn rejected(
    pic: &PocketIc,
    canister: Principal,
    sender: Principal,
    method: &str,
    arg: Vec<u8>,
) -> String {
    match pic.update_call(canister, sender, method, arg) {
        Err(RejectResponse { reject_message, .. }) => reject_message,
        Ok(_) => panic!("{method} was accepted"),
    }
}

fn user(byte: u8) -> Principal {
    Principal::self_authenticating([byte; 32])
}

fn sign_args(scheme: Scheme, identifier: &[u8], digest: &[u8], payment: Payment) -> Vec<u8> {
    Encode!(&SignArgs {
        scheme,
        identifier: ByteBuf::from(identifier.to_vec()),
        digest: ByteBuf::from(digest.to_vec()),
        payment,
    })
    .unwrap()
}

fn credit_balance(value: Int) -> i64 {
    i64::try_from(value.0).unwrap()
}

fn header<'a>(response: &'a HttpResponse, name: &str) -> &'a str {
    response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .unwrap_or_else(|| panic!("missing {name}"))
}

#[test]
fn pocketic_signs_and_serves_the_derivation_origin() {
    let (pic, subnet) = pic_with_keys();
    let credits_wasm = wasm("tests/credits-ledger/Cargo.toml", "credits-ledger", &[]);
    let cycles_wasm = wasm("tests/cycles-ledger/Cargo.toml", "cycles-ledger", &[]);
    let forwarder_wasm = wasm("tests/forwarder/Cargo.toml", "forwarder", &[]);
    let credits = pic.create_canister_on_subnet(None, None, subnet);
    let cycles = pic.create_canister_on_subnet(None, None, subnet);
    let forwarder = pic.create_canister_on_subnet(None, None, subnet);
    pic.add_cycles(cycles, 50_000_000_000_000);
    pic.install_canister(credits, credits_wasm, vec![], None);
    pic.install_canister(cycles, cycles_wasm, vec![], None);
    pic.install_canister(forwarder, forwarder_wasm, vec![], None);

    let origins = vec![
        "https://app.example".to_string(),
        "https://www.example:8443".to_string(),
    ];
    let signer = install_signer(
        &pic,
        subnet,
        credits,
        cycles,
        origins.clone(),
        20_000_000_000_000,
    );

    let origin: String = query(&pic, signer, user(1), "derivation_origin", vec![]);
    assert_eq!(origin, DERIVATION_ORIGIN);

    let prices: Prices = query(&pic, signer, Principal::anonymous(), "prices", vec![]);
    assert_eq!(prices.schnorr_sign, CREDIT_PRICE);
    assert_eq!(prices.fn_dsa_sign, CREDIT_PRICE);
    assert_eq!(prices.fn_dsa_public_key, CREDIT_PRICE);

    let response: HttpResponse = query(
        &pic,
        signer,
        Principal::anonymous(),
        "http_request",
        Encode!(&HttpRequest {
            method: "GET".to_string(),
            url: "/.well-known/ii-alternative-origins".to_string(),
            headers: vec![],
            body: ByteBuf::new(),
            certificate_version: Some(2),
        })
        .unwrap(),
    );
    assert_eq!(response.status_code, 200);
    assert_eq!(response.upgrade, None);
    assert_eq!(header(&response, "Content-Type"), "application/json");
    assert_eq!(header(&response, "Access-Control-Allow-Origin"), "*");
    assert!(header(&response, "IC-Certificate").contains("version=2"));
    assert!(header(&response, "IC-Certificate").contains("certificate="));
    assert!(!response
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("Location")));
    assert_eq!(
        response.body.as_ref(),
        format!(
            "{{\"alternativeOrigins\":[\"{}\",\"{}\"]}}",
            origins[0], origins[1]
        )
        .as_bytes()
    );

    let missing: HttpResponse = query(
        &pic,
        signer,
        Principal::anonymous(),
        "http_request",
        Encode!(&HttpRequest {
            method: "GET".to_string(),
            url: "/.well-known/ii-derivation-origin".to_string(),
            headers: vec![],
            body: ByteBuf::new(),
            certificate_version: Some(2),
        })
        .unwrap(),
    );
    assert_eq!(missing.status_code, 404);

    let alice = user(1);
    let bob = user(2);
    let digest = [9u8; 32];
    update::<Result<Int, LedgerError>>(
        &pic,
        credits,
        alice,
        "grant",
        Encode!(&ChargeRequest {
            account: alice,
            amount: Nat::from(125_000_000u64),
        })
        .unwrap(),
    )
    .unwrap();
    update::<Result<Int, LedgerError>>(
        &pic,
        credits,
        bob,
        "grant",
        Encode!(&ChargeRequest {
            account: bob,
            amount: Nat::from(CREDIT_PRICE),
        })
        .unwrap(),
    )
    .unwrap();

    let anonymous = rejected(
        &pic,
        signer,
        Principal::anonymous(),
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest, Payment::Credits),
    );
    assert!(anonymous.contains("anonymous"), "{anonymous}");

    let alice_schnorr = update::<SignResult>(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest, Payment::Credits),
    );
    let alice_again = update::<SignResult>(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest, Payment::Credits),
    );
    assert_eq!(alice_schnorr.public_key, alice_again.public_key);
    assert_eq!(alice_schnorr.public_key.len(), 32);
    assert_eq!(alice_schnorr.signature.len(), 64);
    VerifyingKey::from_slice(&alice_schnorr.public_key)
        .unwrap()
        .verify_raw(
            &digest,
            &Signature::try_from(alice_schnorr.signature.as_ref()).unwrap(),
        )
        .unwrap();

    let bob_schnorr = update::<SignResult>(
        &pic,
        signer,
        bob,
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest, Payment::Credits),
    );
    assert_ne!(alice_schnorr.public_key, bob_schnorr.public_key);
    let other_id = update::<ByteBuf>(
        &pic,
        signer,
        alice,
        "schnorr_public_key",
        Encode!(&ByteBuf::from(b"beta".to_vec())).unwrap(),
    );
    assert_ne!(alice_schnorr.public_key.as_slice(), other_id.as_slice());
    let same_id = update::<ByteBuf>(
        &pic,
        signer,
        alice,
        "schnorr_public_key",
        Encode!(&ByteBuf::from(b"alpha".to_vec())).unwrap(),
    );
    assert_eq!(alice_schnorr.public_key.as_slice(), same_id.as_slice());

    let before_falcon: Result<Int, LedgerError> =
        query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    let before_falcon = credit_balance(before_falcon.unwrap());
    let unprovisioned = rejected(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::FnDsa, b"alpha", &digest, Payment::Credits),
    );
    assert!(unprovisioned.contains("not-ready"), "{unprovisioned}");
    let unprovisioned_key = rejected(
        &pic,
        signer,
        alice,
        "fn_dsa_public_key",
        Encode!(&PublicKeyArgs {
            identifier: ByteBuf::from(b"alpha".to_vec()),
            payment: Payment::Credits,
        })
        .unwrap(),
    );
    assert!(
        unprovisioned_key.contains("not-ready"),
        "{unprovisioned_key}"
    );
    let after_refusal: Result<Int, LedgerError> =
        query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    assert_eq!(credit_balance(after_refusal.unwrap()), before_falcon);

    let operator = user(9);
    for sender in [alice, Principal::anonymous()] {
        let denied_status =
            update::<Result<HedgeStatus, HedgeError>>(&pic, signer, sender, "hedge_status", vec![]);
        assert_eq!(denied_status, Err(HedgeError::Unauthorized), "{sender}");
        let denied_key =
            update::<Result<ByteBuf, HedgeError>>(&pic, signer, sender, "provisioning_key", vec![]);
        assert_eq!(denied_key, Err(HedgeError::Unauthorized), "{sender}");
        let denied_provision = update::<Result<HedgeStatus, HedgeError>>(
            &pic,
            signer,
            sender,
            "provision",
            Encode!(&ByteBuf::from(vec![1, 2, 3])).unwrap(),
        );
        assert_eq!(denied_provision, Err(HedgeError::Unauthorized), "{sender}");
    }
    let waiting =
        update::<Result<HedgeStatus, HedgeError>>(&pic, signer, operator, "hedge_status", vec![])
            .unwrap();
    assert_eq!(waiting.state, HedgeState::WaitingForProvisioningKey);
    assert_eq!(waiting.check_value, None);

    let provisioning =
        update::<Result<ByteBuf, HedgeError>>(&pic, signer, operator, "provisioning_key", vec![])
            .unwrap();
    assert_eq!(provisioning.len(), 1665);
    let awaiting =
        update::<Result<HedgeStatus, HedgeError>>(&pic, signer, operator, "hedge_status", vec![])
            .unwrap();
    assert_eq!(awaiting.state, HedgeState::AwaitingSecret);

    let hedge = [0x11u8; 32];
    let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
    let sealed =
        seal_provision(provisioning.as_slice(), signer.as_slice(), &hedge, &mut rng).unwrap();
    for sender in [alice, Principal::anonymous()] {
        let denied_key =
            update::<Result<ByteBuf, HedgeError>>(&pic, signer, sender, "provisioning_key", vec![]);
        assert_eq!(denied_key, Err(HedgeError::Unauthorized), "{sender}");
        let denied_provision = update::<Result<HedgeStatus, HedgeError>>(
            &pic,
            signer,
            sender,
            "provision",
            Encode!(&ByteBuf::from(sealed.clone())).unwrap(),
        );
        assert_eq!(denied_provision, Err(HedgeError::Unauthorized), "{sender}");
    }
    let still_awaiting =
        update::<Result<HedgeStatus, HedgeError>>(&pic, signer, operator, "hedge_status", vec![])
            .unwrap();
    assert_eq!(still_awaiting.state, HedgeState::AwaitingSecret);
    let same_key =
        update::<Result<ByteBuf, HedgeError>>(&pic, signer, operator, "provisioning_key", vec![])
            .unwrap();
    assert_eq!(same_key, provisioning);
    let short = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(sealed[..sealed.len() - 1].to_vec())).unwrap(),
    );
    assert!(matches!(short, Err(HedgeError::InvalidArgument(_))));
    let mut tampered = sealed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let flipped = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(tampered)).unwrap(),
    );
    assert_eq!(flipped, Err(HedgeError::DecryptionFailed));
    let ready = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(sealed.clone())).unwrap(),
    )
    .unwrap();
    assert_eq!(ready.state, HedgeState::Ready);
    assert_eq!(
        ready.check_value.unwrap().as_slice(),
        check_value(&hedge).as_slice()
    );
    let dropped_key = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(sealed)).unwrap(),
    );
    assert_eq!(dropped_key, Err(HedgeError::NotReady));

    let next_key =
        update::<Result<ByteBuf, HedgeError>>(&pic, signer, operator, "provisioning_key", vec![])
            .unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x44; 32]);
    let resealed =
        seal_provision(next_key.as_slice(), signer.as_slice(), &hedge, &mut rng).unwrap();
    let same = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(resealed)).unwrap(),
    )
    .unwrap();
    assert_eq!(same.state, HedgeState::Ready);
    assert_eq!(
        same.check_value.unwrap().as_slice(),
        check_value(&hedge).as_slice()
    );

    let mismatch_key =
        update::<Result<ByteBuf, HedgeError>>(&pic, signer, operator, "provisioning_key", vec![])
            .unwrap();
    let mut rng = ChaCha20Rng::from_seed([0x55; 32]);
    let other = seal_provision(
        mismatch_key.as_slice(),
        signer.as_slice(),
        &[0x12; 32],
        &mut rng,
    )
    .unwrap();
    let mismatch = update::<Result<HedgeStatus, HedgeError>>(
        &pic,
        signer,
        operator,
        "provision",
        Encode!(&ByteBuf::from(other)).unwrap(),
    );
    assert!(matches!(mismatch, Err(HedgeError::InvalidArgument(_))));
    let still =
        update::<Result<HedgeStatus, HedgeError>>(&pic, signer, operator, "hedge_status", vec![])
            .unwrap();
    assert_eq!(still.state, HedgeState::Ready);
    assert_eq!(
        still.check_value.unwrap().as_slice(),
        check_value(&hedge).as_slice()
    );

    let falcon = update::<SignResult>(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::FnDsa, b"alpha", &digest, Payment::Credits),
    );
    assert_eq!(falcon.public_key.len(), 1793);
    assert_ne!(falcon.public_key.len(), alice_schnorr.public_key.len());
    let falcon_again = update::<SignResult>(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::FnDsa, b"alpha", &digest, Payment::Credits),
    );
    assert_eq!(falcon.public_key, falcon_again.public_key);
    assert_ne!(falcon.signature, falcon_again.signature);
    let again_key = VerifyingKey1024::decode(&falcon_again.public_key).unwrap();
    assert!(again_key.verify(&falcon_again.signature, &DOMAIN_NONE, &HASH_ID_RAW, &digest));
    let key = VerifyingKey1024::decode(&falcon.public_key).unwrap();
    assert!(key.verify(&falcon.signature, &DOMAIN_NONE, &HASH_ID_RAW, &digest));
    assert!(!key.verify(
        &falcon.signature,
        &DomainContext(b"teevm/v0/public-keys"),
        &HASH_ID_RAW,
        &digest
    ));
    let falcon_key = update::<ByteBuf>(
        &pic,
        signer,
        alice,
        "fn_dsa_public_key",
        Encode!(&PublicKeyArgs {
            identifier: ByteBuf::from(b"alpha".to_vec()),
            payment: Payment::Credits,
        })
        .unwrap(),
    );
    assert_eq!(falcon.public_key.as_slice(), falcon_key.as_slice());

    let left: Result<Int, LedgerError> =
        query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    assert_eq!(credit_balance(left.unwrap()), 0);
    let reserved: Int = query(
        &pic,
        credits,
        alice,
        "reserved_of",
        Encode!(&alice).unwrap(),
    );
    assert_eq!(credit_balance(reserved), 0);

    let poor = rejected(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest, Payment::Credits),
    );
    assert!(poor.contains("payment"), "{poor}");

    let low = install_signer(&pic, subnet, credits, cycles, vec![], 500_000_000_000);
    update::<Result<Int, LedgerError>>(
        &pic,
        credits,
        alice,
        "grant",
        Encode!(&ChargeRequest {
            account: alice,
            amount: Nat::from(CREDIT_PRICE),
        })
        .unwrap(),
    )
    .unwrap();
    let floor = rejected(
        &pic,
        low,
        alice,
        "sign",
        sign_args(Scheme::Schnorr, b"alpha", &digest, Payment::Credits),
    );
    assert!(floor.contains("floor"), "{floor}");
    let untouched: Result<Int, LedgerError> =
        query(&pic, credits, alice, "balance_of", Encode!(&alice).unwrap());
    assert_eq!(credit_balance(untouched.unwrap()), CREDIT_PRICE as i64);

    pic.update_call(
        cycles,
        alice,
        "mint",
        Encode!(&ChargeRequest {
            account: alice,
            amount: Nat::from(50_000_000_000_000u128),
        })
        .unwrap(),
    )
    .unwrap();
    pic.update_call(
        cycles,
        alice,
        "icrc2_approve",
        Encode!(&ApproveArgs {
            from_subaccount: None,
            spender: Account {
                owner: signer,
                subaccount: None,
            },
            amount: Nat::from(50_000_000_000_000u128),
            expected_allowance: None,
            expires_at: None,
            fee: Some(Nat::from(CYCLES_FEE)),
            memo: None,
            created_at_time: None,
        })
        .unwrap(),
    )
    .unwrap();
    let before: Nat = query(&pic, cycles, alice, "balance_of", Encode!(&alice).unwrap());
    let paid = update::<SignResult>(
        &pic,
        signer,
        alice,
        "sign",
        sign_args(Scheme::Schnorr, b"gamma", &digest, Payment::CyclesLedger),
    );
    VerifyingKey::from_slice(&paid.public_key)
        .unwrap()
        .verify_raw(
            &digest,
            &Signature::try_from(paid.signature.as_ref()).unwrap(),
        )
        .unwrap();
    let after: Nat = query(&pic, cycles, alice, "balance_of", Encode!(&alice).unwrap());
    let before = u128::try_from(before.0).unwrap();
    let after = u128::try_from(after.0).unwrap();
    assert_eq!(before - after, TEST_KEY_COST + 2 * CYCLES_FEE);

    let short = rejected(
        &pic,
        forwarder,
        alice,
        "forward",
        Encode!(
            &signer,
            &"sign".to_string(),
            &ByteBuf::from(sign_args(
                Scheme::Schnorr,
                b"delta",
                &digest,
                Payment::AttachedCycles
            )),
            &1u128
        )
        .unwrap(),
    );
    assert!(short.contains("cycles"), "{short}");

    let forwarded = update::<ByteBuf>(
        &pic,
        forwarder,
        alice,
        "forward",
        Encode!(
            &signer,
            &"sign".to_string(),
            &ByteBuf::from(sign_args(
                Scheme::Schnorr,
                b"delta",
                &digest,
                Payment::AttachedCycles
            )),
            &30_000_000_000u128
        )
        .unwrap(),
    );
    let canister_signed = Decode!(&forwarded, SignResult).unwrap();
    assert_ne!(canister_signed.public_key, paid.public_key);
    VerifyingKey::from_slice(&canister_signed.public_key)
        .unwrap()
        .verify_raw(
            &digest,
            &Signature::try_from(canister_signed.signature.as_ref()).unwrap(),
        )
        .unwrap();
}
