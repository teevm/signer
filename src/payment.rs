use candid::{CandidType, Deserialize, Int, Nat, Principal};
use ic_cdk::call::Call;
use serde::de::DeserializeOwned;

use crate::cycles;
use crate::install;
use crate::{Fail, Payment, SignError};

pub enum Meter {
    Schnorr,
    VetKd,
}

pub struct Receipt {
    caller: Principal,
    credits: Option<u64>,
}

impl Receipt {
    /// Releases this call's credit reservation. `used` is the part the call spent.
    /// `used` equal to the reservation credits nothing. `used` of 0 credits the charge back.
    /// A failed `settle` leaves the reservation in place.
    pub async fn settle(self, used: u64) {
        if let Some(reserved) = self.credits {
            let _ = settle(self.caller, reserved, used).await;
        }
    }
}

pub async fn collect(
    caller: Principal,
    payment: Payment,
    usd: u64,
    meter: Meter,
) -> Result<Receipt, SignError> {
    let cost = management_cost(meter)?;
    let balance = ic_cdk::api::canister_liquid_cycle_balance();
    match payment {
        Payment::Credits => {
            cycles::reserve_ok(balance, cost)?;
            charge(caller, usd).await?;
            Ok(Receipt {
                caller,
                credits: Some(usd),
            })
        }
        Payment::AttachedCycles => {
            cycles::accept_attached(cost)?;
            Ok(Receipt {
                caller,
                credits: None,
            })
        }
        Payment::CyclesLedger => {
            cycles::reserve_ok(balance, 0)?;
            pull_cycles(caller, cost).await?;
            Ok(Receipt {
                caller,
                credits: None,
            })
        }
    }
}

fn management_cost(meter: Meter) -> Result<u128, SignError> {
    let cost = match meter {
        Meter::Schnorr => ic_cdk::api::cost_sign_with_schnorr(crate::SCHNORR_KEY_NAME, 0),
        Meter::VetKd => ic_cdk::api::cost_vetkd_derive_key(crate::VETKD_KEY_NAME, 0),
    };
    cost.map_err(|err| SignError::Call(err.to_string()))
}

#[derive(CandidType, Deserialize)]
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

async fn charge(account: Principal, amount: u64) -> Result<(), SignError> {
    let result: Result<Int, LedgerError> = ledger_call(
        install::credits_ledger(),
        "charge",
        ChargeRequest {
            account,
            amount: Nat::from(amount),
        },
    )
    .await?;
    match result {
        Ok(_) => Ok(()),
        Err(_) => Err(Fail::Payment.into()),
    }
}

#[derive(CandidType, Deserialize)]
struct SettleRequest {
    account: Principal,
    reserved: Nat,
    used: Nat,
}

async fn settle(account: Principal, reserved: u64, used: u64) -> Result<(), SignError> {
    let result: Result<Int, LedgerError> = ledger_call(
        install::credits_ledger(),
        "settle",
        SettleRequest {
            account,
            reserved: Nat::from(reserved),
            used: Nat::from(used),
        },
    )
    .await?;
    match result {
        Ok(_) => Ok(()),
        Err(_) => Err(Fail::Payment.into()),
    }
}

#[derive(CandidType, Deserialize)]
struct Account {
    owner: Principal,
    subaccount: Option<Vec<u8>>,
}

#[derive(CandidType)]
struct TransferFromArgs {
    spender_subaccount: Option<Vec<u8>>,
    from: Account,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

#[derive(CandidType)]
struct TransferArgs {
    from_subaccount: Option<Vec<u8>>,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

#[derive(CandidType)]
struct WithdrawArgs {
    amount: Nat,
    from_subaccount: Option<Vec<u8>>,
    to: Principal,
    created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize, Debug)]
enum RejectionCode {
    NoError,
    CanisterError,
    SysTransient,
    DestinationInvalid,
    Unknown,
    SysFatal,
    CanisterReject,
}

#[derive(CandidType, Deserialize, Debug)]
enum TransferFromError {
    BadFee { expected_fee: Nat },
    BadBurn { min_burn_amount: Nat },
    InsufficientFunds { balance: Nat },
    InsufficientAllowance { allowance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

#[derive(CandidType, Deserialize, Debug)]
enum WithdrawError {
    GenericError {
        message: String,
        error_code: Nat,
    },
    TemporarilyUnavailable,
    FailedToWithdraw {
        fee_block: Option<Nat>,
        rejection_code: RejectionCode,
        rejection_reason: String,
    },
    Duplicate {
        duplicate_of: Nat,
    },
    BadFee {
        expected_fee: Nat,
    },
    InvalidReceiver {
        receiver: Principal,
    },
    CreatedInFuture {
        ledger_time: u64,
    },
    TooOld,
    InsufficientFunds {
        balance: Nat,
    },
}

async fn pull_cycles(caller: Principal, cost: u128) -> Result<(), SignError> {
    let fee = cycles_fee().await?;
    let transfer_amount = cost.checked_add(fee).ok_or(Fail::Payment)?;
    let ledger = install::cycles_ledger();
    let self_id = ic_cdk::api::canister_self();
    let transferred: Result<Nat, TransferFromError> = ledger_call(
        ledger,
        "icrc2_transfer_from",
        TransferFromArgs {
            spender_subaccount: None,
            from: Account {
                owner: caller,
                subaccount: None,
            },
            to: Account {
                owner: self_id,
                subaccount: None,
            },
            amount: Nat::from(transfer_amount),
            fee: Some(Nat::from(fee)),
            memo: None,
            created_at_time: None,
        },
    )
    .await?;
    if transferred.is_err() {
        return Err(Fail::Payment.into());
    }
    let withdrawn: Result<Nat, WithdrawError> = ledger_call(
        ledger,
        "withdraw",
        WithdrawArgs {
            amount: Nat::from(cost),
            from_subaccount: None,
            to: self_id,
            created_at_time: None,
        },
    )
    .await?;
    if withdrawn.is_err() {
        let _ = refund_cycles(caller, cost, fee).await;
        return Err(Fail::Payment.into());
    }
    Ok(())
}

async fn refund_cycles(caller: Principal, amount: u128, fee: u128) -> Result<(), SignError> {
    let _: Result<Nat, TransferFromError> = ledger_call(
        install::cycles_ledger(),
        "icrc1_transfer",
        TransferArgs {
            from_subaccount: None,
            to: Account {
                owner: caller,
                subaccount: None,
            },
            amount: Nat::from(amount),
            fee: Some(Nat::from(fee)),
            memo: None,
            created_at_time: None,
        },
    )
    .await?;
    Ok(())
}

async fn cycles_fee() -> Result<u128, SignError> {
    let response = Call::unbounded_wait(install::cycles_ledger(), "icrc1_fee")
        .await
        .map_err(|_| Fail::Payment)?;
    let fee: Nat = response.candid().map_err(|_| Fail::Payment)?;
    u128::try_from(fee.0).map_err(|_| Fail::Payment.into())
}

async fn ledger_call<A, R>(canister: Principal, method: &str, arg: A) -> Result<R, SignError>
where
    A: CandidType,
    R: DeserializeOwned + CandidType,
{
    let response = Call::unbounded_wait(canister, method)
        .with_arg(arg)
        .await
        .map_err(|_| Fail::Payment)?;
    response
        .candid()
        .map_err(|_| SignError::from(Fail::Payment))
}
