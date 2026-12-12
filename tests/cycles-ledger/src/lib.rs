use std::cell::RefCell;
use std::collections::BTreeMap;

use candid::{CandidType, Deserialize, Nat, Principal};
use ic_cdk_management_canister::{deposit_cycles, DepositCyclesArgs};

const FEE: u128 = 100_000_000;

#[derive(CandidType, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Account {
    owner: Principal,
    subaccount: Option<Vec<u8>>,
}

#[derive(CandidType, Deserialize)]
struct TransferFromArgs {
    spender_subaccount: Option<Vec<u8>>,
    from: Account,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize)]
struct TransferArgs {
    from_subaccount: Option<Vec<u8>>,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize)]
struct WithdrawArgs {
    amount: Nat,
    from_subaccount: Option<Vec<u8>>,
    to: Principal,
    created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize)]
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

#[derive(CandidType, Deserialize)]
struct MintArgs {
    account: Principal,
    amount: Nat,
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

thread_local! {
    static BALANCES: RefCell<BTreeMap<Principal, u128>> = RefCell::new(BTreeMap::new());
    static ALLOWANCES: RefCell<BTreeMap<(Principal, Principal), u128>> = RefCell::new(BTreeMap::new());
}

fn nat(value: &Nat) -> u128 {
    u128::try_from(&value.0).unwrap_or_else(|_| ic_cdk::trap("amount"))
}

fn check_fee(fee: &Option<Nat>) -> Result<(), TransferFromError> {
    if fee.as_ref().is_some_and(|fee| nat(fee) != FEE) {
        Err(TransferFromError::BadFee {
            expected_fee: Nat::from(FEE),
        })
    } else {
        Ok(())
    }
}

#[ic_cdk::query]
fn icrc1_fee() -> Nat {
    Nat::from(FEE)
}

#[ic_cdk::update]
fn mint(args: MintArgs) {
    BALANCES.with(|balances| {
        let mut balances = balances.borrow_mut();
        let balance = balances.get(&args.account).copied().unwrap_or(0);
        balances.insert(args.account, balance + nat(&args.amount));
    });
}

#[ic_cdk::query]
fn balance_of(account: Principal) -> Nat {
    BALANCES.with(|balances| Nat::from(balances.borrow().get(&account).copied().unwrap_or(0)))
}

#[ic_cdk::update]
fn icrc2_approve(args: ApproveArgs) -> Result<Nat, TransferFromError> {
    check_fee(&args.fee)?;
    let caller = ic_cdk::api::msg_caller();
    ALLOWANCES.with(|allowances| {
        allowances
            .borrow_mut()
            .insert((caller, args.spender.owner), nat(&args.amount));
    });
    Ok(Nat::from(0u64))
}

#[ic_cdk::update]
fn icrc2_transfer_from(args: TransferFromArgs) -> Result<Nat, TransferFromError> {
    check_fee(&args.fee)?;
    let amount = nat(&args.amount);
    let total = amount + FEE;
    let spender = ic_cdk::api::msg_caller();
    BALANCES.with(|balances| {
        ALLOWANCES.with(|allowances| {
            let mut balances = balances.borrow_mut();
            let mut allowances = allowances.borrow_mut();
            let allowance = allowances
                .get(&(args.from.owner, spender))
                .copied()
                .unwrap_or(0);
            if allowance < total {
                return Err(TransferFromError::InsufficientAllowance {
                    allowance: Nat::from(allowance),
                });
            }
            let balance = balances.get(&args.from.owner).copied().unwrap_or(0);
            if balance < total {
                return Err(TransferFromError::InsufficientFunds {
                    balance: Nat::from(balance),
                });
            }
            balances.insert(args.from.owner, balance - total);
            let dest = balances.get(&args.to.owner).copied().unwrap_or(0);
            balances.insert(args.to.owner, dest + amount);
            allowances.insert((args.from.owner, spender), allowance - total);
            Ok(Nat::from(1u64))
        })
    })
}

#[ic_cdk::update]
fn icrc1_transfer(args: TransferArgs) -> Result<Nat, TransferFromError> {
    check_fee(&args.fee)?;
    let amount = nat(&args.amount);
    let total = amount + FEE;
    let caller = ic_cdk::api::msg_caller();
    BALANCES.with(|balances| {
        let mut balances = balances.borrow_mut();
        let balance = balances.get(&caller).copied().unwrap_or(0);
        if balance < total {
            return Err(TransferFromError::InsufficientFunds {
                balance: Nat::from(balance),
            });
        }
        balances.insert(caller, balance - total);
        let dest = balances.get(&args.to.owner).copied().unwrap_or(0);
        balances.insert(args.to.owner, dest + amount);
        Ok(Nat::from(2u64))
    })
}

#[ic_cdk::update]
async fn withdraw(args: WithdrawArgs) -> Result<Nat, WithdrawError> {
    let amount = nat(&args.amount);
    let total = amount + FEE;
    let caller = ic_cdk::api::msg_caller();
    let ok = BALANCES.with(|balances| {
        let mut balances = balances.borrow_mut();
        let balance = balances.get(&caller).copied().unwrap_or(0);
        if balance < total {
            return false;
        }
        balances.insert(caller, balance - total);
        true
    });
    if !ok {
        return Err(WithdrawError::InsufficientFunds {
            balance: Nat::from(0u64),
        });
    }
    if deposit_cycles(
        &DepositCyclesArgs {
            canister_id: args.to,
        },
        amount,
    )
    .await
    .is_err()
    {
        return Err(WithdrawError::TemporarilyUnavailable);
    }
    Ok(Nat::from(3u64))
}
