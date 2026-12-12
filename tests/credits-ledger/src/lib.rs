use std::cell::RefCell;
use std::collections::BTreeMap;

use candid::{CandidType, Deserialize, Int, Nat, Principal};

#[derive(CandidType, Deserialize)]
struct ChargeRequest {
    account: Principal,
    amount: Nat,
}

#[derive(CandidType, Deserialize, Debug)]
enum Error {
    Unauthorized(String),
    InvalidArgument(String),
    NoAccount,
    NotAccepted(String),
    PaymentFailed(String),
    NothingToClaim,
    PurchaseTooSmall(Nat),
}

type BalanceResult = Result<Int, Error>;

thread_local! {
    static BALANCES: RefCell<BTreeMap<Principal, i64>> = RefCell::new(BTreeMap::new());
}

fn amount(value: Nat) -> Result<i64, Error> {
    let wide = u64::try_from(value.0).map_err(|_| Error::InvalidArgument("amount".to_string()))?;
    i64::try_from(wide).map_err(|_| Error::InvalidArgument("amount".to_string()))
}

#[ic_cdk::update]
fn grant(request: ChargeRequest) -> BalanceResult {
    let amount = amount(request.amount)?;
    if amount <= 0 {
        return Err(Error::InvalidArgument("amount".to_string()));
    }
    BALANCES.with(|balances| {
        let mut balances = balances.borrow_mut();
        let next = balances.get(&request.account).copied().unwrap_or(0) + amount;
        balances.insert(request.account, next);
        Ok(Int::from(next))
    })
}

#[ic_cdk::update]
fn charge(request: ChargeRequest) -> BalanceResult {
    let amount = amount(request.amount)?;
    BALANCES.with(|balances| {
        let mut balances = balances.borrow_mut();
        let balance = balances
            .get(&request.account)
            .copied()
            .ok_or(Error::NoAccount)?;
        let next = balance
            .checked_sub(amount)
            .ok_or_else(|| Error::InvalidArgument("amount".to_string()))?;
        if next < 0 {
            return Err(Error::InvalidArgument(
                "the balance would be below zero".to_string(),
            ));
        }
        balances.insert(request.account, next);
        Ok(Int::from(next))
    })
}

#[ic_cdk::update]
fn credit_unused(request: ChargeRequest) -> BalanceResult {
    let amount = amount(request.amount)?;
    if amount <= 0 {
        return Err(Error::InvalidArgument("amount".to_string()));
    }
    BALANCES.with(|balances| {
        let mut balances = balances.borrow_mut();
        let balance = balances
            .get(&request.account)
            .copied()
            .ok_or(Error::NoAccount)?;
        let next = balance
            .checked_add(amount)
            .ok_or_else(|| Error::InvalidArgument("amount".to_string()))?;
        balances.insert(request.account, next);
        Ok(Int::from(next))
    })
}

#[ic_cdk::query]
fn balance_of(account: Principal) -> BalanceResult {
    BALANCES.with(|balances| {
        balances
            .borrow()
            .get(&account)
            .copied()
            .map(Int::from)
            .ok_or(Error::NoAccount)
    })
}
