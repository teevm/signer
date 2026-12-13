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
    static RESERVED: RefCell<BTreeMap<Principal, i64>> = RefCell::new(BTreeMap::new());
}

#[derive(CandidType, Deserialize)]
struct SettleRequest {
    account: Principal,
    reserved: Nat,
    used: Nat,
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
        RESERVED.with(|reserved| {
            let mut reserved = reserved.borrow_mut();
            let held = reserved.get(&request.account).copied().unwrap_or(0);
            reserved.insert(request.account, held + amount);
        });
        Ok(Int::from(next))
    })
}

#[ic_cdk::update]
fn settle(request: SettleRequest) -> BalanceResult {
    let reserved = amount(request.reserved)?;
    let used = amount(request.used)?;
    if reserved <= 0 {
        return Err(Error::InvalidArgument(
            "reserved must be positive".to_string(),
        ));
    }
    if used > reserved {
        return Err(Error::InvalidArgument(
            "used is greater than the reservation".to_string(),
        ));
    }
    let held = RESERVED.with(|reserved_amounts| {
        reserved_amounts
            .borrow()
            .get(&request.account)
            .copied()
            .unwrap_or(0)
    });
    if reserved > held {
        return Err(Error::InvalidArgument(
            "the reservation is greater than the amount reserved".to_string(),
        ));
    }
    BALANCES.with(|balances| {
        let mut balances = balances.borrow_mut();
        let balance = balances
            .get(&request.account)
            .copied()
            .ok_or(Error::NoAccount)?;
        let refund = reserved - used;
        let next = if refund == 0 {
            balance
        } else {
            balance.checked_add(refund).ok_or_else(|| {
                Error::InvalidArgument("the balance would not fit in 64 bits".to_string())
            })?
        };
        balances.insert(request.account, next);
        RESERVED.with(|reserved_amounts| {
            let mut reserved_amounts = reserved_amounts.borrow_mut();
            let left = held - reserved;
            if left == 0 {
                reserved_amounts.remove(&request.account);
            } else {
                reserved_amounts.insert(request.account, left);
            }
        });
        Ok(Int::from(next))
    })
}

#[ic_cdk::query]
fn reserved_of(account: Principal) -> Int {
    RESERVED.with(|reserved| Int::from(reserved.borrow().get(&account).copied().unwrap_or(0)))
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
