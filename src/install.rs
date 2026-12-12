use std::cell::RefCell;

use candid::Principal;

pub const DEFAULT_CYCLES_LEDGER: &str = "um5iw-rqaaa-aaaaq-qaaba-cai";

struct Install {
    credits_ledger: Principal,
    cycles_ledger: Principal,
}

thread_local! {
    static INSTALL: RefCell<Option<Install>> = const { RefCell::new(None) };
}

pub fn set(credits_ledger: Principal, cycles_ledger: Principal) {
    INSTALL.with(|install| {
        *install.borrow_mut() = Some(Install {
            credits_ledger,
            cycles_ledger,
        });
    });
}

pub fn credits_ledger() -> Principal {
    INSTALL.with(|install| {
        install
            .borrow()
            .as_ref()
            .map(|install| install.credits_ledger)
            .unwrap_or_else(|| ic_cdk::trap("install"))
    })
}

pub fn cycles_ledger() -> Principal {
    INSTALL.with(|install| {
        install
            .borrow()
            .as_ref()
            .map(|install| install.cycles_ledger)
            .unwrap_or_else(|| ic_cdk::trap("install"))
    })
}

pub fn default_cycles_ledger() -> Principal {
    Principal::from_text(DEFAULT_CYCLES_LEDGER).unwrap_or_else(|_| ic_cdk::trap("cycles ledger"))
}
