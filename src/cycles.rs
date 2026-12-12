use crate::Fail;

pub const CYCLE_FLOOR: u128 = 1_000_000_000_000;

pub fn reserve_ok(balance: u128, spend: u128) -> Result<(), Fail> {
    if balance < CYCLE_FLOOR.saturating_add(spend) {
        Err(Fail::Floor)
    } else {
        Ok(())
    }
}

pub fn attached_ok(balance: u128, available: u128, cost: u128) -> Result<(), Fail> {
    reserve_ok(balance, 0)?;
    if available < cost {
        Err(Fail::Cycles)
    } else {
        Ok(())
    }
}

pub fn accept_attached(cost: u128) -> Result<(), Fail> {
    let balance = ic_cdk::api::canister_liquid_cycle_balance();
    let available = ic_cdk::api::msg_cycles_available();
    attached_ok(balance, available, cost)?;
    let accepted = ic_cdk::api::msg_cycles_accept(cost);
    if accepted < cost {
        Err(Fail::Cycles)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor_blocks_a_paid_call_before_attached_cycles_count() {
        let cost = 26_153_846_153;
        assert_eq!(reserve_ok(CYCLE_FLOOR + cost - 1, cost), Err(Fail::Floor));
        assert_eq!(reserve_ok(CYCLE_FLOOR + cost, cost), Ok(()));
        assert_eq!(attached_ok(CYCLE_FLOOR - 1, cost, cost), Err(Fail::Floor));
        assert_eq!(attached_ok(CYCLE_FLOOR, cost - 1, cost), Err(Fail::Cycles));
        assert_eq!(attached_ok(CYCLE_FLOOR, cost, cost), Ok(()));
    }
}
