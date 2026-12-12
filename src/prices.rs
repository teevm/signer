pub const DOLLAR: u64 = 100_000_000;
pub const CENT: u64 = DOLLAR / 100;

pub const SCHNORR_SIGN: u64 = 25 * CENT;
pub const FN_DSA_SIGN: u64 = 25 * CENT;
pub const FN_DSA_PUBLIC_KEY: u64 = 25 * CENT;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credit_prices_cover_the_mainnet_cycle_cost() {
        let microcents_per_signature = 3_580_000_u64;
        assert_eq!(SCHNORR_SIGN, 25_000_000);
        assert_eq!(FN_DSA_SIGN, SCHNORR_SIGN);
        assert_eq!(FN_DSA_PUBLIC_KEY, SCHNORR_SIGN);
        assert!(SCHNORR_SIGN > 6 * microcents_per_signature);
    }
}
