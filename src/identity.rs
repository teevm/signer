pub const CANISTER_ID: &str = "7rqb7-fqaaa-aaaay-aafsa-cai";
pub const DERIVATION_ORIGIN: &str = "https://7rqb7-fqaaa-aaaay-aafsa-cai.icp.net";
pub const SUBNET_ID: &str = "re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae";
pub const CONTROLLER_ID: &str = "5677n-v4qmr-2ht3n-ldxbg-jwcql-ec5kn-mg7pf-kazuh-rzzad-4ev5h-uae";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_origin_is_the_canister_icp_net_url() {
        assert_eq!(DERIVATION_ORIGIN, format!("https://{CANISTER_ID}.icp.net"));
        assert_eq!(
            SUBNET_ID,
            "re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae"
        );
        assert_eq!(
            CONTROLLER_ID,
            "5677n-v4qmr-2ht3n-ldxbg-jwcql-ec5kn-mg7pf-kazuh-rzzad-4ev5h-uae"
        );
    }
}
