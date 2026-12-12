use candid::Principal;
use ic_cdk::call::Call;
use serde_bytes::ByteBuf;

#[ic_cdk::update]
async fn forward(canister: Principal, method: String, arg: ByteBuf, cycles: u128) -> ByteBuf {
    match Call::unbounded_wait(canister, &method)
        .with_raw_args(&arg)
        .with_cycles(cycles)
        .await
    {
        Ok(response) => ByteBuf::from(response.into_bytes()),
        Err(error) => ic_cdk::trap(error.to_string()),
    }
}
