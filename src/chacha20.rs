//! `rand_core` 0.6 adapter for RustCrypto `chacha20` 0.10.2 `ChaCha20Rng`.

use chacha20::ChaCha20Rng;
use rand_core::{CryptoRng, Error as RngError, RngCore};
use rand_core_010::{Rng as Rng010, SeedableRng as Seedable010};
use zeroize::ZeroizeOnDrop;

pub(crate) struct ZeroizingChaCha20(ChaCha20Rng);

impl ZeroizingChaCha20 {
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self(Seedable010::from_seed(*seed))
    }
}

impl RngCore for ZeroizingChaCha20 {
    fn next_u32(&mut self) -> u32 {
        Rng010::next_u32(&mut self.0)
    }

    fn next_u64(&mut self) -> u64 {
        Rng010::next_u64(&mut self.0)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        Rng010::fill_bytes(&mut self.0, dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ZeroizingChaCha20 {}

impl ZeroizeOnDrop for ZeroizingChaCha20 {}

#[cfg(test)]
mod tests {
    use std::mem::{size_of, ManuallyDrop};

    use rand_chacha_03::{rand_core::SeedableRng, ChaCha20Rng};

    use super::*;

    #[test]
    fn stream_matches_rand_chacha_03() {
        let mut counted = [0u8; 32];
        for (i, byte) in counted.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let seeds = [[0u8; 32], [0x5a; 32], counted, [0xff; 32]];
        let sizes = [1usize, 3, 5, 7, 16, 40, 63, 64, 65, 100, 256, 257, 1024];
        for seed in seeds {
            let mut ours = ZeroizingChaCha20::from_seed(&seed);
            let mut stock = ChaCha20Rng::from_seed(seed);
            for size in sizes {
                let mut got = vec![0u8; size];
                let mut expected = vec![0u8; size];
                ours.fill_bytes(&mut got);
                stock.fill_bytes(&mut expected);
                assert_eq!(got, expected, "seed {seed:?} after {size} bytes");
            }

            let mut ours = ZeroizingChaCha20::from_seed(&seed);
            let mut stock = ChaCha20Rng::from_seed(seed);
            for _ in 0..68 {
                assert_eq!(ours.next_u32(), stock.next_u32(), "seed {seed:?}");
            }
            let mut ours = ZeroizingChaCha20::from_seed(&seed);
            let mut stock = ChaCha20Rng::from_seed(seed);
            for _ in 0..36 {
                assert_eq!(ours.next_u64(), stock.next_u64(), "seed {seed:?}");
            }
        }
    }

    #[test]
    fn drop_wipes_the_rng() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<ZeroizingChaCha20>();

        let mut rng = ManuallyDrop::new(ZeroizingChaCha20::from_seed(&[0x5a; 32]));
        let _drawn = rng.next_u32();
        let len = size_of::<ZeroizingChaCha20>();
        let ptr = std::ptr::from_mut(&mut *rng).cast::<u8>();
        let before = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
        assert!(
            before.iter().any(|byte| *byte != 0),
            "a used ChaCha RNG is not all zeros"
        );
        unsafe {
            std::ptr::drop_in_place(std::ptr::from_mut(&mut *rng));
            let after = std::slice::from_raw_parts(ptr, len);
            assert!(
                after.iter().all(|byte| *byte == 0),
                "drop left {} nonzero bytes",
                after.iter().filter(|byte| **byte != 0).count()
            );
        }
    }
}
