//! `glibc::required` over damaged copies of the test's own executable: 3,000 copies with
//! 1–8 random bytes changed and 200 cut short never panic or hang, and each comes back with an
//! answer. Damage may legitimately name another version (the bytes say so), so the test
//! proves only that the reader always returns, which is what it must do on any file.

use gshank_parse::glibc::{self, Need};

/// A small xorshift RNG.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x % n
    }
}

#[test]
fn three_thousand_damaged_copies_never_panic_or_hang() {
    let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    // The test's own binary is dynamically linked, so the damage is measured against a real
    // glibc need, not against `Need::None`.
    assert!(matches!(glibc::required(&me), Ok(Need::Glibc((2, _)))), "the baseline is a glibc need: {:?}", glibc::required(&me));
    let mut rng = Rng(0x2b00_2000_0000_0007);
    for i in 0..3_000 {
        let mut v = me.clone();
        // The module's own section reader gives names, not offsets, so the half aimed at
        // `.gnu.version_r` falls back to the first 64 kB; the other half is anywhere.
        let lo = if i % 2 == 0 { (me.len() as u64).min(65_536) } else { me.len() as u64 };
        for _ in 0..1 + rng.below(8) {
            v[rng.below(lo) as usize] ^= 1u8 << (1 + rng.below(7));
        }
        // No panic, no hang (the whole test stays far under 60 s).
        let _ = glibc::required(&v);
    }
    for _ in 0..200 {
        let at = 1 + rng.below(me.len() as u64) as usize;
        let _ = glibc::required(&me[..at]);
    }
}
