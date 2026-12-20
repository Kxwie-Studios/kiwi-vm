use crate::generated::{
    vm_gen_mba_add, vm_gen_mba_xor, vm_gen_nonlinear_zero, vm_mba_mask_c,
};

#[inline(never)]
pub fn mba_add(x: u64, y: u64) -> u64 {
    vm_gen_mba_add(x, y)
}

#[inline(never)]
pub fn mba_sub(x: u64, y: u64) -> u64 {
    let inv_y = !y;
    let step1 = (x ^ inv_y).wrapping_add((x & inv_y).wrapping_shl(1));
    mba_add(step1, 1)
}

#[inline(never)]
pub fn mba_xor(x: u64, y: u64) -> u64 {
    vm_gen_mba_xor(x, y)
}

#[inline(never)]
pub fn mba_opaque_true(x: u64) -> u64 {
    let c = vm_mba_mask_c();
    let nz = vm_gen_nonlinear_zero(x, c);
    let identity_zero = mba_xor(mba_add(x, c), mba_add(c, x));
    ct_eq(nz | identity_zero, 0)
}

#[inline(never)]
pub fn ct_eq(a: u64, b: u64) -> u64 {
    let diff = mba_xor(a, b);
    let nz = (diff | diff.wrapping_neg()) >> 63;
    nz ^ 1
}

#[inline(never)]
pub fn ct_ge(a: u64, b: u64) -> u64 {
    let (_, borrow) = a.overflowing_sub(b);
    u64::from(!borrow)
}

#[inline(never)]
pub fn ct_select(cond: u64, if_true: u64, if_false: u64) -> u64 {
    let bit = (cond | cond.wrapping_neg()) >> 63;
    let mask = 0u64.wrapping_sub(bit);
    (if_true & mask) | (if_false & !mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mba_and_opaque_predicates_hold() {
        for &(x, y) in &[
            (0u64, 0u64),
            (1, 2),
            (u64::MAX, 1),
            (0xDEAD_BEEF_CAFE_BABE, 0x1337_4242_9999_AAAA),
            (0x8000_0000_0000_0000, 0x8000_0000_0000_0000),
        ] {
            assert_eq!(mba_add(x, y), x.wrapping_add(y));
            assert_eq!(mba_sub(x, y), x.wrapping_sub(y));
            assert_eq!(mba_xor(x, y), x ^ y);
            assert_eq!(ct_eq(x, y), u64::from(x == y));
            assert_eq!(ct_ge(x, y), u64::from(x >= y));
            assert_eq!(mba_opaque_true(x), 1);
            assert_eq!(mba_opaque_true(y), 1);
        }
        assert_eq!(ct_select(1, 0xAA, 0xBB), 0xAA);
        assert_eq!(ct_select(0, 0xAA, 0xBB), 0xBB);
    }
}
