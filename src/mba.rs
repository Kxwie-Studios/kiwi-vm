use crate::generated::{
    vm_mba_mask_a, vm_mba_mask_b, vm_mba_mask_c, vm_poly_a, vm_poly_a_inv, vm_poly_c,
};

#[inline(always)]
fn nonlinear_zero(x: u64, y: u64) -> u64 {
    let p1 = x.wrapping_mul(x.wrapping_add(1)) & 1;
    let p2 = y.wrapping_mul(y.wrapping_add(1)) & 1;
    let qr_lhs = x.wrapping_mul(x) & 7;
    let qr_rhs = y.wrapping_mul(y).wrapping_mul(7).wrapping_sub(1) & 7;
    let qr_eq = ct_eq_raw(qr_lhs, qr_rhs);
    core::hint::black_box(p1 | p2 | qr_eq)
}

#[inline(always)]
fn ct_eq_raw(a: u64, b: u64) -> u64 {
    let diff = a ^ b;
    let nz = (diff | diff.wrapping_neg()) >> 63;
    nz ^ 1
}

#[inline(never)]
pub fn mba_add(x: u64, y: u64) -> u64 {
    let m = vm_mba_mask_a();
    let pa = vm_poly_a();
    let pa_inv = vm_poly_a_inv();
    let pc = vm_poly_c();

    let t1 = (x ^ y).wrapping_add((x & y).wrapping_shl(1));
    let blended = (t1 ^ m)
        .wrapping_add((t1 & m).wrapping_shl(1))
        .wrapping_sub(m);
    let encoded = blended.wrapping_mul(pa).wrapping_add(pc);
    let decoded = encoded.wrapping_sub(pc).wrapping_mul(pa_inv);
    decoded ^ nonlinear_zero(x, y)
}

#[inline(never)]
pub fn mba_sub(x: u64, y: u64) -> u64 {
    let inv_y = !y;
    let step1 = (x ^ inv_y).wrapping_add((x & inv_y).wrapping_shl(1));
    mba_add(step1, 1)
}

#[inline(never)]
pub fn mba_xor(x: u64, y: u64) -> u64 {
    let k = vm_mba_mask_b();
    let pa = vm_poly_a();
    let pa_inv = vm_poly_a_inv();
    let a = (x | y).wrapping_sub(x & y);
    let b = (a | k).wrapping_sub(a & k);
    let c = (b | k).wrapping_sub(b & k);
    let enc = c.wrapping_mul(pa);
    enc.wrapping_mul(pa_inv) ^ nonlinear_zero(y, x)
}

#[inline(never)]
pub fn mba_opaque_true(x: u64) -> u64 {
    let c = vm_mba_mask_c();
    let nz = nonlinear_zero(x, c);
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
