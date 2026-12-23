use crate::generated::{
    vm_gen_mba_add, vm_gen_mba_add_alt, vm_gen_mba_sub, vm_gen_mba_xor, vm_gen_mba_xor_alt,
    vm_gen_nonlinear_zero, vm_mba_mask_a, vm_mba_mask_b, vm_mba_mask_c, vm_poly_decode,
    vm_poly_encode,
};

#[inline(never)]
pub fn mba_poly_encode(x: u64) -> u64 {
    vm_poly_encode(x)
}

#[inline(never)]
pub fn mba_poly_decode(y: u64) -> u64 {
    vm_poly_decode(y)
}

#[inline(never)]
pub fn mba_add(x: u64, y: u64) -> u64 {
    vm_gen_mba_add(x, y)
}

#[inline(never)]
pub(crate) fn mba_add_alt(x: u64, y: u64) -> u64 {
    vm_gen_mba_add_alt(x, y)
}

#[inline(never)]
pub fn mba_sub(x: u64, y: u64) -> u64 {
    vm_gen_mba_sub(x, y)
}

#[inline(never)]
pub fn mba_xor(x: u64, y: u64) -> u64 {
    vm_gen_mba_xor(x, y)
}

#[inline(never)]
pub(crate) fn mba_xor_alt(x: u64, y: u64) -> u64 {
    vm_gen_mba_xor_alt(x, y)
}

#[inline(never)]
pub fn mba_mul(x: u64, y: u64) -> u64 {
    // Blinded commutative-ring multiplication mod 2^64:
    // (x + m) * (y + k) - m*y - k*x - m*k == x * y (mod 2^64)
    let x = core::hint::black_box(x);
    let y = core::hint::black_box(y);
    let m = vm_mba_mask_a();
    let k = vm_mba_mask_b();
    let xm = mba_add(x, m);
    let yk = mba_add(y, k);
    let prod = core::hint::black_box(xm.wrapping_mul(yk));
    let t1 = core::hint::black_box(m.wrapping_mul(y));
    let t2 = core::hint::black_box(k.wrapping_mul(x));
    let t3 = core::hint::black_box(m.wrapping_mul(k));
    let unblinded = mba_sub(mba_sub(mba_sub(prod, t1), t2), t3);
    let enc = vm_poly_encode(core::hint::black_box(unblinded));
    let dec = vm_poly_decode(core::hint::black_box(enc));
    core::hint::black_box(dec ^ vm_gen_nonlinear_zero(x, y))
}

#[inline(never)]
pub(crate) fn mba_bit_and(x: u64, y: u64) -> u64 {
    // (x | y) - (x ^ y) == x & y
    let x = core::hint::black_box(x);
    let y = core::hint::black_box(y);
    let b_or = core::hint::black_box(x | y);
    let b_xor = mba_xor(x, y);
    let res = mba_sub(b_or, b_xor);
    core::hint::black_box(res ^ vm_gen_nonlinear_zero(x, y))
}

#[inline(never)]
pub(crate) fn mba_bit_or(x: u64, y: u64) -> u64 {
    // (x ^ y) + (x & y) == x | y
    let x = core::hint::black_box(x);
    let y = core::hint::black_box(y);
    let b_xor = mba_xor(x, y);
    let b_and = core::hint::black_box(x & y);
    let res = mba_add(b_xor, b_and);
    core::hint::black_box(res ^ vm_gen_nonlinear_zero(y, x))
}

#[inline(never)]
pub fn mba_opaque_true(x: u64) -> u64 {
    let x = core::hint::black_box(x);
    let c = vm_mba_mask_c();
    let nz = vm_gen_nonlinear_zero(x, c);
    let identity_zero = mba_xor(mba_add(x, c), mba_add(c, x));
    let poly_zero = vm_poly_decode(core::hint::black_box(vm_poly_encode(x))) ^ x;
    ct_eq(core::hint::black_box(nz | identity_zero | poly_zero), 0)
}

#[inline(never)]
pub fn ct_eq(a: u64, b: u64) -> u64 {
    let diff = mba_xor(a, b);
    let nz = (diff | diff.wrapping_neg()) >> 63;
    core::hint::black_box(nz ^ 1)
}

#[inline(never)]
pub fn ct_ge(a: u64, b: u64) -> u64 {
    let a = core::hint::black_box(a);
    let b = core::hint::black_box(b);
    let (_, borrow) = a.overflowing_sub(b);
    core::hint::black_box(u64::from(!borrow))
}

#[inline(never)]
pub fn ct_select(cond: u64, if_true: u64, if_false: u64) -> u64 {
    let cond = core::hint::black_box(cond);
    let bit = (cond | cond.wrapping_neg()) >> 63;
    let mask = 0u64.wrapping_sub(bit);
    core::hint::black_box((if_true & mask) | (if_false & !mask))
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
            (u64::MAX, u64::MAX),
            (0xDEAD_BEEF_CAFE_BABE, 0x1337_4242_9999_AAAA),
            (0x8000_0000_0000_0000, 0x8000_0000_0000_0000),
        ] {
            assert_eq!(mba_poly_decode(mba_poly_encode(x)), x);
            assert_eq!(mba_poly_decode(mba_poly_encode(y)), y);
            assert_eq!(mba_add(x, y), x.wrapping_add(y));
            assert_eq!(mba_add_alt(x, y), x.wrapping_add(y));
            assert_eq!(mba_sub(x, y), x.wrapping_sub(y));
            assert_eq!(mba_xor(x, y), x ^ y);
            assert_eq!(mba_xor_alt(x, y), x ^ y);
            assert_eq!(mba_mul(x, y), x.wrapping_mul(y));
            assert_eq!(mba_bit_and(x, y), x & y);
            assert_eq!(mba_bit_or(x, y), x | y);
            assert_eq!(ct_eq(x, y), u64::from(x == y));
            assert_eq!(ct_ge(x, y), u64::from(x >= y));
            assert_eq!(mba_opaque_true(x), 1);
            assert_eq!(mba_opaque_true(y), 1);
        }
        assert_eq!(ct_select(1, 0xAA, 0xBB), 0xAA);
        assert_eq!(ct_select(0, 0xAA, 0xBB), 0xBB);
    }
}
