use crate::generated::{
    vm_gen_mba_add, vm_gen_mba_sub, vm_gen_mba_xor, vm_gen_nonlinear_zero_inline,
    vm_inline_mba_add_0, vm_inline_mba_add_1, vm_inline_mba_add_2, vm_inline_mba_sub_0,
    vm_inline_mba_sub_1, vm_inline_mba_sub_2, vm_inline_mba_xor_0, vm_inline_mba_xor_1,
    vm_mba_mask_a, vm_mba_mask_b, vm_mba_mask_c, vm_poly_decode, vm_poly_encode, vm_pred_twin_diff,
    vm_sbox_lookup, vm_wb_add_to_xor_blind, vm_wb_tbox_add_blinded, vm_wb_tbox_and_blinded,
    vm_wb_tbox_cmpge_blinded, vm_wb_tbox_or_blinded, vm_wb_tbox_sub_blinded,
    vm_wb_tbox_xor_blinded, vm_wb_xor_to_add_blind,
};

#[derive(Clone, Copy)]
pub(crate) struct EncWord {
    pub val: u64,
    pub k: u64,
    pub a0: u64,
    pub a1: u64,
    pub a1_inv: u64,
    pub a2: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct EncDomain {
    pub k: u64,
    pub a0: u64,
    pub a1: u64,
    pub a2: u64,
}

#[inline(always)]
pub(crate) fn quad_decode_blinded(w: EncWord, blind: u64) -> u64 {
    let y = core::hint::black_box(w.val ^ w.k);
    let q0 =
        w.a0.wrapping_sub(w.a1.wrapping_mul(blind))
            .wrapping_add(w.a2.wrapping_mul(blind).wrapping_mul(blind));
    let two_a2 = w.a2.wrapping_shl(1);
    let q1 = w.a1.wrapping_sub(two_a2.wrapping_mul(blind));
    let mut z = core::hint::black_box(y.wrapping_sub(q0).wrapping_mul(w.a1_inv));
    let mut u = w.a1_inv;
    for step in 0..6 {
        let fz = q0
            .wrapping_add(q1.wrapping_mul(z))
            .wrapping_add(w.a2.wrapping_mul(z).wrapping_mul(z))
            .wrapping_sub(y);
        z = core::hint::black_box(z.wrapping_sub(fz.wrapping_mul(u)));
        if step < 5 {
            let df = q1.wrapping_add(two_a2.wrapping_mul(z));
            u = u.wrapping_mul(2u64.wrapping_sub(df.wrapping_mul(u)));
        }
    }
    core::hint::black_box(z)
}

#[inline(always)]
pub(crate) fn quad_encode_from_blinded(s: u64, blind: u64, dom: EncDomain) -> u64 {
    let s = core::hint::black_box(s);
    let e0 = dom
        .a0
        .wrapping_sub(dom.a1.wrapping_mul(blind))
        .wrapping_add(dom.a2.wrapping_mul(blind).wrapping_mul(blind));
    let e1 = dom
        .a1
        .wrapping_sub(dom.a2.wrapping_shl(1).wrapping_mul(blind));
    let p = e0
        .wrapping_add(e1.wrapping_mul(s))
        .wrapping_add(dom.a2.wrapping_mul(s).wrapping_mul(s));
    core::hint::black_box(p ^ dom.k)
}

#[inline(always)]
pub(crate) fn encoded_mba_add_v0(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_a();
    let b2 = salt.rotate_left(19) ^ vm_mba_mask_b();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let s = vm_inline_mba_add_0(z1, z2);
    quad_encode_from_blinded(s, b1.wrapping_add(b2), dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_add_v1(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b2 = salt.rotate_right(13) ^ vm_mba_mask_c();
    let b1 = salt.wrapping_add(vm_mba_mask_a());
    let z2 = quad_decode_blinded(rhs, b2);
    let z1 = quad_decode_blinded(lhs, b1);
    let s = vm_inline_mba_add_1(z2, z1);
    quad_encode_from_blinded(s, b1.wrapping_add(b2), dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_add_v2(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_b();
    let b2 = salt.rotate_left(23) ^ vm_mba_mask_c();
    let b_out = salt.rotate_right(7) ^ vm_mba_mask_a();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let s = vm_wb_tbox_add_blinded(z1, b1, z2, b2, b_out) ^ vm_gen_nonlinear_zero_inline(z1, z2);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_add(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    encoded_mba_add_v0(lhs, rhs, dst, salt)
}

#[inline(always)]
pub(crate) fn encoded_mba_sub_v0(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_b();
    let b2 = salt.rotate_left(11) ^ vm_mba_mask_c();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let s = vm_inline_mba_sub_0(z1, z2);
    quad_encode_from_blinded(s, b1.wrapping_sub(b2), dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_sub_v1(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b2 = salt.rotate_right(17) ^ vm_mba_mask_a();
    let b1 = salt.wrapping_add(vm_mba_mask_b());
    let z2 = quad_decode_blinded(rhs, b2);
    let z1 = quad_decode_blinded(lhs, b1);
    let s = vm_inline_mba_sub_1(z1, z2);
    quad_encode_from_blinded(s, b1.wrapping_sub(b2), dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_sub_v2(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_c();
    let b2 = salt.rotate_left(29) ^ vm_mba_mask_a();
    let b_out = salt.rotate_right(15) ^ vm_mba_mask_b();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let s = vm_wb_tbox_sub_blinded(z1, b1, z2, b2, b_out) ^ vm_gen_nonlinear_zero_inline(z1, z2);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_sub(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    encoded_mba_sub_v0(lhs, rhs, dst, salt)
}

#[inline(always)]
pub(crate) fn encoded_mba_xor_v0(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_c();
    let b2 = salt.rotate_left(17) ^ vm_mba_mask_a();
    let b_out = salt.rotate_right(11) ^ vm_mba_mask_b();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let s = vm_wb_tbox_xor_blinded(z1, b1, z2, b2, b_out) ^ vm_gen_nonlinear_zero_inline(z1, z2);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_xor_v1(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_a();
    let b2 = salt.rotate_left(21) ^ vm_mba_mask_b();
    let m1 = salt.rotate_right(9) ^ vm_mba_mask_c();
    let m2 = salt.rotate_left(31) ^ vm_mba_mask_a();
    let b_out = salt.wrapping_add(vm_mba_mask_c());
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let u1 = vm_wb_add_to_xor_blind(z1, b1, m1);
    let u2 = vm_wb_add_to_xor_blind(z2, b2, m2);
    let u = vm_inline_mba_xor_0(u1, u2);
    let s = vm_wb_xor_to_add_blind(u, m1 ^ m2, b_out);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_xor_v2(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b2 = salt.rotate_right(19) ^ vm_mba_mask_c();
    let b1 = salt.rotate_left(7) ^ vm_mba_mask_b();
    let m2 = salt.rotate_left(13) ^ vm_mba_mask_a();
    let m1 = salt.rotate_right(25) ^ vm_mba_mask_b();
    let b_out = salt ^ vm_mba_mask_a();
    let z2 = quad_decode_blinded(rhs, b2);
    let z1 = quad_decode_blinded(lhs, b1);
    let u2 = vm_wb_add_to_xor_blind(z2, b2, m2);
    let u1 = vm_wb_add_to_xor_blind(z1, b1, m1);
    let u = vm_inline_mba_xor_1(u2, u1);
    let s = vm_wb_xor_to_add_blind(u, m1 ^ m2, b_out);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_xor(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    encoded_mba_xor_v0(lhs, rhs, dst, salt)
}

#[inline(always)]
pub(crate) fn encoded_mba_mul(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_a();
    let b2 = salt.rotate_left(23) ^ vm_mba_mask_b();
    let b_out = salt.rotate_right(13) ^ vm_mba_mask_c();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let p = core::hint::black_box(z1.wrapping_mul(z2));
    let t1 = core::hint::black_box(b2.wrapping_mul(z1));
    let t2 = core::hint::black_box(b1.wrapping_mul(z2));
    let t3 = core::hint::black_box(b1.wrapping_mul(b2).wrapping_add(b_out));
    let s0 = vm_inline_mba_sub_0(p, t1);
    let s1 = vm_inline_mba_sub_2(s0, t2);
    let s = vm_inline_mba_add_2(s1, t3);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_bit_and(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_a();
    let b2 = salt.rotate_left(15) ^ vm_mba_mask_c();
    let b_out = salt.rotate_right(5) ^ vm_mba_mask_b();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let s = vm_wb_tbox_and_blinded(z1, b1, z2, b2, b_out) ^ vm_gen_nonlinear_zero_inline(z1, z2);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_mba_bit_or(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_b();
    let b2 = salt.rotate_left(27) ^ vm_mba_mask_a();
    let b_out = salt.rotate_right(9) ^ vm_mba_mask_c();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let s = vm_wb_tbox_or_blinded(z1, b1, z2, b2, b_out) ^ vm_gen_nonlinear_zero_inline(z2, z1);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_cmpeq_v0(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_a();
    let b2 = salt.rotate_left(13) ^ vm_mba_mask_b();
    let b_out = salt.rotate_right(11) ^ vm_mba_mask_c();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let s = vm_wb_tbox_xor_blinded(z1, b1, z2, b2, b_out);
    let diff = vm_inline_mba_sub_0(s, b_out);
    let nz = (diff | diff.wrapping_neg()) >> 63;
    let mask = 0u64.wrapping_sub(nz);
    let b_eq = b_out.wrapping_add(1);
    let blinded = core::hint::black_box((b_out & mask) | (b_eq & !mask));
    quad_encode_from_blinded(blinded, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_cmpeq_v1(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b = salt.rotate_left(17) ^ vm_mba_mask_c();
    let b_out = salt ^ vm_mba_mask_a();
    let z1 = quad_decode_blinded(lhs, b);
    let z2 = quad_decode_blinded(rhs, b);
    let diff = vm_inline_mba_sub_1(z1, z2);
    let nz = (diff | diff.wrapping_neg()) >> 63;
    let mask = 0u64.wrapping_sub(nz);
    let b_eq = b_out.wrapping_add(1);
    let blinded = core::hint::black_box((b_out & mask) | (b_eq & !mask));
    quad_encode_from_blinded(blinded, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_cmpeq_v2(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b = salt.rotate_right(21) ^ vm_mba_mask_b();
    let b_out = salt.rotate_left(9) ^ vm_mba_mask_c();
    let z2 = quad_decode_blinded(rhs, b);
    let z1 = quad_decode_blinded(lhs, b);
    let lo_diff = (z1 as u32) ^ (z2 as u32);
    let hi_diff = ((z1 >> 32) as u32) ^ ((z2 >> 32) as u32);
    let diff = ((lo_diff | hi_diff) as u64) ^ vm_gen_nonlinear_zero_inline(z1, z2);
    let nz = (diff | diff.wrapping_neg()) >> 63;
    let mask = 0u64.wrapping_sub(nz);
    let b_eq = b_out.wrapping_add(1);
    let blinded = core::hint::black_box((b_out & mask) | (b_eq & !mask));
    quad_encode_from_blinded(blinded, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_cmpge_v0(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt ^ vm_mba_mask_b();
    let b2 = salt.rotate_left(19) ^ vm_mba_mask_c();
    let b_out = salt.rotate_right(7) ^ vm_mba_mask_a();
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let blinded = vm_wb_tbox_cmpge_blinded(z1, b1, z2, b2, b_out);
    quad_encode_from_blinded(blinded, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_cmpge_v1(lhs: EncWord, rhs: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b1 = salt.rotate_right(13) ^ vm_mba_mask_c();
    let b2 = salt.rotate_left(5) ^ vm_mba_mask_a();
    let b_out = salt.wrapping_add(vm_mba_mask_b());
    let z1 = quad_decode_blinded(lhs, b1);
    let z2 = quad_decode_blinded(rhs, b2);
    let blinded =
        vm_wb_tbox_cmpge_blinded(z1, b1, z2, b2, b_out) ^ vm_gen_nonlinear_zero_inline(z1, z2);
    quad_encode_from_blinded(blinded, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_rotl_v0(src: EncWord, bits: u32, dst: EncDomain, salt: u64) -> u64 {
    let b = salt ^ vm_mba_mask_a();
    let m = salt.rotate_left(17) ^ vm_mba_mask_b();
    let b_out = salt.rotate_right(11) ^ vm_mba_mask_c();
    let z = quad_decode_blinded(src, b);
    let u = vm_wb_add_to_xor_blind(z, b, m);
    let u_rot = core::hint::black_box(u.rotate_left(bits));
    let m_rot = core::hint::black_box(m.rotate_left(bits));
    let s =
        vm_wb_xor_to_add_blind(u_rot, m_rot, b_out) ^ vm_gen_nonlinear_zero_inline(u_rot, m_rot);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_rotl_v1(src: EncWord, bits: u32, dst: EncDomain, salt: u64) -> u64 {
    let b = salt.rotate_right(9) ^ vm_mba_mask_b();
    let m = salt.rotate_left(23) ^ vm_mba_mask_c();
    let b_out = salt ^ vm_mba_mask_a();
    let z = quad_decode_blinded(src, b);
    let u = vm_wb_add_to_xor_blind(z, b, m);
    let rbits = (64u32.wrapping_sub(bits)) & 63;
    let u_rot = core::hint::black_box(u.rotate_right(rbits));
    let m_rot = core::hint::black_box(m.rotate_right(rbits));
    let s = vm_wb_xor_to_add_blind(u_rot, m_rot, b_out);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_rotl_v2(src: EncWord, bits: u32, dst: EncDomain, salt: u64) -> u64 {
    let b = salt.rotate_left(13) ^ vm_mba_mask_c();
    let m = salt.rotate_right(19) ^ vm_mba_mask_a();
    let b_out = salt.wrapping_add(vm_mba_mask_b());
    let z = quad_decode_blinded(src, b);
    let u = vm_wb_add_to_xor_blind(z, b, m);
    let nz_mask = 0u64.wrapping_sub(u64::from(bits != 0));
    let rbits = (64u32.wrapping_sub(bits)) & 63;
    let u_rot = core::hint::black_box((u << bits) | ((u >> rbits) & nz_mask));
    let m_rot = core::hint::black_box((m << bits) | ((m >> rbits) & nz_mask));
    let s = vm_wb_xor_to_add_blind(u_rot, m_rot, b_out);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_shr(src: EncWord, bits: u32, dst: EncDomain, salt: u64) -> u64 {
    let b = salt ^ vm_mba_mask_c();
    let m = salt.rotate_left(29) ^ vm_mba_mask_a();
    let b_out = salt.rotate_right(15) ^ vm_mba_mask_b();
    let z = quad_decode_blinded(src, b);
    let u = vm_wb_add_to_xor_blind(z, b, m);
    let u_sh = core::hint::black_box(u.wrapping_shr(bits));
    let m_sh = core::hint::black_box(m.wrapping_shr(bits));
    let s = vm_wb_xor_to_add_blind(u_sh, m_sh, b_out);
    quad_encode_from_blinded(s, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_select(
    cond: EncWord,
    if_true: EncWord,
    if_false: EncWord,
    dst: EncDomain,
    salt: u64,
) -> u64 {
    let b_c = salt ^ vm_mba_mask_a();
    let b_out = salt.rotate_left(21) ^ vm_mba_mask_c();
    let z_c = quad_decode_blinded(cond, b_c);
    let diff = vm_inline_mba_xor_0(z_c, b_c);
    let nz = (diff | diff.wrapping_neg()) >> 63;
    let mask = 0u64.wrapping_sub(nz);
    let za = quad_decode_blinded(if_true, b_out);
    let zb = quad_decode_blinded(if_false, b_out);
    let chosen = core::hint::black_box((za & mask) | (zb & !mask));
    quad_encode_from_blinded(chosen, b_out, dst)
}

#[inline(always)]
pub(crate) fn encoded_is_zero_blinded(w: EncWord, salt: u64) -> u64 {
    let b = salt ^ vm_mba_mask_a();
    let m = salt.rotate_left(17) ^ vm_mba_mask_b();
    let z = quad_decode_blinded(w, b);
    let u = vm_wb_add_to_xor_blind(z, b, m);
    let diff = vm_inline_mba_xor_0(u, m);
    core::hint::black_box(((diff | diff.wrapping_neg()) >> 63) ^ 1)
}

#[inline(always)]
pub(crate) fn encoded_is_nonzero_blinded(w: EncWord, salt: u64) -> u64 {
    let b = salt.rotate_right(13) ^ vm_mba_mask_c();
    let z = quad_decode_blinded(w, b);
    let diff = vm_inline_mba_sub_0(z, b);
    core::hint::black_box((diff | diff.wrapping_neg()) >> 63)
}

#[inline(always)]
pub(crate) fn encoded_sbox_mix(src: EncWord, dst: EncDomain, salt: u64) -> u64 {
    let b = salt ^ vm_mba_mask_b();
    let m = salt.rotate_left(11) ^ vm_mba_mask_a();
    let m_out = salt.rotate_right(17) ^ vm_mba_mask_c();
    let b_out = salt.wrapping_add(vm_mba_mask_a());
    let z = quad_decode_blinded(src, b);
    let u = vm_wb_add_to_xor_blind(z, b, m);
    let mut acc_xor = 0u64;
    for byte_idx in 0..8u32 {
        let sh = byte_idx * 8;
        let b_in = ((u >> sh) as u8) ^ ((m >> sh) as u8);
        let b_sb = vm_sbox_lookup(b_in) ^ ((m_out >> sh) as u8);
        acc_xor |= (b_sb as u64) << sh;
    }
    let s = vm_wb_xor_to_add_blind(core::hint::black_box(acc_xor), m_out, b_out);
    quad_encode_from_blinded(s, b_out, dst)
}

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
pub fn mba_sub(x: u64, y: u64) -> u64 {
    vm_gen_mba_sub(x, y)
}

#[inline(never)]
pub fn mba_xor(x: u64, y: u64) -> u64 {
    vm_gen_mba_xor(x, y)
}

#[inline(never)]
pub fn mba_mul(x: u64, y: u64) -> u64 {
    let x = core::hint::black_box(x);
    let y = core::hint::black_box(y);
    let m = vm_mba_mask_a();
    let k = vm_mba_mask_b();
    let xm = vm_inline_mba_add_0(x, m);
    let yk = vm_inline_mba_add_1(y, k);
    let prod = core::hint::black_box(xm.wrapping_mul(yk));
    let t1 = core::hint::black_box(m.wrapping_mul(y));
    let t2 = core::hint::black_box(k.wrapping_mul(x));
    let t3 = core::hint::black_box(m.wrapping_mul(k));
    let s0 = vm_inline_mba_sub_0(prod, t1);
    let s1 = vm_inline_mba_sub_1(s0, t2);
    let unblinded = vm_inline_mba_sub_2(s1, t3);
    core::hint::black_box(unblinded ^ vm_gen_nonlinear_zero_inline(x, y))
}

#[inline(never)]
pub fn mba_opaque_true(x: u64) -> u64 {
    let x = core::hint::black_box(x);
    let c = vm_mba_mask_c() | 1;
    let nz = vm_gen_nonlinear_zero_inline(x, c);
    let d = vm_pred_twin_diff(x);
    let twin_ok = (d | d.wrapping_neg()) >> 63;
    let combined = core::hint::black_box(nz | (twin_ok ^ 1));
    ct_eq(combined, 0)
}

#[inline(never)]
pub fn ct_eq(a: u64, b: u64) -> u64 {
    let diff = vm_inline_mba_xor_0(a, b);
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

    fn mod_inv_test(a: u64) -> u64 {
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(inv)));
        }
        inv
    }

    fn make_word(val: u64, seed: u64) -> EncWord {
        let k = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(13);
        let a0 = k.wrapping_add(0xD1B5_4A32_D192_ED03);
        let a1 = (a0.wrapping_mul(0xBF58_476D_1CE4_E5B9)) | 1;
        let a1_inv = mod_inv_test(a1);
        let a2 = (a1.rotate_left(17) & !3) | 4;
        let enc = a0
            .wrapping_add(a1.wrapping_mul(val))
            .wrapping_add(a2.wrapping_mul(val).wrapping_mul(val))
            ^ k;
        EncWord {
            val: enc,
            k,
            a0,
            a1,
            a1_inv,
            a2,
        }
    }

    fn make_dom(seed: u64) -> (EncDomain, u64) {
        let k = seed.wrapping_mul(0x94D0_49BB_1331_11EB);
        let a0 = k.rotate_left(7);
        let a1 = a0 | 1;
        let a1_inv = mod_inv_test(a1);
        let a2 = (k.rotate_right(11) & !3) | 4;
        (EncDomain { k, a0, a1, a2 }, a1_inv)
    }

    fn decode_dom(enc: u64, dom: EncDomain, a1_inv: u64) -> u64 {
        let w = EncWord {
            val: enc,
            k: dom.k,
            a0: dom.a0,
            a1: dom.a1,
            a1_inv,
            a2: dom.a2,
        };
        quad_decode_blinded(w, 0)
    }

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
            assert_eq!(mba_sub(x, y), x.wrapping_sub(y));
            assert_eq!(mba_xor(x, y), x ^ y);
            assert_eq!(mba_mul(x, y), x.wrapping_mul(y));
            assert_eq!(ct_eq(x, y), u64::from(x == y));
            assert_eq!(ct_ge(x, y), u64::from(x >= y));
            assert_eq!(mba_opaque_true(x), 1);
            assert_eq!(mba_opaque_true(y), 1);
        }
        assert_eq!(ct_select(1, 0xAA, 0xBB), 0xAA);
        assert_eq!(ct_select(0, 0xAA, 0xBB), 0xBB);
    }

    #[test]
    fn encoded_domain_mba_and_tbox_helpers_match_exact_arithmetic() {
        let mut s = 0x4242_1337_CAFE_BABEu64;
        let mut next = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            s
        };

        let edges = [
            (0u64, 0u64),
            (0, u64::MAX),
            (u64::MAX, 1),
            (u64::MAX, u64::MAX),
            (0x8000_0000_0000_0000, 0x7FFF_FFFF_FFFF_FFFF),
            (0xF0F0_F0F0_0F0F_0F0F, 0x0F0F_0F0F_F0F0_F0F0),
        ];

        for (i, &(x, y)) in edges.iter().enumerate() {
            let wx = make_word(x, (i as u64) + 1);
            let wy = make_word(y, (i as u64) + 100);
            let (dom, inv) = make_dom((i as u64) + 500);
            let salt = next();
            assert_eq!(
                decode_dom(encoded_mba_add(wx, wy, dom, salt), dom, inv),
                x.wrapping_add(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_add_v1(wx, wy, dom, salt), dom, inv),
                x.wrapping_add(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_add_v2(wx, wy, dom, salt), dom, inv),
                x.wrapping_add(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_sub(wx, wy, dom, salt), dom, inv),
                x.wrapping_sub(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_sub_v1(wx, wy, dom, salt), dom, inv),
                x.wrapping_sub(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_sub_v2(wx, wy, dom, salt), dom, inv),
                x.wrapping_sub(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_xor(wx, wy, dom, salt), dom, inv),
                x ^ y
            );
            assert_eq!(
                decode_dom(encoded_mba_xor_v1(wx, wy, dom, salt), dom, inv),
                x ^ y
            );
            assert_eq!(
                decode_dom(encoded_mba_xor_v2(wx, wy, dom, salt), dom, inv),
                x ^ y
            );
            assert_eq!(
                decode_dom(encoded_mba_mul(wx, wy, dom, salt), dom, inv),
                x.wrapping_mul(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_bit_and(wx, wy, dom, salt), dom, inv),
                x & y
            );
            assert_eq!(
                decode_dom(encoded_mba_bit_or(wx, wy, dom, salt), dom, inv),
                x | y
            );
            assert_eq!(
                decode_dom(encoded_cmpeq_v0(wx, wy, dom, salt), dom, inv),
                u64::from(x == y)
            );
            assert_eq!(
                decode_dom(encoded_cmpeq_v1(wx, wy, dom, salt), dom, inv),
                u64::from(x == y)
            );
            assert_eq!(
                decode_dom(encoded_cmpeq_v2(wx, wy, dom, salt), dom, inv),
                u64::from(x == y)
            );
            assert_eq!(decode_dom(encoded_cmpeq_v0(wx, wx, dom, salt), dom, inv), 1);
            assert_eq!(decode_dom(encoded_cmpeq_v1(wx, wx, dom, salt), dom, inv), 1);
            assert_eq!(decode_dom(encoded_cmpeq_v2(wx, wx, dom, salt), dom, inv), 1);
            assert_eq!(
                decode_dom(encoded_cmpge_v0(wx, wy, dom, salt), dom, inv),
                u64::from(x >= y)
            );
            assert_eq!(
                decode_dom(encoded_cmpge_v1(wx, wy, dom, salt), dom, inv),
                u64::from(x >= y)
            );
            assert_eq!(
                decode_dom(encoded_rotl_v0(wx, 17, dom, salt), dom, inv),
                x.rotate_left(17)
            );
            assert_eq!(
                decode_dom(encoded_rotl_v1(wx, 0, dom, salt), dom, inv),
                x.rotate_left(0)
            );
            assert_eq!(
                decode_dom(encoded_rotl_v2(wx, 63, dom, salt), dom, inv),
                x.rotate_left(63)
            );
            assert_eq!(
                decode_dom(encoded_shr(wx, 13, dom, salt), dom, inv),
                x.wrapping_shr(13)
            );
            assert_eq!(
                decode_dom(encoded_select(wx, wy, wx, dom, salt), dom, inv),
                if x != 0 { y } else { x }
            );
            assert_eq!(encoded_is_zero_blinded(wx, salt), u64::from(x == 0));
            assert_eq!(encoded_is_nonzero_blinded(wx, salt), u64::from(x != 0));
            let mut sb = x.to_le_bytes();
            for b in &mut sb {
                *b = vm_sbox_lookup(*b);
            }
            assert_eq!(
                decode_dom(encoded_sbox_mix(wx, dom, salt), dom, inv),
                u64::from_le_bytes(sb)
            );
        }

        for i in 0..256u64 {
            let x = next();
            let y = next();
            let wx = make_word(x, i.wrapping_mul(3) + 1);
            let wy = make_word(y, i.wrapping_mul(7) + 2);
            let (dom, inv) = make_dom(i.wrapping_mul(11) + 5);
            let salt = next();
            assert_eq!(
                decode_dom(encoded_mba_add_v0(wx, wy, dom, salt), dom, inv),
                x.wrapping_add(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_add_v1(wx, wy, dom, salt), dom, inv),
                x.wrapping_add(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_add_v2(wx, wy, dom, salt), dom, inv),
                x.wrapping_add(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_sub_v0(wx, wy, dom, salt), dom, inv),
                x.wrapping_sub(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_sub_v1(wx, wy, dom, salt), dom, inv),
                x.wrapping_sub(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_sub_v2(wx, wy, dom, salt), dom, inv),
                x.wrapping_sub(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_xor_v0(wx, wy, dom, salt), dom, inv),
                x ^ y
            );
            assert_eq!(
                decode_dom(encoded_mba_xor_v1(wx, wy, dom, salt), dom, inv),
                x ^ y
            );
            assert_eq!(
                decode_dom(encoded_mba_xor_v2(wx, wy, dom, salt), dom, inv),
                x ^ y
            );
            assert_eq!(
                decode_dom(encoded_mba_mul(wx, wy, dom, salt), dom, inv),
                x.wrapping_mul(y)
            );
            assert_eq!(
                decode_dom(encoded_mba_bit_and(wx, wy, dom, salt), dom, inv),
                x & y
            );
            assert_eq!(
                decode_dom(encoded_mba_bit_or(wx, wy, dom, salt), dom, inv),
                x | y
            );
        }
    }
}
