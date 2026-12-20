use std::collections::hash_map::RandomState;
use std::env;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

struct BuildRng {
    key: [u8; 32],
    counter: u64,
}

impl BuildRng {
    fn from_material(secret: Option<&str>, seed: u64) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(b"kiwi-vm-build-rng-v1.1");
        if let Some(s) = secret {
            h.update(&(s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        h.update(&seed.to_le_bytes());
        Self {
            key: *h.finalize().as_bytes(),
            counter: 0,
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        let out = h.finalize();
        u64::from_le_bytes(out.as_bytes()[0..8].try_into().unwrap())
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn next_odd_u64(&mut self) -> u64 {
        self.next_u64() | 0x0001_0001_0001_0001
    }

    fn next_range(&mut self, lo: u32, hi_inclusive: u32) -> u32 {
        let span = (hi_inclusive - lo + 1) as u64;
        lo + (self.next_u64() % span) as u32
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = (self.next_u64() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }
}

fn mod_inv_u64(a: u64) -> u64 {
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(inv)));
    }
    debug_assert_eq!(a.wrapping_mul(inv), 1);
    inv
}

struct KeystreamSpec {
    variant: u8,
    weyl: u64,
    mul1: u64,
    mul2: u64,
    fb_mul: u64,
    pc_rot: u32,
    s1: u32,
    s2: u32,
    s3: u32,
}

impl KeystreamSpec {
    fn random(rng: &mut BuildRng) -> Self {
        Self {
            variant: (rng.next_u64() % 4) as u8,
            weyl: rng.next_odd_u64(),
            mul1: rng.next_odd_u64(),
            mul2: rng.next_odd_u64(),
            fb_mul: rng.next_odd_u64(),
            pc_rot: rng.next_range(5, 59),
            s1: rng.next_range(23, 33),
            s2: rng.next_range(21, 31),
            s3: rng.next_range(25, 35),
        }
    }

    fn advance(&self, state: &mut u64, pc: u64, cipher_feedback: u8) -> u8 {
        let fb = (cipher_feedback as u64).wrapping_mul(self.fb_mul);
        let mut z = match self.variant {
            0 => state
                .wrapping_add(self.weyl)
                .wrapping_add(pc.rotate_left(self.pc_rot))
                ^ fb,
            1 => (*state ^ pc.rotate_left(self.pc_rot))
                .wrapping_add(self.weyl)
                .wrapping_add(fb),
            2 => state
                .wrapping_add(fb)
                .rotate_left(self.pc_rot)
                ^ self.weyl.wrapping_add(pc),
            _ => (state.wrapping_add(self.weyl) ^ fb)
                .wrapping_add(pc.rotate_right(self.pc_rot)),
        };
        z = (z ^ (z >> self.s1)).wrapping_mul(self.mul1);
        z = (z ^ (z >> self.s2)).wrapping_mul(self.mul2);
        *state = z ^ (z >> self.s3);
        (*state & 0xFF) as u8
    }

    fn emit_code(&self, out: &mut String) {
        let init_expr = match self.variant {
            0 => format!(
                "state.wrapping_add(0x{:016X}).wrapping_add(pc.rotate_left({})) ^ fb",
                self.weyl, self.pc_rot
            ),
            1 => format!(
                "(*state ^ pc.rotate_left({})).wrapping_add(0x{:016X}).wrapping_add(fb)",
                self.pc_rot, self.weyl
            ),
            2 => format!(
                "state.wrapping_add(fb).rotate_left({}) ^ 0x{:016X}u64.wrapping_add(pc)",
                self.pc_rot, self.weyl
            ),
            _ => format!(
                "(state.wrapping_add(0x{:016X}) ^ fb).wrapping_add(pc.rotate_right({}))",
                self.weyl, self.pc_rot
            ),
        };
        out.push_str(&format!(
            "#[inline]\npub fn vm_advance_keystream(state: &mut u64, pc: u64, cipher_feedback: u8) -> u8 {{\n\
             \tlet fb = (cipher_feedback as u64).wrapping_mul(0x{:016X});\n\
             \tlet mut z = {init_expr};\n\
             \tz = (z ^ (z >> {})).wrapping_mul(0x{:016X});\n\
             \tz = (z ^ (z >> {})).wrapping_mul(0x{:016X});\n\
             \t*state = z ^ (z >> {});\n\
             \t(*state & 0xFF) as u8\n\
             }}\n",
            self.fb_mul, self.s1, self.mul1, self.s2, self.mul2, self.s3
        ));
    }
}

fn derive_build_seed(secret: Option<&str>) -> u64 {
    if let Ok(raw) = env::var("KIWI_VM_BUILD_SEED") {
        let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
        if let Ok(parsed) = u64::from_str_radix(trimmed, 16) {
            return parsed;
        }
    }
    if let Some(s) = secret {
        let h = blake3::hash(s.as_bytes());
        return u64::from_le_bytes(h.as_bytes()[0..8].try_into().unwrap());
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0xCAFE_BABE_DEAD_BEEF);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(nanos);
    h.write_u32(std::process::id());
    h.finish() ^ nanos.rotate_left(17)
}

#[derive(Clone, Copy)]
enum BuildIr {
    LoadImm(u8, u64),
    LoadInput(u8, u8),
    MbaAdd(u8, u8, u8),
    MbaXor(u8, u8, u8),
    Rotl(u8, u8, u8),
    CmpEq(u8, u8, u8),
    CmpGe(u8, u8, u8),
    FoldTrace(u8),
    AssertZero(u8, u64),
    AssertNonZero(u8, u64),
    MixSbox(u8, u8),
    Push(u8),
    Pop(u8),
    VerifySelf,
    OpaqueGuard(u8),
    FinalizeProof,
    Halt,
}

fn emit_split_u64(out: &mut String, fn_name: &str, val: u64, rng: &mut BuildRng) {
    let scheme = (rng.next_u64() % 4) as u8;
    let upper = fn_name.to_ascii_uppercase();
    match scheme {
        0 => {
            let b = rng.next_u64();
            let c = rng.next_u64();
            let r = rng.next_range(3, 61);
            let a = (val ^ c).rotate_left(r) ^ b;
            out.push_str(&format!("const {upper}_S0: u64 = 0x{a:016X};\n"));
            out.push_str(&format!("const {upper}_S1: u64 = 0x{b:016X};\n"));
            out.push_str(&format!("const {upper}_S2: u64 = 0x{c:016X};\n"));
            out.push_str(&format!(
                "#[inline(always)]\npub fn {fn_name}() -> u64 {{\n\
                 \tlet s0 = unsafe {{ core::ptr::read_volatile(&{upper}_S0) }};\n\
                 \tlet s1 = unsafe {{ core::ptr::read_volatile(&{upper}_S1) }};\n\
                 \tlet s2 = unsafe {{ core::ptr::read_volatile(&{upper}_S2) }};\n\
                 \tcore::hint::black_box((s0 ^ s1).rotate_right({r}) ^ s2)\n\
                 }}\n"
            ));
        }
        1 => {
            let m = rng.next_odd_u64();
            let inv = mod_inv_u64(m);
            let b = rng.next_u64();
            let c = rng.next_u64();
            let a = (val ^ b).wrapping_mul(m).wrapping_add(c);
            out.push_str(&format!("const {upper}_S0: u64 = 0x{a:016X};\n"));
            out.push_str(&format!("const {upper}_S1: u64 = 0x{b:016X};\n"));
            out.push_str(&format!("const {upper}_S2: u64 = 0x{c:016X};\n"));
            out.push_str(&format!(
                "#[inline(always)]\npub fn {fn_name}() -> u64 {{\n\
                 \tlet s0 = unsafe {{ core::ptr::read_volatile(&{upper}_S0) }};\n\
                 \tlet s1 = unsafe {{ core::ptr::read_volatile(&{upper}_S1) }};\n\
                 \tlet s2 = unsafe {{ core::ptr::read_volatile(&{upper}_S2) }};\n\
                 \tcore::hint::black_box(s0.wrapping_sub(s2).wrapping_mul(0x{inv:016X}) ^ s1)\n\
                 }}\n"
            ));
        }
        2 => {
            let b = rng.next_u64();
            let c = rng.next_u64();
            let r = rng.next_range(5, 59);
            let a = (val ^ c).rotate_right(r).wrapping_sub(b);
            out.push_str(&format!("const {upper}_S0: u64 = 0x{a:016X};\n"));
            out.push_str(&format!("const {upper}_S1: u64 = 0x{b:016X};\n"));
            out.push_str(&format!("const {upper}_S2: u64 = 0x{c:016X};\n"));
            out.push_str(&format!(
                "#[inline(always)]\npub fn {fn_name}() -> u64 {{\n\
                 \tlet s0 = unsafe {{ core::ptr::read_volatile(&{upper}_S0) }};\n\
                 \tlet s1 = unsafe {{ core::ptr::read_volatile(&{upper}_S1) }};\n\
                 \tlet s2 = unsafe {{ core::ptr::read_volatile(&{upper}_S2) }};\n\
                 \tcore::hint::black_box(s0.wrapping_add(s1).rotate_left({r}) ^ s2)\n\
                 }}\n"
            ));
        }
        _ => {
            let b = rng.next_u64();
            let c = rng.next_u64();
            let r = rng.next_range(7, 57);
            let a = (val.rotate_left(r).wrapping_add(b)) ^ c;
            out.push_str(&format!("const {upper}_S0: u64 = 0x{a:016X};\n"));
            out.push_str(&format!("const {upper}_S1: u64 = 0x{b:016X};\n"));
            out.push_str(&format!("const {upper}_S2: u64 = 0x{c:016X};\n"));
            out.push_str(&format!(
                "#[inline(always)]\npub fn {fn_name}() -> u64 {{\n\
                 \tlet s0 = unsafe {{ core::ptr::read_volatile(&{upper}_S0) }};\n\
                 \tlet s1 = unsafe {{ core::ptr::read_volatile(&{upper}_S1) }};\n\
                 \tlet s2 = unsafe {{ core::ptr::read_volatile(&{upper}_S2) }};\n\
                 \tcore::hint::black_box((s0 ^ s2).wrapping_sub(s1).rotate_right({r}))\n\
                 }}\n"
            ));
        }
    }
}

fn emit_masked_tag(out: &mut String, fn_name: &str, raw: &[u8], rng: &mut BuildRng) {
    let n = raw.len();
    let mut enc = Vec::with_capacity(n);
    let mut pad = Vec::with_capacity(n);
    let rot = rng.next_range(1, 7);
    let add_bias = rng.next_u8() | 1;
    for (idx, &b) in raw.iter().enumerate() {
        let p = rng.next_u8();
        pad.push(p);
        let step = (idx as u8).wrapping_mul(add_bias);
        enc.push(b.rotate_left(rot).wrapping_add(step) ^ p);
    }
    let upper = fn_name.to_ascii_uppercase();
    out.push_str(&format!("const {upper}_ENC: [u8; {n}] = {enc:?};\n"));
    out.push_str(&format!("const {upper}_PAD: [u8; {n}] = {pad:?};\n"));
    out.push_str(&format!(
        "#[inline(always)]\npub fn {fn_name}() -> zeroize::Zeroizing<[u8; {n}]> {{\n\
         \tlet mut out = zeroize::Zeroizing::new([0u8; {n}]);\n\
         \tfor i in 0..{n} {{\n\
         \t\tlet e = unsafe {{ core::ptr::read_volatile(&{upper}_ENC[i]) }};\n\
         \t\tlet p = unsafe {{ core::ptr::read_volatile(&{upper}_PAD[i]) }};\n\
         \t\tlet step = (i as u8).wrapping_mul(0x{add_bias:02X});\n\
         \t\tout[i] = core::hint::black_box((e ^ p).wrapping_sub(step).rotate_right({rot}));\n\
         \t}}\n\
         \tout\n\
         }}\n"
    ));
}

fn build_shuffled_policy_ops(rng: &mut BuildRng) -> Vec<BuildIr> {
    let mut ops = Vec::with_capacity(64);
    ops.push(BuildIr::VerifySelf);
    for slot in 0u8..10 {
        ops.push(BuildIr::LoadInput(slot, slot));
    }
    ops.push(BuildIr::Push(9));
    ops.push(BuildIr::OpaqueGuard(3));

    let tag_tier = rng.next_odd_u64();
    let tag_dbg = rng.next_odd_u64();
    let tag_text = rng.next_odd_u64();
    let tag_exp = rng.next_odd_u64();
    let tag_rdata = rng.next_odd_u64();

    let mut check_order = [0u8, 1, 2, 3, 4];
    rng.shuffle(&mut check_order);

    for check in check_order {
        match check {
            0 => {
                ops.push(BuildIr::CmpGe(10, 0, 1));
                ops.push(BuildIr::AssertNonZero(10, tag_tier));
            }
            1 => {
                ops.push(BuildIr::AssertZero(2, tag_dbg));
            }
            2 => {
                ops.push(BuildIr::CmpEq(11, 3, 5));
                ops.push(BuildIr::CmpEq(12, 4, 6));
                ops.push(BuildIr::MbaAdd(13, 11, 12));
                ops.push(BuildIr::LoadImm(14, 2));
                ops.push(BuildIr::CmpEq(15, 13, 14));
                ops.push(BuildIr::AssertNonZero(15, tag_text));
            }
            3 => {
                ops.push(BuildIr::CmpGe(11, 8, 7));
                ops.push(BuildIr::AssertNonZero(11, tag_exp));
            }
            _ => {
                ops.push(BuildIr::LoadInput(10, 10));
                ops.push(BuildIr::LoadInput(11, 11));
                ops.push(BuildIr::LoadInput(12, 12));
                ops.push(BuildIr::LoadInput(13, 13));
                ops.push(BuildIr::CmpEq(14, 10, 12));
                ops.push(BuildIr::CmpEq(15, 11, 13));
                ops.push(BuildIr::MbaAdd(12, 14, 15));
                ops.push(BuildIr::LoadImm(13, 2));
                ops.push(BuildIr::CmpEq(15, 12, 13));
                ops.push(BuildIr::AssertNonZero(15, tag_rdata));
                ops.push(BuildIr::FoldTrace(10));
                ops.push(BuildIr::FoldTrace(11));
            }
        }
    }

    let mix_rot = rng.next_range(7, 53) as u8;
    ops.push(BuildIr::Pop(14));
    ops.push(BuildIr::MbaXor(12, 3, 14));
    ops.push(BuildIr::Rotl(12, 12, mix_rot));
    ops.push(BuildIr::MixSbox(12, 12));
    ops.push(BuildIr::MbaAdd(13, 12, 4));
    ops.push(BuildIr::MbaXor(13, 13, 0));
    ops.push(BuildIr::FoldTrace(12));
    ops.push(BuildIr::FoldTrace(13));
    ops.push(BuildIr::FoldTrace(14));
    ops.push(BuildIr::VerifySelf);
    ops.push(BuildIr::FinalizeProof);
    ops.push(BuildIr::Halt);
    ops
}

fn emit_mba_variants(out: &mut String, rng: &mut BuildRng) {
    let add_variant = (rng.next_u64() % 3) as u8;
    let xor_variant = (rng.next_u64() % 3) as u8;
    let zero_variant = (rng.next_u64() % 3) as u8;

    let add_core = match add_variant {
        0 => "let t1 = (x ^ y).wrapping_add((x & y).wrapping_shl(1));",
        1 => "let t1 = (x | y).wrapping_add(x & y);",
        _ => "let t1 = (x | y).wrapping_shl(1).wrapping_sub(x ^ y);",
    };
    let xor_core = match xor_variant {
        0 => "let a = (x | y).wrapping_sub(x & y);",
        1 => "let a = (x.wrapping_add(y)).wrapping_sub((x & y).wrapping_shl(1));",
        _ => "let a = (!x & y) | (x & !y);",
    };
    let extra_zero = match zero_variant {
        0 => "let odd_x = x | 1;\n\tlet p3_u = (odd_x.wrapping_mul(odd_x) & 7) ^ 1;",
        1 => "let p3_u = (x.wrapping_mul(x).wrapping_add(x).wrapping_add(1) & 1) ^ 1;",
        _ => "let p3_u = x.wrapping_mul(x.wrapping_add(1)).wrapping_mul(x.wrapping_add(2)).wrapping_mul(x.wrapping_add(3)) & 7;",
    };

    out.push_str(&format!(
        "#[inline(always)]\npub fn vm_gen_nonlinear_zero(x: u64, y: u64) -> u64 {{\n\
         \tlet p1 = x.wrapping_mul(x.wrapping_add(1)) & 1;\n\
         \tlet p2 = y.wrapping_mul(y.wrapping_add(1)) & 1;\n\
         \tlet qr_lhs = x.wrapping_mul(x) & 7;\n\
         \tlet qr_rhs = y.wrapping_mul(y).wrapping_mul(7).wrapping_sub(1) & 7;\n\
         \tlet diff = qr_lhs ^ qr_rhs;\n\
         \tlet qr_eq = ((diff | diff.wrapping_neg()) >> 63) ^ 1;\n\
         \t{extra_zero}\n\
         \tcore::hint::black_box(p1 | p2 | qr_eq | p3_u)\n\
         }}\n"
    ));

    out.push_str(&format!(
        "#[inline(always)]\npub fn vm_gen_mba_add(x: u64, y: u64) -> u64 {{\n\
         \tlet m = vm_mba_mask_a();\n\
         \tlet pa = vm_poly_a();\n\
         \tlet pa_inv = vm_poly_a_inv();\n\
         \tlet pc = vm_poly_c();\n\
         \t{add_core}\n\
         \tlet blended = (t1 ^ m).wrapping_add((t1 & m).wrapping_shl(1)).wrapping_sub(m);\n\
         \tlet encoded = blended.wrapping_mul(pa).wrapping_add(pc);\n\
         \tlet decoded = encoded.wrapping_sub(pc).wrapping_mul(pa_inv);\n\
         \tdecoded ^ vm_gen_nonlinear_zero(x, y)\n\
         }}\n"
    ));

    out.push_str(&format!(
        "#[inline(always)]\npub fn vm_gen_mba_xor(x: u64, y: u64) -> u64 {{\n\
         \tlet k = vm_mba_mask_b();\n\
         \tlet pa = vm_poly_b();\n\
         \tlet pa_inv = vm_poly_b_inv();\n\
         \t{xor_core}\n\
         \tlet b = (a | k).wrapping_sub(a & k);\n\
         \tlet c = (b | k).wrapping_sub(b & k);\n\
         \tlet enc = c.wrapping_mul(pa);\n\
         \tenc.wrapping_mul(pa_inv) ^ vm_gen_nonlinear_zero(y, x)\n\
         }}\n"
    ));
}

fn main() {
    println!("cargo:rerun-if-env-changed=KIWI_VM_BUILD_SECRET");
    println!("cargo:rerun-if-env-changed=KIWI_VM_BUILD_SEED");
    println!("cargo:rerun-if-changed=build.rs");

    let secret = env::var("KIWI_VM_BUILD_SECRET").ok().filter(|s| !s.is_empty());
    let seed = derive_build_seed(secret.as_deref());
    let mut rng = BuildRng::from_material(secret.as_deref(), seed);

    let mut pool: [u8; 256] = [0; 256];
    for (i, slot) in pool.iter_mut().enumerate() {
        *slot = i as u8;
    }
    rng.shuffle(&mut pool);

    let op_names = [
        "OP_NOP_NOISE",
        "OP_LOAD_IMM",
        "OP_LOAD_INPUT",
        "OP_MBA_ADD",
        "OP_MBA_SUB",
        "OP_MBA_XOR",
        "OP_ROTL",
        "OP_CMPEQ",
        "OP_CMPGE",
        "OP_FOLD_TRACE",
        "OP_ASSERT_ZERO",
        "OP_ASSERT_NONZERO",
        "OP_SELECT",
        "OP_MIX_SBOX",
        "OP_PUSH",
        "OP_POP",
        "OP_VERIFY_SELF",
        "OP_OPAQUE_GUARD",
        "OP_FINALIZE_PROOF",
        "OP_HALT",
        "OP_MBA_ADD_B",
        "OP_MBA_XOR_B",
        "OP_CMPEQ_B",
        "OP_CMPGE_B",
        "OP_ASSERT_ZERO_B",
        "OP_ASSERT_NONZERO_B",
    ];

    let op_nop = pool[0];
    let op_load_imm = pool[1];
    let op_load_in = pool[2];
    let op_mba_add = pool[3];
    let op_mba_xor = pool[5];
    let op_rotl = pool[6];
    let op_cmpeq = pool[7];
    let op_cmpge = pool[8];
    let op_fold = pool[9];
    let op_assert_z = pool[10];
    let op_assert_nz = pool[11];
    let op_mix_sbox = pool[13];
    let op_push = pool[14];
    let op_pop = pool[15];
    let op_verify_self = pool[16];
    let op_opaque = pool[17];
    let op_finalize = pool[18];
    let op_halt = pool[19];
    let op_mba_add_b = pool[20];
    let op_mba_xor_b = pool[21];
    let op_cmpeq_b = pool[22];
    let op_cmpge_b = pool[23];
    let op_assert_z_b = pool[24];
    let op_assert_nz_b = pool[25];

    let mut reg_perm: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    rng.shuffle(&mut reg_perm);

    let keystream_spec = KeystreamSpec::random(&mut rng);
    let keystream_iv = rng.next_odd_u64();
    let trace_salt = rng.next_u64();
    let mba_mask_a = rng.next_u64();
    let mba_mask_b = rng.next_u64();
    let mba_mask_c = rng.next_u64();
    let poly_a = rng.next_odd_u64();
    let poly_a_inv = mod_inv_u64(poly_a);
    let poly_b = rng.next_odd_u64();
    let poly_b_inv = mod_inv_u64(poly_b);
    let poly_c = rng.next_u64();
    let imm_xor_mask = rng.next_u64();
    let reg_file_seed = rng.next_odd_u64();
    let reg_step_weyl = rng.next_odd_u64();
    let reg_step_mul = rng.next_odd_u64();
    let reg_step_rot = rng.next_range(5, 59);
    let reg_op_mask_salt = rng.next_u8() | 1;
    let ptr_mask = rng.next_odd_u64();
    let slot_salt_mul = rng.next_odd_u64();
    let dispatch_xor = rng.next_u8() | 1;
    let imm_rot = rng.next_range(3, 59);
    let iv_rot = rng.next_range(5, 57);
    let compile_rng_salt = rng.next_u64();
    let compile_rng_weyl = rng.next_odd_u64();
    let compile_rng_m1 = rng.next_odd_u64();
    let compile_rng_m2 = rng.next_odd_u64();

    let mut sbox = [0u8; 256];
    for (i, slot) in sbox.iter_mut().enumerate() {
        *slot = i as u8;
    }
    rng.shuffle(&mut sbox);

    let mut reg_perm_pad = [0u8; 16];
    let mut reg_perm_enc = [0u8; 16];
    for i in 0..16 {
        reg_perm_pad[i] = rng.next_u8();
        reg_perm_enc[i] = reg_perm[i] ^ reg_perm_pad[i];
    }

    let mut sbox_pad = [0u8; 256];
    let mut sbox_enc = [0u8; 256];
    for i in 0..256 {
        sbox_pad[i] = rng.next_u8();
        sbox_enc[i] = sbox[i] ^ sbox_pad[i];
    }

    let mut derive_tag = |label: &[u8]| -> [u8; 24] {
        let mut h = blake3::Hasher::new();
        h.update(label);
        h.update(&rng.next_u64().to_le_bytes());
        h.update(&rng.next_u64().to_le_bytes());
        let d = h.finalize();
        let mut t = [0u8; 24];
        t.copy_from_slice(&d.as_bytes()[0..24]);
        t
    };

    let program_mac_tag = derive_tag(b"program-mac");
    let trace_tag = derive_tag(b"trace");
    let poison_tag = derive_tag(b"poison");
    let commit_tag = derive_tag(b"commit");
    let dual_tag = derive_tag(b"dual");

    let mask_reg_at = |reg: u8, pc: usize| -> u8 {
        (reg & 0x0F) ^ ((pc as u8).wrapping_mul(reg_op_mask_salt) & 0x0F)
    };

    let compile_build_policy =
        |ops: &[BuildIr], nonce: u64, prefer_alt: bool, rng_ref: &mut BuildRng| -> (Vec<u8>, [u8; 32]) {
            let mut plain = Vec::with_capacity(ops.len() * 16);
            let mut emitted_non_nop: u64 = 0;

            for (idx, &op) in ops.iter().enumerate() {
                if !matches!(op, BuildIr::Halt | BuildIr::FinalizeProof)
                    && (rng_ref.next_u64() & 3) == 0
                {
                    plain.push(op_nop);
                    plain.extend_from_slice(&rng_ref.next_u64().to_le_bytes());
                }
                if idx > 0 && idx % 4 == 0 && !matches!(op, BuildIr::Halt) {
                    plain.push(op_opaque);
                    let r = (rng_ref.next_u64() & 0x0F) as u8;
                    let pc = plain.len();
                    plain.push(mask_reg_at(r, pc));
                    emitted_non_nop += 1;
                }
                let use_b = ((rng_ref.next_u64() & 1) == 1) ^ prefer_alt;
                match op {
                    BuildIr::LoadImm(d, imm) => {
                        plain.push(op_load_imm);
                        let pc = plain.len();
                        plain.push(mask_reg_at(d, pc));
                        let masked = imm ^ imm_xor_mask ^ nonce.rotate_left(imm_rot);
                        plain.extend_from_slice(&masked.to_le_bytes());
                        emitted_non_nop += 1;
                    }
                    BuildIr::LoadInput(d, slot) => {
                        plain.push(op_load_in);
                        let pc = plain.len();
                        plain.push(mask_reg_at(d, pc));
                        plain.push(slot);
                        emitted_non_nop += 1;
                    }
                    BuildIr::MbaAdd(d, l, r) => {
                        plain.push(if use_b { op_mba_add_b } else { op_mba_add });
                        let p1 = plain.len();
                        plain.push(mask_reg_at(d, p1));
                        let p2 = plain.len();
                        plain.push(mask_reg_at(l, p2));
                        let p3 = plain.len();
                        plain.push(mask_reg_at(r, p3));
                        emitted_non_nop += 1;
                    }
                    BuildIr::MbaXor(d, l, r) => {
                        plain.push(if use_b { op_mba_xor_b } else { op_mba_xor });
                        let p1 = plain.len();
                        plain.push(mask_reg_at(d, p1));
                        let p2 = plain.len();
                        plain.push(mask_reg_at(l, p2));
                        let p3 = plain.len();
                        plain.push(mask_reg_at(r, p3));
                        emitted_non_nop += 1;
                    }
                    BuildIr::Rotl(d, s, b) => {
                        plain.push(op_rotl);
                        let p1 = plain.len();
                        plain.push(mask_reg_at(d, p1));
                        let p2 = plain.len();
                        plain.push(mask_reg_at(s, p2));
                        plain.push(b & 63);
                        emitted_non_nop += 1;
                    }
                    BuildIr::CmpEq(d, l, r) => {
                        plain.push(if use_b { op_cmpeq_b } else { op_cmpeq });
                        let p1 = plain.len();
                        plain.push(mask_reg_at(d, p1));
                        let p2 = plain.len();
                        plain.push(mask_reg_at(l, p2));
                        let p3 = plain.len();
                        plain.push(mask_reg_at(r, p3));
                        emitted_non_nop += 1;
                    }
                    BuildIr::CmpGe(d, l, r) => {
                        plain.push(if use_b { op_cmpge_b } else { op_cmpge });
                        let p1 = plain.len();
                        plain.push(mask_reg_at(d, p1));
                        let p2 = plain.len();
                        plain.push(mask_reg_at(l, p2));
                        let p3 = plain.len();
                        plain.push(mask_reg_at(r, p3));
                        emitted_non_nop += 1;
                    }
                    BuildIr::FoldTrace(r) => {
                        plain.push(op_fold);
                        let p1 = plain.len();
                        plain.push(mask_reg_at(r, p1));
                        emitted_non_nop += 1;
                    }
                    BuildIr::AssertZero(r, tag) => {
                        plain.push(if use_b { op_assert_z_b } else { op_assert_z });
                        let p1 = plain.len();
                        plain.push(mask_reg_at(r, p1));
                        plain.extend_from_slice(&(tag ^ imm_xor_mask).to_le_bytes());
                        emitted_non_nop += 1;
                    }
                    BuildIr::AssertNonZero(r, tag) => {
                        plain.push(if use_b { op_assert_nz_b } else { op_assert_nz });
                        let p1 = plain.len();
                        plain.push(mask_reg_at(r, p1));
                        plain.extend_from_slice(&(tag ^ imm_xor_mask).to_le_bytes());
                        emitted_non_nop += 1;
                    }
                    BuildIr::MixSbox(d, s) => {
                        plain.push(op_mix_sbox);
                        let p1 = plain.len();
                        plain.push(mask_reg_at(d, p1));
                        let p2 = plain.len();
                        plain.push(mask_reg_at(s, p2));
                        emitted_non_nop += 1;
                    }
                    BuildIr::Push(s) => {
                        plain.push(op_push);
                        let p1 = plain.len();
                        plain.push(mask_reg_at(s, p1));
                        emitted_non_nop += 1;
                    }
                    BuildIr::Pop(d) => {
                        plain.push(op_pop);
                        let p1 = plain.len();
                        plain.push(mask_reg_at(d, p1));
                        emitted_non_nop += 1;
                    }
                    BuildIr::VerifySelf => {
                        plain.push(op_verify_self);
                        emitted_non_nop += 1;
                    }
                    BuildIr::OpaqueGuard(r) => {
                        plain.push(op_opaque);
                        let p1 = plain.len();
                        plain.push(mask_reg_at(r, p1));
                        emitted_non_nop += 1;
                    }
                    BuildIr::FinalizeProof => {
                        emitted_non_nop += 1;
                        plain.push(op_finalize);
                        plain.extend_from_slice(&(emitted_non_nop ^ imm_xor_mask).to_le_bytes());
                    }
                    BuildIr::Halt => {
                        plain.push(op_halt);
                    }
                }
            }

            let mut ks_state = keystream_iv ^ nonce.rotate_left(iv_rot);
            let mut prev_cipher = (seed & 0xFF) as u8;
            let mut ct = Vec::with_capacity(plain.len());
            for (pc, &p) in plain.iter().enumerate() {
                let ks = keystream_spec.advance(&mut ks_state, pc as u64, prev_cipher);
                let c = p ^ ks;
                ct.push(c);
                prev_cipher = c;
            }

            let mut mac_hasher = blake3::Hasher::new();
            mac_hasher.update(&program_mac_tag);
            mac_hasher.update(&seed.to_le_bytes());
            mac_hasher.update(&trace_salt.to_le_bytes());
            mac_hasher.update(&nonce.to_le_bytes());
            mac_hasher.update(&ct);
            let mac = *mac_hasher.finalize().as_bytes();
            (ct, mac)
        };

    let policy_ops_a = build_shuffled_policy_ops(&mut rng);
    let policy_ops_b = build_shuffled_policy_ops(&mut rng);
    let policy_nonce = rng.next_odd_u64();
    let policy_nonce_b = rng.next_odd_u64();
    let (policy_ct, policy_mac) = compile_build_policy(&policy_ops_a, policy_nonce, false, &mut rng);
    let (policy_ct_b, policy_mac_b) =
        compile_build_policy(&policy_ops_b, policy_nonce_b, true, &mut rng);

    let mut dispatch_order: Vec<usize> = (0..op_names.len()).collect();
    rng.shuffle(&mut dispatch_order);

    let mut out = String::new();
    out.push_str(&format!("pub const VM_BUILD_ID: u64 = 0x{seed:016X};\n"));
    out.push_str(&format!(
        "pub const VM_PTR_MASK: usize = 0x{ptr_mask:016X}u64 as usize;\n"
    ));
    out.push_str(&format!(
        "pub const VM_SLOT_SALT_MUL: usize = 0x{slot_salt_mul:016X}u64 as usize;\n"
    ));
    out.push_str(&format!("pub const VM_DISPATCH_XOR: u8 = 0x{dispatch_xor:02X};\n"));
    out.push_str(&format!("pub const VM_REG_STEP_ROT: u32 = {reg_step_rot};\n"));
    out.push_str(&format!("pub const VM_REG_OP_MASK_SALT: u8 = 0x{reg_op_mask_salt:02X};\n"));
    out.push_str(&format!("pub const VM_IMM_ROT: u32 = {imm_rot};\n"));
    out.push_str(&format!("pub const VM_IV_ROT: u32 = {iv_rot};\n"));
    out.push_str(&format!(
        "pub const VM_COMPILE_RNG_SALT: u64 = 0x{compile_rng_salt:016X};\n"
    ));
    out.push_str(&format!(
        "pub const VM_COMPILE_RNG_WEYL: u64 = 0x{compile_rng_weyl:016X};\n"
    ));
    out.push_str(&format!(
        "pub const VM_COMPILE_RNG_M1: u64 = 0x{compile_rng_m1:016X};\n"
    ));
    out.push_str(&format!(
        "pub const VM_COMPILE_RNG_M2: u64 = 0x{compile_rng_m2:016X};\n\n"
    ));

    emit_split_u64(&mut out, "vm_keystream_iv", keystream_iv, &mut rng);
    emit_split_u64(&mut out, "vm_trace_salt", trace_salt, &mut rng);
    emit_split_u64(&mut out, "vm_mba_mask_a", mba_mask_a, &mut rng);
    emit_split_u64(&mut out, "vm_mba_mask_b", mba_mask_b, &mut rng);
    emit_split_u64(&mut out, "vm_mba_mask_c", mba_mask_c, &mut rng);
    emit_split_u64(&mut out, "vm_poly_a", poly_a, &mut rng);
    emit_split_u64(&mut out, "vm_poly_a_inv", poly_a_inv, &mut rng);
    emit_split_u64(&mut out, "vm_poly_b", poly_b, &mut rng);
    emit_split_u64(&mut out, "vm_poly_b_inv", poly_b_inv, &mut rng);
    emit_split_u64(&mut out, "vm_poly_c", poly_c, &mut rng);
    emit_split_u64(&mut out, "vm_imm_xor_mask", imm_xor_mask, &mut rng);
    emit_split_u64(&mut out, "vm_reg_file_seed", reg_file_seed, &mut rng);
    emit_split_u64(&mut out, "vm_reg_step_weyl", reg_step_weyl, &mut rng);
    emit_split_u64(&mut out, "vm_reg_step_mul", reg_step_mul, &mut rng);
    emit_split_u64(&mut out, "precompiled_policy_nonce", policy_nonce, &mut rng);
    emit_split_u64(&mut out, "precompiled_policy_b_nonce", policy_nonce_b, &mut rng);
    out.push('\n');

    keystream_spec.emit_code(&mut out);
    out.push('\n');
    emit_mba_variants(&mut out, &mut rng);
    out.push('\n');

    emit_masked_tag(&mut out, "vm_tag_program_mac", &program_mac_tag, &mut rng);
    emit_masked_tag(&mut out, "vm_tag_trace", &trace_tag, &mut rng);
    emit_masked_tag(&mut out, "vm_tag_poison", &poison_tag, &mut rng);
    emit_masked_tag(&mut out, "vm_tag_commit", &commit_tag, &mut rng);
    emit_masked_tag(&mut out, "vm_tag_dual", &dual_tag, &mut rng);
    out.push('\n');

    for (idx, name) in op_names.iter().enumerate() {
        out.push_str(&format!("pub const {name}: u8 = 0x{:02X};\n", pool[idx]));
    }
    out.push_str(&format!(
        "\npub const VM_DISPATCH_INIT_ORDER: [usize; {}] = {:?};\n",
        dispatch_order.len(),
        dispatch_order
    ));

    out.push_str(&format!("\nconst VM_REG_PERM_ENC: [u8; 16] = {reg_perm_enc:?};\n"));
    out.push_str(&format!("const VM_REG_PERM_PAD: [u8; 16] = {reg_perm_pad:?};\n"));
    out.push_str(
        "#[inline(always)]\npub fn vm_reg_perm(idx: usize) -> usize {\n\
         \tlet i = idx & 0x0F;\n\
         \tlet e = unsafe { core::ptr::read_volatile(&VM_REG_PERM_ENC[i]) };\n\
         \tlet p = unsafe { core::ptr::read_volatile(&VM_REG_PERM_PAD[i]) };\n\
         \t((e ^ p) & 0x0F) as usize\n\
         }\n",
    );

    out.push_str("\nconst VM_SBOX_ENC: [u8; 256] = [\n");
    for chunk in sbox_enc.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str("];\nconst VM_SBOX_PAD: [u8; 256] = [\n");
    for chunk in sbox_pad.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str(
        "];\n#[inline(always)]\npub fn vm_sbox_lookup(b: u8) -> u8 {\n\
         \tlet i = b as usize;\n\
         \tlet e = unsafe { core::ptr::read_volatile(&VM_SBOX_ENC[i]) };\n\
         \tlet p = unsafe { core::ptr::read_volatile(&VM_SBOX_PAD[i]) };\n\
         \tcore::hint::black_box(e ^ p)\n\
         }\n",
    );

    out.push_str("\npub const PRECOMPILED_POLICY_MAC: [u8; 32] = [");
    for b in policy_mac {
        out.push_str(&format!("0x{b:02X}, "));
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "pub const PRECOMPILED_POLICY_CIPHERTEXT: [u8; {}] = [\n",
        policy_ct.len()
    ));
    for chunk in policy_ct.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str("];\n");

    out.push_str("\npub const PRECOMPILED_POLICY_B_MAC: [u8; 32] = [");
    for b in policy_mac_b {
        out.push_str(&format!("0x{b:02X}, "));
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "pub const PRECOMPILED_POLICY_B_CIPHERTEXT: [u8; {}] = [\n",
        policy_ct_b.len()
    ));
    for chunk in policy_ct_b.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str("];\n");

    let decoy_len = 48 + (rng.next_u8() as usize % 80);
    out.push_str(&format!("\n#[used]\npub static VM_BUILD_NONCE: [u8; {decoy_len}] = ["));
    for _ in 0..decoy_len {
        out.push_str(&format!("0x{:02X}, ", rng.next_u8()));
    }
    out.push_str("];\n");

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    fs::write(Path::new(&out_dir).join("generated_vm.rs"), out)
        .expect("failed to write generated_vm.rs");
}
