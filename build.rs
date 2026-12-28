use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;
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
    fn from_entropy(secret: Option<&str>, parsed_seed: Option<u64>) -> Self {
        let mut h = blake3::Hasher::new_derive_key("kiwi-vm-build-master-seed-v2");
        if let Some(s) = secret {
            h.update(&[1u8]);
            h.update(&(s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        } else {
            h.update(&[0u8]);
        }
        if let Some(seed) = parsed_seed {
            h.update(&[1u8]);
            h.update(&seed.to_le_bytes());
        } else {
            h.update(&[0u8]);
        }

        // When neither secret nor explicit seed is provided, mix 256 bits of
        // independent OS/process entropy (4x RandomState + SystemTime + PID +
        // OUT_DIR + stack addresses).
        if secret.is_none() && parsed_seed.is_none() {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0xCAFE_BABE_DEAD_BEEF_1337_4242);
            let pid = std::process::id();
            let out_dir = env::var("OUT_DIR").unwrap_or_default();
            h.update(&nanos.to_le_bytes());
            h.update(&pid.to_le_bytes());
            h.update(&(out_dir.len() as u64).to_le_bytes());
            h.update(out_dir.as_bytes());
            for lane in 0u64..4 {
                let mut stack_probe = lane.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                let stack_addr = (&mut stack_probe as *mut u64) as usize as u64;
                let mut rs = RandomState::new().build_hasher();
                rs.write_u64(lane);
                rs.write_u64(stack_addr);
                rs.write_u128(nanos);
                rs.write_u32(pid);
                rs.write(out_dir.as_bytes());
                h.update(&rs.finish().to_le_bytes());
                h.update(&stack_addr.to_le_bytes());
            }
        }

        let master = *h.finalize().as_bytes();
        let mut domain = blake3::Hasher::new_keyed(&master);
        domain.update(b"kiwi-vm-rng-stream-v2");
        Self {
            key: *domain.finalize().as_bytes(),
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

    fn next_bytes32(&mut self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&[0x5Au8]);
        h.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        *h.finalize().as_bytes()
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn next_odd_u64(&mut self) -> u64 {
        self.next_u64() | 0x0001_0001_0001_0001
    }

    fn next_even_nonzero_u64(&mut self) -> u64 {
        let v = self.next_u64() & !1u64;
        if v == 0 {
            2
        } else {
            v
        }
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

struct QuadPoly {
    a0: u64,
    a1: u64,
    a1_inv: u64,
    a2: u64,
}

impl QuadPoly {
    fn random(rng: &mut BuildRng) -> Self {
        let a0 = rng.next_u64();
        let a1 = rng.next_odd_u64();
        let a1_inv = mod_inv_u64(a1);
        let a2 = rng.next_even_nonzero_u64();
        let poly = Self { a0, a1, a1_inv, a2 };
        // Build-time bijection self-check across edge values.
        for x in [
            0u64,
            1,
            2,
            3,
            7,
            u64::MAX,
            u64::MAX - 1,
            0x8000_0000_0000_0000,
            0xDEAD_BEEF_CAFE_BABE,
        ] {
            let y = poly.encode(x);
            let dec = poly.decode(y);
            assert_eq!(dec, x, "quadratic permutation polynomial inverse mismatch");
        }
        poly
    }

    fn encode(&self, x: u64) -> u64 {
        self.a0
            .wrapping_add(self.a1.wrapping_mul(x))
            .wrapping_add(self.a2.wrapping_mul(x).wrapping_mul(x))
    }

    fn decode(&self, y: u64) -> u64 {
        let mut x = y.wrapping_sub(self.a0).wrapping_mul(self.a1_inv);
        let mut u = self.a1_inv;
        let two_a2 = self.a2.wrapping_shl(1);
        for step in 0..6 {
            let fx = self
                .a0
                .wrapping_add(self.a1.wrapping_mul(x))
                .wrapping_add(self.a2.wrapping_mul(x).wrapping_mul(x))
                .wrapping_sub(y);
            x = x.wrapping_sub(fx.wrapping_mul(u));
            if step < 5 {
                let df = self.a1.wrapping_add(two_a2.wrapping_mul(x));
                u = u.wrapping_mul(2u64.wrapping_sub(df.wrapping_mul(u)));
            }
        }
        x
    }
}

struct KeystreamSpec {
    variant: u8,
    weyl0: u64,
    weyl1: u64,
    mul0: u64,
    mul1: u64,
    mul2: u64,
    fb_mul0: u64,
    fb_mul1: u64,
    pc_rot0: u32,
    cross_rot0: u32,
    cross_rot1: u32,
    sh0: u32,
    sh1: u32,
    sh2: u32,
}

impl KeystreamSpec {
    fn random(rng: &mut BuildRng) -> Self {
        Self {
            variant: (rng.next_u64() % 4) as u8,
            weyl0: rng.next_odd_u64(),
            weyl1: rng.next_odd_u64(),
            mul0: rng.next_odd_u64(),
            mul1: rng.next_odd_u64(),
            mul2: rng.next_odd_u64(),
            fb_mul0: rng.next_odd_u64(),
            fb_mul1: rng.next_odd_u64(),
            pc_rot0: rng.next_range(5, 59),
            cross_rot0: rng.next_range(7, 57),
            cross_rot1: rng.next_range(11, 53),
            sh0: rng.next_range(23, 33),
            sh1: rng.next_range(21, 31),
            sh2: rng.next_range(25, 35),
        }
    }

    fn advance(&self, s0: &mut u64, s1: &mut u64, pc: u64, cipher_feedback: u8) -> u8 {
        let fb0 = (cipher_feedback as u64).wrapping_mul(self.fb_mul0);
        let fb1 = (cipher_feedback as u64)
            .wrapping_mul(self.fb_mul1)
            .rotate_left(19);
        let (mut a, mut b) = match self.variant {
            0 => (
                s0.wrapping_add(self.weyl0)
                    .wrapping_add(pc.rotate_left(self.pc_rot0))
                    ^ fb0,
                s1.wrapping_add(self.weyl1)
                    .wrapping_add(s0.rotate_left(self.cross_rot0))
                    ^ fb1,
            ),
            1 => (
                (*s0 ^ pc.rotate_left(self.pc_rot0))
                    .wrapping_add(self.weyl0)
                    .wrapping_add(fb0),
                (*s1 ^ s0.rotate_right(self.cross_rot0))
                    .wrapping_add(self.weyl1)
                    .wrapping_add(fb1),
            ),
            2 => (
                s0.wrapping_add(fb0).rotate_left(self.pc_rot0) ^ self.weyl0.wrapping_add(pc),
                s1.wrapping_add(fb1).rotate_right(self.cross_rot0) ^ self.weyl1.wrapping_add(*s0),
            ),
            _ => (
                (s0.wrapping_add(self.weyl0) ^ fb0).wrapping_add(pc.rotate_right(self.pc_rot0)),
                (s1.wrapping_add(self.weyl1) ^ fb1).wrapping_add(s0.rotate_left(self.cross_rot0)),
            ),
        };
        a = (a ^ (a >> self.sh0)).wrapping_mul(self.mul0);
        b = (b ^ (b >> self.sh1)).wrapping_mul(self.mul1);
        let na = a ^ b.rotate_left(self.cross_rot1);
        let nb = b
            .wrapping_add(na.rotate_right(self.cross_rot1))
            .wrapping_mul(self.mul2);
        *s0 = na ^ (na >> self.sh2);
        *s1 = nb ^ (nb >> self.sh0);
        ((*s0 ^ *s1) & 0xFF) as u8
    }

    #[allow(clippy::too_many_arguments)]
    fn reseed_block(
        &self,
        iv0: u64,
        iv1: u64,
        iv_rot0: u32,
        iv_rot1: u32,
        reg_step_mul: u64,
        reg_step_weyl: u64,
        trace_salt: u64,
        stream_nonce: u64,
        block_pc: u64,
        label_id: u32,
    ) -> (u64, u64, u8) {
        let lid = (label_id as u64).wrapping_mul(reg_step_mul) ^ trace_salt;
        let mut s0 = iv0
            ^ stream_nonce.rotate_left(iv_rot0)
            ^ block_pc.rotate_left(17)
            ^ lid;
        let mut s1 = iv1
            ^ stream_nonce.rotate_right(iv_rot1)
            ^ block_pc.wrapping_mul(reg_step_weyl)
            ^ lid.rotate_left(29);
        let p0 = ((s0 ^ s1 ^ block_pc) & 0xFF) as u8;
        let p1 = self.advance(&mut s0, &mut s1, block_pc, p0);
        let p2 = self.advance(&mut s0, &mut s1, block_pc ^ lid, p1);
        (s0, s1, p2)
    }

    fn emit_code(&self, out: &mut String, rng: &mut BuildRng) {
        emit_split_u64(out, "vm_ks_weyl0", self.weyl0, rng);
        emit_split_u64(out, "vm_ks_weyl1", self.weyl1, rng);
        emit_split_u64(out, "vm_ks_mul0", self.mul0, rng);
        emit_split_u64(out, "vm_ks_mul1", self.mul1, rng);
        emit_split_u64(out, "vm_ks_mul2", self.mul2, rng);
        emit_split_u64(out, "vm_ks_fb_mul0", self.fb_mul0, rng);
        emit_split_u64(out, "vm_ks_fb_mul1", self.fb_mul1, rng);

        let (a_expr, b_expr) = match self.variant {
            0 => (
                format!(
                    "s0.wrapping_add(w0).wrapping_add(pc.rotate_left({})) ^ fb0",
                    self.pc_rot0
                ),
                format!(
                    "s1.wrapping_add(w1).wrapping_add(s0.rotate_left({})) ^ fb1",
                    self.cross_rot0
                ),
            ),
            1 => (
                format!(
                    "(*s0 ^ pc.rotate_left({})).wrapping_add(w0).wrapping_add(fb0)",
                    self.pc_rot0
                ),
                format!(
                    "(*s1 ^ s0.rotate_right({})).wrapping_add(w1).wrapping_add(fb1)",
                    self.cross_rot0
                ),
            ),
            2 => (
                format!(
                    "s0.wrapping_add(fb0).rotate_left({}) ^ w0.wrapping_add(pc)",
                    self.pc_rot0
                ),
                format!(
                    "s1.wrapping_add(fb1).rotate_right({}) ^ w1.wrapping_add(*s0)",
                    self.cross_rot0
                ),
            ),
            _ => (
                format!(
                    "(s0.wrapping_add(w0) ^ fb0).wrapping_add(pc.rotate_right({}))",
                    self.pc_rot0
                ),
                format!(
                    "(s1.wrapping_add(w1) ^ fb1).wrapping_add(s0.rotate_left({}))",
                    self.cross_rot0
                ),
            ),
        };

        out.push_str(&format!(
            "#[inline]\npub fn vm_advance_keystream(s0: &mut u64, s1: &mut u64, pc: u64, cipher_feedback: u8) -> u8 {{\n\
             \tlet w0 = vm_ks_weyl0();\n\
             \tlet w1 = vm_ks_weyl1();\n\
             \tlet fb0 = (cipher_feedback as u64).wrapping_mul(vm_ks_fb_mul0());\n\
             \tlet fb1 = (cipher_feedback as u64).wrapping_mul(vm_ks_fb_mul1()).rotate_left(19);\n\
             \tlet mut a = {a_expr};\n\
             \tlet mut b = {b_expr};\n\
             \ta = (a ^ (a >> {})).wrapping_mul(vm_ks_mul0());\n\
             \tb = (b ^ (b >> {})).wrapping_mul(vm_ks_mul1());\n\
             \tlet na = a ^ b.rotate_left({});\n\
             \tlet nb = b.wrapping_add(na.rotate_right({})).wrapping_mul(vm_ks_mul2());\n\
             \t*s0 = na ^ (na >> {});\n\
             \t*s1 = nb ^ (nb >> {});\n\
             \t((*s0 ^ *s1) & 0xFF) as u8\n\
             }}\n\n\
             #[inline]\npub fn vm_reseed_block_keystream(stream_nonce: u64, block_pc: u64, label_id: u32) -> (u64, u64, u8) {{\n\
             \tlet lid = (label_id as u64).wrapping_mul(vm_reg_step_mul()) ^ vm_trace_salt();\n\
             \tlet mut s0 = vm_keystream_iv0() ^ stream_nonce.rotate_left(VM_IV_ROT) ^ block_pc.rotate_left(17) ^ lid;\n\
             \tlet mut s1 = vm_keystream_iv1() ^ stream_nonce.rotate_right(VM_IV_ROT1) ^ block_pc.wrapping_mul(vm_reg_step_weyl()) ^ lid.rotate_left(29);\n\
             \tlet p0 = ((s0 ^ s1 ^ block_pc) & 0xFF) as u8;\n\
             \tlet p1 = vm_advance_keystream(&mut s0, &mut s1, block_pc, p0);\n\
             \tlet p2 = vm_advance_keystream(&mut s0, &mut s1, block_pc ^ lid, p1);\n\
             \t(s0, s1, p2)\n\
             }}\n",
            self.sh0, self.sh1, self.cross_rot1, self.cross_rot1, self.sh2, self.sh0
        ));
    }
}

fn parse_build_seed() -> Option<u64> {
    let raw = match env::var("KIWI_VM_BUILD_SEED") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => return None,
    };
    let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    match u64::from_str_radix(trimmed, 16) {
        Ok(parsed) => Some(parsed),
        Err(err) => panic!("invalid KIWI_VM_BUILD_SEED hex value '{raw}': {err}"),
    }
}

#[derive(Clone, Copy)]
enum BuildIr {
    LoadImm(u8, u64),
    LoadInput(u8, u8),
    MbaAdd(u8, u8, u8),
    MbaXor(u8, u8, u8),
    BitOr(u8, u8, u8),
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

fn emit_split_u8(out: &mut String, fn_name: &str, val: u8, rng: &mut BuildRng) {
    let upper = fn_name.to_ascii_uppercase();
    let s1 = rng.next_u8();
    let s2 = rng.next_u8();
    let rot = rng.next_range(1, 7);
    let s0 = val.rotate_left(rot).wrapping_add(s2) ^ s1;
    out.push_str(&format!("const {upper}_S0: u8 = 0x{s0:02X};\n"));
    out.push_str(&format!("const {upper}_S1: u8 = 0x{s1:02X};\n"));
    out.push_str(&format!("const {upper}_S2: u8 = 0x{s2:02X};\n"));
    out.push_str(&format!(
        "#[inline(always)]\npub fn {fn_name}() -> u8 {{\n\
         \tlet s0 = unsafe {{ core::ptr::read_volatile(&{upper}_S0) }};\n\
         \tlet s1 = unsafe {{ core::ptr::read_volatile(&{upper}_S1) }};\n\
         \tlet s2 = unsafe {{ core::ptr::read_volatile(&{upper}_S2) }};\n\
         \tcore::hint::black_box((s0 ^ s1).wrapping_sub(s2).rotate_right({rot}))\n\
         }}\n"
    ));
}

fn emit_masked_key32(out: &mut String, fn_name: &str, raw: &[u8; 32], rng: &mut BuildRng) {
    let mut s0 = [0u8; 32];
    let mut s1 = [0u8; 32];
    let mut s2 = [0u8; 32];
    let rot = rng.next_range(1, 7);
    let add_bias = rng.next_u8() | 1;
    for i in 0..32 {
        let p1 = rng.next_u8();
        let p2 = rng.next_u8();
        let step = (i as u8).wrapping_mul(add_bias);
        s1[i] = p1;
        s2[i] = p2;
        s0[i] = raw[i].rotate_left(rot).wrapping_add(step) ^ p1 ^ p2;
    }
    let upper = fn_name.to_ascii_uppercase();
    out.push_str(&format!("const {upper}_S0: [u8; 32] = {s0:?};\n"));
    out.push_str(&format!("const {upper}_S1: [u8; 32] = {s1:?};\n"));
    out.push_str(&format!("const {upper}_S2: [u8; 32] = {s2:?};\n"));
    out.push_str(&format!(
        "#[inline(always)]\npub fn {fn_name}() -> zeroize::Zeroizing<[u8; 32]> {{\n\
         \tlet mut out = zeroize::Zeroizing::new([0u8; 32]);\n\
         \tfor i in 0..32 {{\n\
         \t\tlet a = unsafe {{ core::ptr::read_volatile(&{upper}_S0[i]) }};\n\
         \t\tlet b = unsafe {{ core::ptr::read_volatile(&{upper}_S1[i]) }};\n\
         \t\tlet c = unsafe {{ core::ptr::read_volatile(&{upper}_S2[i]) }};\n\
         \t\tlet step = (i as u8).wrapping_mul(0x{add_bias:02X});\n\
         \t\tout[i] = core::hint::black_box((a ^ b ^ c).wrapping_sub(step).rotate_right({rot}));\n\
         \t}}\n\
         \tout\n\
         }}\n"
    ));
}

fn emit_masked_byte_table(out: &mut String, fn_name: &str, raw: &[u8], rng: &mut BuildRng) {
    let n = raw.len();
    let mut s0 = vec![0u8; n];
    let mut s1 = vec![0u8; n];
    let mut s2 = vec![0u8; n];
    let rot = rng.next_range(1, 7);
    let add_bias = rng.next_u8() | 1;
    for i in 0..n {
        let p1 = rng.next_u8();
        let p2 = rng.next_u8();
        let step = (i as u8).wrapping_mul(add_bias);
        s1[i] = p1;
        s2[i] = p2;
        s0[i] = raw[i].rotate_left(rot).wrapping_add(step) ^ p1 ^ p2;
    }
    let upper = fn_name.to_ascii_uppercase();
    out.push_str(&format!("const {upper}_S0: [u8; {n}] = [\n"));
    for chunk in s0.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str(&format!("];\nconst {upper}_S1: [u8; {n}] = [\n"));
    for chunk in s1.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str(&format!("];\nconst {upper}_S2: [u8; {n}] = [\n"));
    for chunk in s2.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "];\n#[inline(always)]\npub fn {fn_name}(idx: usize) -> u8 {{\n\
         \tlet i = idx % {n};\n\
         \tlet a = unsafe {{ core::ptr::read_volatile(&{upper}_S0[i]) }};\n\
         \tlet b = unsafe {{ core::ptr::read_volatile(&{upper}_S1[i]) }};\n\
         \tlet c = unsafe {{ core::ptr::read_volatile(&{upper}_S2[i]) }};\n\
         \tlet step = (i as u8).wrapping_mul(0x{add_bias:02X});\n\
         \tcore::hint::black_box((a ^ b ^ c).wrapping_sub(step).rotate_right({rot}))\n\
         }}\n"
    ));
}

fn emit_quad_poly(out: &mut String, prefix: &str, poly: &QuadPoly, rng: &mut BuildRng) {
    emit_split_u64(out, &format!("{prefix}_a0"), poly.a0, rng);
    emit_split_u64(out, &format!("{prefix}_a1"), poly.a1, rng);
    emit_split_u64(out, &format!("{prefix}_a1_inv"), poly.a1_inv, rng);
    emit_split_u64(out, &format!("{prefix}_a2"), poly.a2, rng);

    out.push_str(&format!(
        "#[inline(never)]\npub fn {prefix}_encode(x: u64) -> u64 {{\n\
         \tlet x = core::hint::black_box(x);\n\
         \tlet a0 = {prefix}_a0();\n\
         \tlet a1 = {prefix}_a1();\n\
         \tlet a2 = {prefix}_a2();\n\
         \tlet t1 = core::hint::black_box(a1.wrapping_mul(x));\n\
         \tlet t2 = core::hint::black_box(a2.wrapping_mul(x).wrapping_mul(x));\n\
         \tcore::hint::black_box(a0.wrapping_add(t1).wrapping_add(t2))\n\
         }}\n\n\
         #[inline(never)]\npub fn {prefix}_decode(y: u64) -> u64 {{\n\
         \tlet y = core::hint::black_box(y);\n\
         \tlet a0 = {prefix}_a0();\n\
         \tlet a1 = {prefix}_a1();\n\
         \tlet a1_inv = {prefix}_a1_inv();\n\
         \tlet a2 = {prefix}_a2();\n\
         \tlet two_a2 = a2.wrapping_shl(1);\n\
         \tlet mut x = core::hint::black_box(y.wrapping_sub(a0).wrapping_mul(a1_inv));\n\
         \tlet mut u = a1_inv;\n\
         \tfor step in 0..6 {{\n\
         \t\tlet fx = a0.wrapping_add(a1.wrapping_mul(x)).wrapping_add(a2.wrapping_mul(x).wrapping_mul(x)).wrapping_sub(y);\n\
         \t\tx = core::hint::black_box(x.wrapping_sub(fx.wrapping_mul(u)));\n\
         \t\tif step < 5 {{\n\
         \t\t\tlet df = a1.wrapping_add(two_a2.wrapping_mul(x));\n\
         \t\t\tu = u.wrapping_mul(2u64.wrapping_sub(df.wrapping_mul(u)));\n\
         \t\t}}\n\
         \t}}\n\
         \tcore::hint::black_box(x)\n\
         }}\n"
    ));
}

fn emit_mba_add_body(variant: u8) -> &'static str {
    match variant {
        // 5-term basis: (x & y) + (x | y) + (x ^ y) - (!x & y) - (x & !y) == x + y
        0 => {
            "\tlet b0 = core::hint::black_box(x & y);\n\
             \tlet b1 = core::hint::black_box(x | y);\n\
             \tlet b2 = core::hint::black_box(x ^ y);\n\
             \tlet b3 = core::hint::black_box(!x & y);\n\
             \tlet b4 = core::hint::black_box(x & !y);\n\
             \tlet raw = b0.wrapping_add(b1).wrapping_add(b2).wrapping_sub(b3).wrapping_sub(b4);\n"
        }
        // 5-term basis: 2*(x | y) - (x ^ y) + !(x ^ y) - !(x | y) - (x & y) == x + y
        1 => {
            "\tlet b0 = core::hint::black_box((x | y).wrapping_shl(1));\n\
             \tlet b1 = core::hint::black_box(x ^ y);\n\
             \tlet b2 = core::hint::black_box(!(x ^ y));\n\
             \tlet b3 = core::hint::black_box(!(x | y));\n\
             \tlet b4 = core::hint::black_box(x & y);\n\
             \tlet raw = b0.wrapping_sub(b1).wrapping_add(b2).wrapping_sub(b3).wrapping_sub(b4);\n"
        }
        // 6-term basis: 3*(x & y) + (!x & y) + (x & !y) - (x | y) + !(x & y) - !(x | y) == x + y
        _ => {
            "\tlet b0 = core::hint::black_box((x & y).wrapping_mul(3));\n\
             \tlet b1 = core::hint::black_box(!x & y);\n\
             \tlet b2 = core::hint::black_box(x & !y);\n\
             \tlet b3 = core::hint::black_box(x | y);\n\
             \tlet b4 = core::hint::black_box(!(x & y));\n\
             \tlet b5 = core::hint::black_box(!(x | y));\n\
             \tlet raw = b0.wrapping_add(b1).wrapping_add(b2).wrapping_sub(b3).wrapping_add(b4).wrapping_sub(b5);\n"
        }
    }
}

fn emit_mba_sub_body(variant: u8) -> &'static str {
    match variant {
        // 5-term basis: 2*(x & !y) - (x ^ y) + !(x | y) + (x & y) - !(x ^ y) == x - y
        0 => {
            "\tlet b0 = core::hint::black_box((x & !y).wrapping_shl(1));\n\
             \tlet b1 = core::hint::black_box(x ^ y);\n\
             \tlet b2 = core::hint::black_box(!(x | y));\n\
             \tlet b3 = core::hint::black_box(x & y);\n\
             \tlet b4 = core::hint::black_box(!(x ^ y));\n\
             \tlet raw = b0.wrapping_sub(b1).wrapping_add(b2).wrapping_add(b3).wrapping_sub(b4);\n"
        }
        // 6-term basis: (x | y) - (!x & y) - (x & y) + (!y) - (!x) - (x & !y) == x - y
        1 => {
            "\tlet b0 = core::hint::black_box(x | y);\n\
             \tlet b1 = core::hint::black_box(!x & y);\n\
             \tlet b2 = core::hint::black_box(x & y);\n\
             \tlet b3 = core::hint::black_box(!y);\n\
             \tlet b4 = core::hint::black_box(!x);\n\
             \tlet b5 = core::hint::black_box(x & !y);\n\
             \tlet raw = b0.wrapping_sub(b1).wrapping_sub(b2).wrapping_add(b3).wrapping_sub(b4).wrapping_sub(b5);\n"
        }
        // 5-term basis: (x & !y) - (!x & y) + (x | y) - (x & y) - (x ^ y) == x - y
        _ => {
            "\tlet b0 = core::hint::black_box(x & !y);\n\
             \tlet b1 = core::hint::black_box(!x & y);\n\
             \tlet b2 = core::hint::black_box(x | y);\n\
             \tlet b3 = core::hint::black_box(x & y);\n\
             \tlet b4 = core::hint::black_box(x ^ y);\n\
             \tlet raw = b0.wrapping_sub(b1).wrapping_add(b2).wrapping_sub(b3).wrapping_sub(b4);\n"
        }
    }
}

fn emit_mba_xor_body(variant: u8) -> &'static str {
    match variant {
        // 4-term basis: (x | y) - 2*(x & y) + !(x ^ y) - !(x | y) == x ^ y
        0 => {
            "\tlet b0 = core::hint::black_box(x | y);\n\
             \tlet b1 = core::hint::black_box((x & y).wrapping_shl(1));\n\
             \tlet b2 = core::hint::black_box(!(x ^ y));\n\
             \tlet b3 = core::hint::black_box(!(x | y));\n\
             \tlet raw = b0.wrapping_sub(b1).wrapping_add(b2).wrapping_sub(b3);\n"
        }
        // 6-term basis: (!x & y) + (x & !y) + !(x & y) - !(x | y) - (x | y) + (x & y) == x ^ y
        1 => {
            "\tlet b0 = core::hint::black_box(!x & y);\n\
             \tlet b1 = core::hint::black_box(x & !y);\n\
             \tlet b2 = core::hint::black_box(!(x & y));\n\
             \tlet b3 = core::hint::black_box(!(x | y));\n\
             \tlet b4 = core::hint::black_box(x | y);\n\
             \tlet b5 = core::hint::black_box(x & y);\n\
             \tlet raw = b0.wrapping_add(b1).wrapping_add(b2).wrapping_sub(b3).wrapping_sub(b4).wrapping_add(b5);\n"
        }
        // 5-term basis: (!x) + (!y) - !(x | y) - !(x ^ y) + (x & y) == x ^ y
        _ => {
            "\tlet b0 = core::hint::black_box(!x);\n\
             \tlet b1 = core::hint::black_box(!y);\n\
             \tlet b2 = core::hint::black_box(!(x | y));\n\
             \tlet b3 = core::hint::black_box(!(x ^ y));\n\
             \tlet b4 = core::hint::black_box(x & y);\n\
             \tlet raw = b0.wrapping_add(b1).wrapping_sub(b2).wrapping_sub(b3).wrapping_add(b4);\n"
        }
    }
}

fn emit_mba_variants(out: &mut String, rng: &mut BuildRng) {
    let add_v = (rng.next_u64() % 3) as u8;
    let add_alt_v = (add_v + 1 + (rng.next_u64() % 2) as u8) % 3;
    let sub_v = (rng.next_u64() % 3) as u8;
    let xor_v = (rng.next_u64() % 3) as u8;
    let xor_alt_v = (xor_v + 1 + (rng.next_u64() % 2) as u8) % 3;
    let r1 = rng.next_range(5, 59);
    let r2 = rng.next_range(7, 55);
    let r3 = rng.next_range(11, 51);

    // Full 64-bit algebraic zero identity combining consecutive 4-products (div by 24 -> 0 mod 8),
    // quadratic residue non-overlap mod 8, rotated XOR distributivity, and quadratic permutation roundtrip.
    out.push_str(&format!(
        "#[inline(never)]\npub fn vm_gen_nonlinear_zero(x: u64, y: u64) -> u64 {{\n\
         \tlet x = core::hint::black_box(x);\n\
         \tlet y = core::hint::black_box(y);\n\
         \tlet p1 = x.wrapping_mul(x.wrapping_add(1)).wrapping_mul(x.wrapping_add(2)).wrapping_mul(x.wrapping_add(3)) & 7;\n\
         \tlet p2 = y.wrapping_mul(y.wrapping_add(1)).wrapping_mul(y.wrapping_add(2)).wrapping_mul(y.wrapping_add(3)) & 7;\n\
         \tlet qr_lhs = x.wrapping_mul(x) & 7;\n\
         \tlet qr_rhs = y.wrapping_mul(y).wrapping_mul(7).wrapping_sub(1) & 7;\n\
         \tlet diff = qr_lhs ^ qr_rhs;\n\
         \tlet qr_eq = ((diff | diff.wrapping_neg()) >> 63) ^ 1;\n\
         \tlet rot_id = core::hint::black_box(x.rotate_left({r1}) ^ y.rotate_left({r1})) ^ core::hint::black_box((x ^ y).rotate_left({r1}));\n\
         \tlet xy = core::hint::black_box(x ^ y);\n\
         \tlet poly_id = vm_poly_decode(core::hint::black_box(vm_poly_encode(xy))) ^ xy;\n\
         \tcore::hint::black_box(p1.rotate_left({r2}) | p2.rotate_left({r3}) | qr_eq | rot_id | poly_id)\n\
         }}\n\n"
    ));

    let add_core = emit_mba_add_body(add_v);
    let add_alt_core = emit_mba_add_body(add_alt_v);
    let sub_core = emit_mba_sub_body(sub_v);
    let xor_core = emit_mba_xor_body(xor_v);
    let xor_alt_core = emit_mba_xor_body(xor_alt_v);

    out.push_str(&format!(
        "#[inline(never)]\npub fn vm_gen_mba_add(x: u64, y: u64) -> u64 {{\n\
         \tlet x = core::hint::black_box(x);\n\
         \tlet y = core::hint::black_box(y);\n\
         {add_core}\
         \tlet enc = vm_poly_encode(core::hint::black_box(raw));\n\
         \tlet dec = vm_poly_decode(core::hint::black_box(enc));\n\
         \tcore::hint::black_box(dec ^ vm_gen_nonlinear_zero(x, y))\n\
         }}\n\n\
         #[inline(never)]\npub fn vm_gen_mba_add_alt(x: u64, y: u64) -> u64 {{\n\
         \tlet x = core::hint::black_box(x);\n\
         \tlet y = core::hint::black_box(y);\n\
         {add_alt_core}\
         \tlet enc = vm_poly2_encode(core::hint::black_box(raw));\n\
         \tlet dec = vm_poly2_decode(core::hint::black_box(enc));\n\
         \tcore::hint::black_box(dec ^ vm_gen_nonlinear_zero(y, x))\n\
         }}\n\n\
         #[inline(never)]\npub fn vm_gen_mba_sub(x: u64, y: u64) -> u64 {{\n\
         \tlet x = core::hint::black_box(x);\n\
         \tlet y = core::hint::black_box(y);\n\
         {sub_core}\
         \tlet enc = vm_poly_encode(core::hint::black_box(raw));\n\
         \tlet dec = vm_poly_decode(core::hint::black_box(enc));\n\
         \tcore::hint::black_box(dec ^ vm_gen_nonlinear_zero(x, !y))\n\
         }}\n\n\
         #[inline(never)]\npub fn vm_gen_mba_xor(x: u64, y: u64) -> u64 {{\n\
         \tlet x = core::hint::black_box(x);\n\
         \tlet y = core::hint::black_box(y);\n\
         {xor_core}\
         \tlet enc = vm_poly_encode(core::hint::black_box(raw));\n\
         \tlet dec = vm_poly_decode(core::hint::black_box(enc));\n\
         \tcore::hint::black_box(dec ^ vm_gen_nonlinear_zero(y, x))\n\
         }}\n\n\
         #[inline(never)]\npub fn vm_gen_mba_xor_alt(x: u64, y: u64) -> u64 {{\n\
         \tlet x = core::hint::black_box(x);\n\
         \tlet y = core::hint::black_box(y);\n\
         {xor_alt_core}\
         \tlet enc = vm_poly2_encode(core::hint::black_box(raw));\n\
         \tlet dec = vm_poly2_decode(core::hint::black_box(enc));\n\
         \tcore::hint::black_box(dec ^ vm_gen_nonlinear_zero(x ^ y, y))\n\
         }}\n"
    ));
}

fn build_shuffled_policy_ops(rng: &mut BuildRng) -> Vec<BuildIr> {
    let mut ops = Vec::with_capacity(80);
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
    let tag_pe_nz = rng.next_odd_u64();
    let tag_now_nz = rng.next_odd_u64();

    let mut check_order = [0u8, 1, 2, 3, 4, 5];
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
            4 => {
                // Non-zero invariants: (pe_lo | pe_hi) != 0 and now_epoch >= 1
                // Prevents empty-input or all-zero input bypasses.
                ops.push(BuildIr::BitOr(10, 3, 4));
                ops.push(BuildIr::AssertNonZero(10, tag_pe_nz));
                ops.push(BuildIr::LoadImm(11, 1));
                ops.push(BuildIr::CmpGe(12, 7, 11));
                ops.push(BuildIr::AssertNonZero(12, tag_now_nz));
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

fn build_shuffled_policy_v2_ops(rng: &mut BuildRng) -> Vec<BuildIr> {
    let mut ops = Vec::with_capacity(140);
    ops.push(BuildIr::VerifySelf);
    ops.push(BuildIr::LoadInput(0, 0));
    ops.push(BuildIr::LoadInput(1, 1));
    ops.push(BuildIr::LoadInput(2, 2));
    ops.push(BuildIr::LoadInput(7, 27));
    ops.push(BuildIr::LoadInput(8, 28));
    ops.push(BuildIr::LoadInput(9, 29));
    ops.push(BuildIr::Push(9));
    ops.push(BuildIr::OpaqueGuard(7));

    let tag_tier = rng.next_odd_u64();
    let tag_dbg = rng.next_odd_u64();
    let tag_exp = rng.next_odd_u64();
    let tag_now_nz = rng.next_odd_u64();
    let tag_text_nz = rng.next_odd_u64();
    let tag_text_eq = rng.next_odd_u64();
    let tag_rdata_nz = rng.next_odd_u64();
    let tag_rdata_eq = rng.next_odd_u64();
    let tag_struct_nz = rng.next_odd_u64();
    let tag_struct_eq = rng.next_odd_u64();

    let mut check_order = [0u8, 1, 2, 3, 4, 5, 6];
    rng.shuffle(&mut check_order);

    let emit_hash256_check = |ops: &mut Vec<BuildIr>, actual_base: u8, expected_base: u8, tag_nz: u64, tag_eq: u64| {
        ops.push(BuildIr::LoadInput(3, actual_base));
        ops.push(BuildIr::LoadInput(4, actual_base + 1));
        ops.push(BuildIr::LoadInput(5, actual_base + 2));
        ops.push(BuildIr::LoadInput(6, actual_base + 3));
        ops.push(BuildIr::BitOr(10, 3, 4));
        ops.push(BuildIr::BitOr(11, 5, 6));
        ops.push(BuildIr::BitOr(10, 10, 11));
        ops.push(BuildIr::AssertNonZero(10, tag_nz));

        ops.push(BuildIr::LoadInput(10, expected_base));
        ops.push(BuildIr::LoadInput(11, expected_base + 1));
        ops.push(BuildIr::LoadInput(12, expected_base + 2));
        ops.push(BuildIr::LoadInput(13, expected_base + 3));
        ops.push(BuildIr::CmpEq(10, 3, 10));
        ops.push(BuildIr::CmpEq(11, 4, 11));
        ops.push(BuildIr::CmpEq(12, 5, 12));
        ops.push(BuildIr::CmpEq(13, 6, 13));
        ops.push(BuildIr::MbaAdd(10, 10, 11));
        ops.push(BuildIr::MbaAdd(12, 12, 13));
        ops.push(BuildIr::MbaAdd(14, 10, 12));
        ops.push(BuildIr::LoadImm(15, 4));
        ops.push(BuildIr::CmpEq(14, 14, 15));
        ops.push(BuildIr::AssertNonZero(14, tag_eq));
        ops.push(BuildIr::FoldTrace(3));
        ops.push(BuildIr::FoldTrace(4));
        ops.push(BuildIr::FoldTrace(5));
        ops.push(BuildIr::FoldTrace(6));
    };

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
                ops.push(BuildIr::LoadImm(11, 1));
                ops.push(BuildIr::CmpGe(12, 7, 11));
                ops.push(BuildIr::AssertNonZero(12, tag_now_nz));
            }
            3 => {
                ops.push(BuildIr::CmpGe(11, 8, 7));
                ops.push(BuildIr::AssertNonZero(11, tag_exp));
            }
            4 => emit_hash256_check(&mut ops, 3, 7, tag_text_nz, tag_text_eq),
            5 => emit_hash256_check(&mut ops, 11, 15, tag_rdata_nz, tag_rdata_eq),
            _ => emit_hash256_check(&mut ops, 19, 23, tag_struct_nz, tag_struct_eq),
        }
    }

    let mix_rot = rng.next_range(7, 53) as u8;
    ops.push(BuildIr::Pop(14));
    ops.push(BuildIr::LoadInput(3, 3));
    ops.push(BuildIr::LoadInput(4, 19));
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

fn main() {
    println!("cargo:rerun-if-env-changed=KIWI_VM_BUILD_SECRET");
    println!("cargo:rerun-if-env-changed=KIWI_VM_BUILD_SEED");
    println!("cargo:rerun-if-env-changed=KIWI_VM_REQUIRE_SECRET");
    println!("cargo:rerun-if-changed=build.rs");

    let secret = env::var("KIWI_VM_BUILD_SECRET")
        .ok()
        .filter(|s| !s.is_empty());
    let require_secret = env::var("KIWI_VM_REQUIRE_SECRET")
        .ok()
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false);

    if require_secret {
        match secret.as_deref() {
            Some(s) if s.len() >= 16 => {}
            _ => panic!(
                "KIWI_VM_REQUIRE_SECRET=1 requires KIWI_VM_BUILD_SECRET to be set (at least 16 bytes)"
            ),
        }
    }

    if env::var("PROFILE").as_deref() == Ok("release") && secret.is_none() {
        println!(
            "cargo:warning=kiwi-vm built in release profile without KIWI_VM_BUILD_SECRET; using per-build ephemeral entropy"
        );
    }

    let parsed_seed = parse_build_seed();
    let mut rng = BuildRng::from_entropy(secret.as_deref(), parsed_seed);

    // Derive VM_BUILD_ID as an independent one-way post-seed RNG output,
    // guaranteed never to equal KIWI_VM_BUILD_SEED or blake3(secret)[0..8].
    let mut vm_build_id = rng.next_u64() | 1;
    if Some(vm_build_id) == parsed_seed {
        vm_build_id = rng.next_u64() | 1;
    }

    let mut pool: [u8; 256] = [0; 256];
    for (i, slot) in pool.iter_mut().enumerate() {
        *slot = i as u8;
    }
    rng.shuffle(&mut pool);

    let op_fn_names = [
        "op_nop_noise",       // 0
        "op_load_imm",        // 1
        "op_load_input",      // 2
        "op_mba_add",         // 3
        "op_mba_sub",         // 4
        "op_mba_xor",         // 5
        "op_rotl",            // 6
        "op_cmpeq",           // 7
        "op_cmpge",           // 8
        "op_fold_trace",      // 9
        "op_assert_zero",     // 10
        "op_assert_nonzero",  // 11
        "op_select",          // 12
        "op_mix_sbox",        // 13
        "op_push",            // 14
        "op_pop",             // 15
        "op_verify_self",     // 16
        "op_opaque_guard",    // 17
        "op_finalize_proof",  // 18
        "op_halt",            // 19
        "op_mba_add_b",       // 20
        "op_mba_xor_b",       // 21
        "op_cmpeq_b",         // 22
        "op_cmpge_b",         // 23
        "op_assert_zero_b",   // 24
        "op_assert_nonzero_b",// 25
        "op_block_sync",      // 26
        "op_jmp",             // 27
        "op_jz",              // 28
        "op_jnz",             // 29
        "op_call",            // 30
        "op_ret",             // 31
        "op_mba_mul",         // 32
        "op_bit_and",         // 33
        "op_bit_or",          // 34
        "op_shr",             // 35
        "op_trap",            // 36
        "op_opaque_skip",     // 37
    ];
    let op_count = op_fn_names.len();
    let op_bytes: Vec<u8> = pool[..op_count].to_vec();

    let op_nop = op_bytes[0];
    let op_load_imm = op_bytes[1];
    let op_load_in = op_bytes[2];
    let op_mba_add = op_bytes[3];
    let op_mba_xor = op_bytes[5];
    let op_rotl = op_bytes[6];
    let op_cmpeq = op_bytes[7];
    let op_cmpge = op_bytes[8];
    let op_fold = op_bytes[9];
    let op_assert_z = op_bytes[10];
    let op_assert_nz = op_bytes[11];
    let op_mix_sbox = op_bytes[13];
    let op_push = op_bytes[14];
    let op_pop = op_bytes[15];
    let op_verify_self = op_bytes[16];
    let op_opaque = op_bytes[17];
    let op_finalize = op_bytes[18];
    let op_halt = op_bytes[19];
    let op_mba_add_b = op_bytes[20];
    let op_mba_xor_b = op_bytes[21];
    let op_cmpeq_b = op_bytes[22];
    let op_cmpge_b = op_bytes[23];
    let op_assert_z_b = op_bytes[24];
    let op_assert_nz_b = op_bytes[25];
    let op_block_sync = op_bytes[26];
    let op_bit_or = op_bytes[34];
    let op_trap = op_bytes[36];
    let op_opaque_skip = op_bytes[37];

    let mut reg_perm: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    rng.shuffle(&mut reg_perm);

    let keystream_spec = KeystreamSpec::random(&mut rng);
    let keystream_iv0 = rng.next_odd_u64();
    let keystream_iv1 = rng.next_odd_u64();
    let trace_salt = rng.next_u64();
    let mba_mask_a = rng.next_u64();
    let mba_mask_b = rng.next_u64();
    let mba_mask_c = rng.next_u64();
    let poly1 = QuadPoly::random(&mut rng);
    let poly2 = QuadPoly::random(&mut rng);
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
    let iv_rot0 = rng.next_range(5, 57);
    let iv_rot1 = rng.next_range(7, 55);
    let compile_rng_salt = rng.next_u64();
    let compile_rng_weyl = rng.next_odd_u64();
    let compile_rng_m1 = rng.next_odd_u64();
    let compile_rng_m2 = rng.next_odd_u64();

    let mut sbox = [0u8; 256];
    for (i, slot) in sbox.iter_mut().enumerate() {
        *slot = i as u8;
    }
    rng.shuffle(&mut sbox);

    let mac_key = rng.next_bytes32();
    let seal_key = rng.next_bytes32();
    let trace_key = rng.next_bytes32();
    let poison_key = rng.next_bytes32();
    let commit_key = rng.next_bytes32();
    let dual_key = rng.next_bytes32();
    let prog_digest_key = rng.next_bytes32();
    let ctx_key = rng.next_bytes32();
    let baseline_key = rng.next_bytes32();
    let policy_tag_key = rng.next_bytes32();
    let release_key = rng.next_bytes32();

    let mask_reg_at = |reg: u8, pc: usize| -> u8 {
        let lo = (reg & 0x0F) ^ ((pc as u8).wrapping_mul(reg_op_mask_salt) & 0x0F);
        let chaff = ((pc as u64).wrapping_mul(reg_step_mul) ^ imm_xor_mask).rotate_right(11) as u8;
        (chaff & 0xF0) | lo
    };

    let compile_build_policy =
        |ops: &[BuildIr], nonce: u64, prefer_alt: bool, rng_ref: &mut BuildRng| -> (Vec<u8>, [u8; 32]) {
            let mut plain = Vec::with_capacity(ops.len() * 24);
            let mut emitted_non_nop: u64 = 0;
            let mut label_pcs: BTreeMap<usize, u32> = BTreeMap::new();
            let mut next_dead_label: u32 = 0xD000_0001;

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
                // Inject an opaque-predicate guarded dead path decoy block mid-policy.
                if (idx == 8 || idx == 20) && !matches!(op, BuildIr::Halt | BuildIr::FinalizeProof) {
                    let lid = next_dead_label;
                    next_dead_label = next_dead_label.wrapping_add(1);
                    let probe = (rng_ref.next_u64() & 0x0F) as u8;
                    plain.push(op_opaque_skip);
                    let rp = plain.len();
                    plain.push(mask_reg_at(probe, rp));
                    let fixup_pos = plain.len();
                    plain.extend_from_slice(&[0u8; 4]);
                    let lid_mask = (imm_xor_mask as u32) ^ (nonce as u32);
                    plain.extend_from_slice(&(lid ^ lid_mask).to_le_bytes());
                    emitted_non_nop += 1;

                    // Decoy dead-path instructions (never executed unless attacker tampers).
                    plain.push(op_assert_nz);
                    let dp = plain.len();
                    plain.push(mask_reg_at(probe, dp));
                    let d_tag_pc = plain.len() as u64;
                    let d_enc_tag = rng_ref.next_odd_u64()
                        ^ imm_xor_mask
                        ^ nonce.rotate_left(imm_rot)
                        ^ d_tag_pc.wrapping_mul(reg_step_mul);
                    plain.extend_from_slice(&d_enc_tag.to_le_bytes());
                    plain.push(op_trap);

                    // Sync label immediately after decoy block.
                    plain.push(op_block_sync);
                    plain.extend_from_slice(&(lid ^ lid_mask).to_le_bytes());
                    let block_pc = plain.len();
                    label_pcs.insert(block_pc, lid);

                    let pc_mask = ((imm_xor_mask >> 32) as u32) ^ (nonce.rotate_left(13) as u32);
                    let encoded_pc = ((block_pc as u32) ^ pc_mask).to_le_bytes();
                    plain[fixup_pos..fixup_pos + 4].copy_from_slice(&encoded_pc);
                }

                let use_b = ((rng_ref.next_u64() & 1) == 1) ^ prefer_alt;
                match op {
                    BuildIr::LoadImm(d, imm) => {
                        plain.push(op_load_imm);
                        let p1 = plain.len();
                        plain.push(mask_reg_at(d, p1));
                        let imm_pc = plain.len() as u64;
                        let s0 = rng_ref.next_u64();
                        let s1 = imm.wrapping_sub(s0);
                        let enc0 = s0
                            ^ imm_xor_mask
                            ^ nonce.rotate_left(imm_rot)
                            ^ imm_pc.wrapping_mul(reg_step_mul);
                        let enc1 = s1
                            ^ mba_mask_a
                            ^ nonce.rotate_right(imm_rot)
                            ^ imm_pc.wrapping_mul(reg_step_weyl);
                        plain.extend_from_slice(&enc0.to_le_bytes());
                        plain.extend_from_slice(&enc1.to_le_bytes());
                        emitted_non_nop += 1;
                    }
                    BuildIr::LoadInput(d, slot) => {
                        plain.push(op_load_in);
                        let pc = plain.len();
                        plain.push(mask_reg_at(d, pc));
                        let slot_pc = plain.len() as u8;
                        let masked_slot = slot
                            ^ slot_pc.wrapping_mul(reg_op_mask_salt)
                            ^ (imm_xor_mask as u8);
                        plain.push(masked_slot);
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
                    BuildIr::BitOr(d, l, r) => {
                        plain.push(op_bit_or);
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
                        let tag_pc = plain.len() as u64;
                        let enc_tag = tag
                            ^ imm_xor_mask
                            ^ nonce.rotate_left(imm_rot)
                            ^ tag_pc.wrapping_mul(reg_step_mul);
                        plain.extend_from_slice(&enc_tag.to_le_bytes());
                        emitted_non_nop += 1;
                    }
                    BuildIr::AssertNonZero(r, tag) => {
                        plain.push(if use_b { op_assert_nz_b } else { op_assert_nz });
                        let p1 = plain.len();
                        plain.push(mask_reg_at(r, p1));
                        let tag_pc = plain.len() as u64;
                        let enc_tag = tag
                            ^ imm_xor_mask
                            ^ nonce.rotate_left(imm_rot)
                            ^ tag_pc.wrapping_mul(reg_step_mul);
                        plain.extend_from_slice(&enc_tag.to_le_bytes());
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
                        let mode_pc = plain.len() as u8;
                        plain.push(mode_pc.wrapping_mul(reg_op_mask_salt));
                        let exp_pc = plain.len() as u64;
                        let enc_exp = emitted_non_nop
                            ^ imm_xor_mask
                            ^ nonce.rotate_right(imm_rot)
                            ^ exp_pc.wrapping_mul(reg_step_weyl);
                        plain.extend_from_slice(&enc_exp.to_le_bytes());
                    }
                    BuildIr::Halt => {
                        plain.push(op_halt);
                    }
                }
            }

            let mut ks_s0 = keystream_iv0 ^ nonce.rotate_left(iv_rot0);
            let mut ks_s1 = keystream_iv1 ^ nonce.rotate_right(iv_rot1);
            let mut prev_cipher = (vm_build_id & 0xFF) as u8;
            let mut ct = Vec::with_capacity(plain.len());
            for (pc, &p) in plain.iter().enumerate() {
                if let Some(&lid) = label_pcs.get(&pc) {
                    let (ns0, ns1, np) = keystream_spec.reseed_block(
                        keystream_iv0,
                        keystream_iv1,
                        iv_rot0,
                        iv_rot1,
                        reg_step_mul,
                        reg_step_weyl,
                        trace_salt,
                        nonce,
                        pc as u64,
                        lid,
                    );
                    ks_s0 = ns0;
                    ks_s1 = ns1;
                    prev_cipher = np;
                }
                let ks = keystream_spec.advance(&mut ks_s0, &mut ks_s1, pc as u64, prev_cipher);
                let c = p ^ ks;
                ct.push(c);
                prev_cipher = c;
            }

            let mut mac_hasher = blake3::Hasher::new_keyed(&mac_key);
            mac_hasher.update(&vm_build_id.to_le_bytes());
            mac_hasher.update(&nonce.to_le_bytes());
            mac_hasher.update(&(ct.len() as u64).to_le_bytes());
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

    let policy_v2_ops_a = build_shuffled_policy_v2_ops(&mut rng);
    let policy_v2_ops_b = build_shuffled_policy_v2_ops(&mut rng);
    let policy_v2_nonce = rng.next_odd_u64();
    let policy_v2_nonce_b = rng.next_odd_u64();
    let (policy_v2_ct, policy_v2_mac) =
        compile_build_policy(&policy_v2_ops_a, policy_v2_nonce, false, &mut rng);
    let (policy_v2_ct_b, policy_v2_mac_b) =
        compile_build_policy(&policy_v2_ops_b, policy_v2_nonce_b, true, &mut rng);

    let mut dispatch_order: Vec<u8> = (0..op_count as u8).collect();
    rng.shuffle(&mut dispatch_order);

    let mut out = String::new();
    out.push_str(&format!("pub const VM_BUILD_ID: u64 = 0x{vm_build_id:016X};\n"));
    out.push_str(&format!("pub const VM_OP_COUNT: usize = {op_count};\n"));
    out.push_str(&format!("pub const VM_REG_STEP_ROT: u32 = {reg_step_rot};\n"));
    out.push_str(&format!("pub const VM_IMM_ROT: u32 = {imm_rot};\n"));
    out.push_str(&format!("pub const VM_IV_ROT: u32 = {iv_rot0};\n"));
    out.push_str(&format!("pub const VM_IV_ROT1: u32 = {iv_rot1};\n\n"));

    emit_split_u64(&mut out, "vm_ptr_mask_u64", ptr_mask, &mut rng);
    out.push_str("#[inline(always)]\npub fn vm_ptr_mask() -> usize { vm_ptr_mask_u64() as usize }\n");
    emit_split_u64(&mut out, "vm_slot_salt_mul_u64", slot_salt_mul, &mut rng);
    out.push_str("#[inline(always)]\npub fn vm_slot_salt_mul() -> usize { vm_slot_salt_mul_u64() as usize }\n");
    emit_split_u8(&mut out, "vm_dispatch_xor", dispatch_xor, &mut rng);
    emit_split_u8(&mut out, "vm_reg_op_mask_salt", reg_op_mask_salt, &mut rng);

    emit_split_u64(&mut out, "vm_keystream_iv0", keystream_iv0, &mut rng);
    emit_split_u64(&mut out, "vm_keystream_iv1", keystream_iv1, &mut rng);
    emit_split_u64(&mut out, "vm_trace_salt", trace_salt, &mut rng);
    emit_split_u64(&mut out, "vm_mba_mask_a", mba_mask_a, &mut rng);
    emit_split_u64(&mut out, "vm_mba_mask_b", mba_mask_b, &mut rng);
    emit_split_u64(&mut out, "vm_mba_mask_c", mba_mask_c, &mut rng);
    emit_split_u64(&mut out, "vm_imm_xor_mask", imm_xor_mask, &mut rng);
    emit_split_u64(&mut out, "vm_reg_file_seed", reg_file_seed, &mut rng);
    emit_split_u64(&mut out, "vm_reg_step_weyl", reg_step_weyl, &mut rng);
    emit_split_u64(&mut out, "vm_reg_step_mul", reg_step_mul, &mut rng);
    emit_split_u64(&mut out, "vm_compile_rng_salt", compile_rng_salt, &mut rng);
    emit_split_u64(&mut out, "vm_compile_rng_weyl", compile_rng_weyl, &mut rng);
    emit_split_u64(&mut out, "vm_compile_rng_m1", compile_rng_m1, &mut rng);
    emit_split_u64(&mut out, "vm_compile_rng_m2", compile_rng_m2, &mut rng);
    emit_split_u64(&mut out, "precompiled_policy_nonce", policy_nonce, &mut rng);
    emit_split_u64(&mut out, "precompiled_policy_b_nonce", policy_nonce_b, &mut rng);
    emit_split_u64(&mut out, "precompiled_policy_v2_nonce", policy_v2_nonce, &mut rng);
    emit_split_u64(&mut out, "precompiled_policy_v2_b_nonce", policy_v2_nonce_b, &mut rng);
    out.push('\n');

    emit_quad_poly(&mut out, "vm_poly", &poly1, &mut rng);
    out.push('\n');
    emit_quad_poly(&mut out, "vm_poly2", &poly2, &mut rng);
    out.push('\n');

    keystream_spec.emit_code(&mut out, &mut rng);
    out.push('\n');
    emit_mba_variants(&mut out, &mut rng);
    out.push('\n');

    emit_masked_key32(&mut out, "vm_mac_key", &mac_key, &mut rng);
    emit_masked_key32(&mut out, "vm_seal_key", &seal_key, &mut rng);
    emit_masked_key32(&mut out, "vm_trace_key", &trace_key, &mut rng);
    emit_masked_key32(&mut out, "vm_poison_key", &poison_key, &mut rng);
    emit_masked_key32(&mut out, "vm_commit_key", &commit_key, &mut rng);
    emit_masked_key32(&mut out, "vm_dual_key", &dual_key, &mut rng);
    emit_masked_key32(&mut out, "vm_prog_digest_key", &prog_digest_key, &mut rng);
    emit_masked_key32(&mut out, "vm_ctx_key", &ctx_key, &mut rng);
    emit_masked_key32(&mut out, "vm_baseline_key", &baseline_key, &mut rng);
    emit_masked_key32(&mut out, "vm_policy_tag_key", &policy_tag_key, &mut rng);
    emit_masked_key32(&mut out, "vm_release_key", &release_key, &mut rng);
    out.push('\n');

    emit_masked_byte_table(&mut out, "vm_op", &op_bytes, &mut rng);
    for (idx, fn_name) in op_fn_names.iter().enumerate() {
        out.push_str(&format!(
            "#[inline(always)]\npub fn {fn_name}() -> u8 {{ vm_op({idx}) }}\n"
        ));
    }
    out.push('\n');

    emit_masked_byte_table(&mut out, "vm_dispatch_init_order_u8", &dispatch_order, &mut rng);
    out.push_str(
        "#[inline(always)]\npub fn vm_dispatch_init_order(idx: usize) -> usize { vm_dispatch_init_order_u8(idx) as usize }\n\n",
    );

    emit_masked_byte_table(&mut out, "vm_reg_perm_u8", &reg_perm, &mut rng);
    out.push_str(
        "#[inline(always)]\npub fn vm_reg_perm(idx: usize) -> usize { (vm_reg_perm_u8(idx & 0x0F) & 0x0F) as usize }\n\n",
    );

    emit_masked_byte_table(&mut out, "vm_sbox_lookup_usize", &sbox, &mut rng);
    out.push_str(
        "#[inline(always)]\npub fn vm_sbox_lookup(b: u8) -> u8 { vm_sbox_lookup_usize(b as usize) }\n\n",
    );

    out.push_str("pub const PRECOMPILED_POLICY_MAC: [u8; 32] = [");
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

    out.push_str("\npub const PRECOMPILED_POLICY_V2_MAC: [u8; 32] = [");
    for b in policy_v2_mac {
        out.push_str(&format!("0x{b:02X}, "));
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "pub const PRECOMPILED_POLICY_V2_CIPHERTEXT: [u8; {}] = [\n",
        policy_v2_ct.len()
    ));
    for chunk in policy_v2_ct.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str("];\n");

    out.push_str("\npub const PRECOMPILED_POLICY_V2_B_MAC: [u8; 32] = [");
    for b in policy_v2_mac_b {
        out.push_str(&format!("0x{b:02X}, "));
    }
    out.push_str("];\n");
    out.push_str(&format!(
        "pub const PRECOMPILED_POLICY_V2_B_CIPHERTEXT: [u8; {}] = [\n",
        policy_v2_ct_b.len()
    ));
    for chunk in policy_v2_ct_b.chunks(16) {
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
