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
        let mut h = blake3::Hasher::new_derive_key("kiwi-vm-build-master-seed-v3");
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
        domain.update(b"kiwi-vm-rng-stream-v3");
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

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() & 0xFFFF_FFFF) as u32
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn next_odd_u64(&mut self) -> u64 {
        self.next_u64() | 0x0001_0001_0001_0001
    }

    fn next_odd_u32(&mut self) -> u32 {
        self.next_u32() | 0x0001_0001
    }

    fn next_mult4_nonzero_u64(&mut self) -> u64 {
        (self.next_u64() & !3u64) | 4u64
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
        let a2 = rng.next_mult4_nonzero_u64();
        let poly = Self { a0, a1, a1_inv, a2 };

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

struct BijectionSpec {
    m1: u64,
    c1: u64,
    s1: u32,
    f_m1: u32,
    f_c1: u32,
    f_r1: u32,
    f_m2: u32,
    f_c2: u32,
    f_r2: u32,
    f_m3: u32,
    f_c3: u32,
    f_r3: u32,
    poly: QuadPoly,
    s2: u32,
    m2: u64,
    c2: u64,
}

impl BijectionSpec {
    fn random(rng: &mut BuildRng) -> Self {
        Self {
            m1: rng.next_odd_u64(),
            c1: rng.next_u64(),
            s1: rng.next_range(17, 33),
            f_m1: rng.next_odd_u32(),
            f_c1: rng.next_u32(),
            f_r1: rng.next_range(5, 27),
            f_m2: rng.next_odd_u32(),
            f_c2: rng.next_u32(),
            f_r2: rng.next_range(5, 27),
            f_m3: rng.next_odd_u32(),
            f_c3: rng.next_u32(),
            f_r3: rng.next_range(5, 27),
            poly: QuadPoly::random(rng),
            s2: rng.next_range(19, 35),
            m2: rng.next_odd_u64(),
            c2: rng.next_odd_u64(),
        }
    }

    fn eval(&self, x: u64) -> u64 {
        let mut z = x.wrapping_mul(self.m1).wrapping_add(self.c1);
        z ^= z >> self.s1;
        let mut lo = z as u32;
        let mut hi = (z >> 32) as u32;
        lo ^=
            (hi.wrapping_mul(self.f_m1).rotate_left(self.f_r1) ^ self.f_c1).wrapping_add(hi >> 11);
        hi ^=
            (lo.wrapping_mul(self.f_m2).rotate_left(self.f_r2) ^ self.f_c2).wrapping_add(lo >> 13);
        lo ^= (hi.wrapping_mul(self.f_m3).rotate_left(self.f_r3) ^ self.f_c3).wrapping_add(hi >> 9);
        z = (lo as u64) | ((hi as u64) << 32);
        let p = self.poly.encode(z);
        let q = p ^ (p >> self.s2);
        q.wrapping_mul(self.m2)
    }

    fn emit_code(&self, out: &mut String, rng: &mut BuildRng) {
        emit_split_u64(out, "vm_bij_m1", self.m1, rng);
        emit_split_u64(out, "vm_bij_c1", self.c1, rng);
        emit_split_u64(out, "vm_bij_m2", self.m2, rng);
        emit_split_u64(out, "vm_bij_c2", self.c2, rng);
        emit_split_u64(out, "vm_bij_at_zero", self.eval(0), rng);
        emit_split_u64(out, "vm_bij_p0", self.poly.a0, rng);
        emit_split_u64(out, "vm_bij_p1", self.poly.a1, rng);
        emit_split_u64(out, "vm_bij_p2", self.poly.a2, rng);
        let packed_f1 = (self.f_m1 as u64) | ((self.f_c1 as u64) << 32);
        let packed_f2 = (self.f_m2 as u64) | ((self.f_c2 as u64) << 32);
        let packed_f3 = (self.f_m3 as u64) | ((self.f_c3 as u64) << 32);
        emit_split_u64(out, "vm_bij_f1", packed_f1, rng);
        emit_split_u64(out, "vm_bij_f2", packed_f2, rng);
        emit_split_u64(out, "vm_bij_f3", packed_f3, rng);

        out.push_str(&format!(
            "#[inline(always)]\npub fn vm_bijection(x: u64) -> u64 {{\n\
             \tlet mut z = core::hint::black_box(x).wrapping_mul(vm_bij_m1()).wrapping_add(vm_bij_c1());\n\
             \tz ^= z >> {};\n\
             \tlet f1 = vm_bij_f1();\n\
             \tlet f2 = vm_bij_f2();\n\
             \tlet f3 = vm_bij_f3();\n\
             \tlet mut lo = z as u32;\n\
             \tlet mut hi = (z >> 32) as u32;\n\
             \tlo ^= (hi.wrapping_mul(f1 as u32).rotate_left({}) ^ ((f1 >> 32) as u32)).wrapping_add(hi >> 11);\n\
             \thi ^= (lo.wrapping_mul(f2 as u32).rotate_left({}) ^ ((f2 >> 32) as u32)).wrapping_add(lo >> 13);\n\
             \tlo ^= (hi.wrapping_mul(f3 as u32).rotate_left({}) ^ ((f3 >> 32) as u32)).wrapping_add(hi >> 9);\n\
             \tz = (lo as u64) | ((hi as u64) << 32);\n\
             \tlet p = vm_bij_p0()\n\
             \t\t.wrapping_add(vm_bij_p1().wrapping_mul(z))\n\
             \t\t.wrapping_add(vm_bij_p2().wrapping_mul(z).wrapping_mul(z));\n\
             \tlet q = p ^ (p >> {});\n\
             \tcore::hint::black_box(q.wrapping_mul(vm_bij_m2()))\n\
             }}\n\n",
            self.s1, self.f_r1, self.f_r2, self.f_r3, self.s2
        ));
    }
}

struct DisguisedTwinPredSpec {
    sbox_s0: [u8; 256],
    sbox_s1: [u8; 256],
    sbox_t1: [u8; 256],
    m1: u64,
    k1: u64,
    sh1: u32,
    m2: u64,
    k2: u64,
    sh2: u32,
    out_mask: u64,
}

impl DisguisedTwinPredSpec {
    fn random(rng: &mut BuildRng) -> Self {
        let mut perm = [0u8; 256];
        for (i, slot) in perm.iter_mut().enumerate() {
            *slot = i as u8;
        }
        rng.shuffle(&mut perm);
        let delta0 = (1 + (rng.next_u64() % 255)) as usize;
        let mut sbox_s0 = [0u8; 256];
        let mut sbox_s1 = [0u8; 256];
        let mut sbox_t1 = [0u8; 256];
        for i in 0..256 {
            let r = rng.next_u8();
            sbox_s0[i] = r;
            sbox_s1[i] = r ^ perm[i];
            sbox_t1[i] = r ^ perm[i ^ delta0];
        }
        let m1 = rng.next_odd_u64();
        let k1 = rng.next_odd_u64();
        let sh1 = rng.next_range(17, 31);
        let m2 = rng.next_odd_u64();
        let k2 = rng.next_odd_u64();
        let sh2 = rng.next_range(19, 35);
        let out_mask = rng.next_odd_u64();
        Self {
            sbox_s0,
            sbox_s1,
            sbox_t1,
            m1,
            k1,
            sh1,
            m2,
            k2,
            sh2,
            out_mask,
        }
    }

    fn emit_code(&self, out: &mut String, rng: &mut BuildRng) {
        emit_split_u64(out, "vm_pred_m1", self.m1, rng);
        emit_split_u64(out, "vm_pred_k1", self.k1, rng);
        emit_split_u64(out, "vm_pred_m2", self.m2, rng);
        emit_split_u64(out, "vm_pred_k2", self.k2, rng);
        emit_split_u64(out, "vm_pred_om", self.out_mask, rng);
        out.push_str(&format!(
            "static VM_PRED_SPN_S0: [u8; 256] = {:?};\n\
             static VM_PRED_SPN_S1: [u8; 256] = {:?};\n\
             static VM_PRED_SPN_T1: [u8; 256] = {:?};\n\n\
             #[inline(always)]\nfn vm_pred_subbytes(x: u64, lane0_twin: bool) -> u64 {{\n\
             \tlet b = x.to_le_bytes();\n\
             \tlet mut r = [0u8; 8];\n\
             \tlet s0 = core::hint::black_box(&VM_PRED_SPN_S0);\n\
             \tlet s1 = core::hint::black_box(&VM_PRED_SPN_S1);\n\
             \tlet t1 = core::hint::black_box(&VM_PRED_SPN_T1);\n\
             \tr[0] = s0[b[0] as usize] ^ if lane0_twin {{ t1[b[0] as usize] }} else {{ s1[b[0] as usize] }};\n\
             \tr[1] = s0[b[1] as usize] ^ s1[b[1] as usize];\n\
             \tr[2] = s0[b[2] as usize] ^ s1[b[2] as usize];\n\
             \tr[3] = s0[b[3] as usize] ^ s1[b[3] as usize];\n\
             \tr[4] = s0[b[4] as usize] ^ s1[b[4] as usize];\n\
             \tr[5] = s0[b[5] as usize] ^ s1[b[5] as usize];\n\
             \tr[6] = s0[b[6] as usize] ^ s1[b[6] as usize];\n\
             \tr[7] = s0[b[7] as usize] ^ s1[b[7] as usize];\n\
             \tu64::from_le_bytes(r)\n\
             }}\n\n\
             #[inline(always)]\npub fn vm_pred_poly_a(x: u64) -> u64 {{\n\
             \tlet bx = core::hint::black_box(x);\n\
             \tlet mut y = vm_pred_subbytes(bx, false).wrapping_mul(vm_pred_m1());\n\
             \ty ^= (y >> {}) ^ vm_pred_k1();\n\
             \tlet mut z = vm_pred_subbytes(y, false).wrapping_mul(vm_pred_m2());\n\
             \tz ^= (z >> {}) ^ vm_pred_k2();\n\
             \tcore::hint::black_box(z ^ vm_pred_om())\n\
             }}\n\n\
             #[inline(always)]\npub fn vm_pred_poly_b(x: u64) -> u64 {{\n\
             \tlet bx = core::hint::black_box(x);\n\
             \tlet mut y = vm_pred_subbytes(bx, true).wrapping_mul(vm_pred_m1());\n\
             \ty ^= (y >> {}) ^ vm_pred_k1();\n\
             \tlet mut z = vm_pred_subbytes(y, false).wrapping_mul(vm_pred_m2());\n\
             \tz ^= (z >> {}) ^ vm_pred_k2();\n\
             \tcore::hint::black_box(z ^ vm_pred_om())\n\
             }}\n\n\
             #[inline(always)]\npub fn vm_pred_sbox_ne(x: u64) -> u64 {{\n\
             \tlet bx = core::hint::black_box(x);\n\
             \tlet s0 = core::hint::black_box(&VM_PRED_SPN_S0);\n\
             \tlet s1 = core::hint::black_box(&VM_PRED_SPN_S1);\n\
             \tlet t1 = core::hint::black_box(&VM_PRED_SPN_T1);\n\
             \tlet n0 = (bx & 0xFF) as usize;\n\
             \tlet n1 = ((bx >> 16) & 0xFF) as usize;\n\
             \tlet d0 = ((s0[n0] ^ s1[n0]) ^ (s0[n0] ^ t1[n0])) as u64;\n\
             \tlet d1 = ((s0[n1] ^ s1[n1]) ^ (s0[n1] ^ t1[n1])) as u64;\n\
             \tcore::hint::black_box(d0 | (d1 << 8))\n\
             }}\n\n\
             #[inline(always)]\npub fn vm_pred_twin_diff(x: u64) -> u64 {{\n\
             \tlet bx = core::hint::black_box(x);\n\
             \tlet dp = vm_pred_poly_a(bx) ^ vm_pred_poly_b(bx);\n\
             \tlet ds = vm_pred_sbox_ne(bx);\n\
             \tcore::hint::black_box(dp | ds)\n\
             }}\n\n",
            self.sbox_s0, self.sbox_s1, self.sbox_t1, self.sh1, self.sh2, self.sh1, self.sh2
        ));
    }
}

struct WbKeyNetwork {
    iv: [u64; 4],
    rk: [u64; 12],
    ks: [[u8; 256]; 4],
    kt64: [u64; 256],
    poly: QuadPoly,
}

impl WbKeyNetwork {
    fn random(rng: &mut BuildRng) -> Self {
        let mut iv = [0u64; 4];
        for slot in &mut iv {
            *slot = rng.next_odd_u64();
        }
        let mut rk = [0u64; 12];
        for slot in &mut rk {
            *slot = rng.next_odd_u64();
        }
        let mut ks = [[0u8; 256]; 4];
        for tbl in &mut ks {
            for (i, slot) in tbl.iter_mut().enumerate() {
                *slot = i as u8;
            }
            rng.shuffle(tbl);
        }
        let mut kt64 = [0u64; 256];
        for slot in &mut kt64 {
            *slot = rng.next_u64();
        }
        let poly = QuadPoly::random(rng);
        Self {
            iv,
            rk,
            ks,
            kt64,
            poly,
        }
    }

    fn round_f(&self, x: u64, rk: u64) -> u64 {
        let mut bytes = x.to_le_bytes();
        let mut acc = rk;
        for (i, b) in bytes.iter_mut().enumerate() {
            let s = self.ks[i & 3][*b as usize];
            *b = s;
            acc = acc.rotate_left(9) ^ self.kt64[(s ^ (i as u8)) as usize];
        }
        let sub = u64::from_le_bytes(bytes);
        let y = sub ^ acc;
        self.poly.encode(y).rotate_left(13)
    }

    fn derive(&self, domain_tag: u64, context_salt: &[u8]) -> [u8; 32] {
        let mut s0 = self.iv[0] ^ domain_tag;
        let mut s1 = self.iv[1].wrapping_add(domain_tag.rotate_left(17));
        let mut s2 = self.iv[2] ^ domain_tag.wrapping_mul(self.rk[0]);
        let mut s3 = self.iv[3].wrapping_sub(domain_tag.rotate_right(23));

        let len_u64 = context_salt.len() as u64;
        s0 ^= len_u64.wrapping_mul(self.rk[1]);
        s2 = s2.wrapping_add(len_u64.rotate_left(29));
        for (idx, &b) in context_salt.iter().enumerate() {
            let t = self.kt64[(b ^ (idx as u8)) as usize];
            let sb = self.ks[0][b.wrapping_add(idx as u8) as usize] as u64;
            s0 = s0.rotate_left(7) ^ t;
            s1 = s1.wrapping_add(t.rotate_right(19) ^ sb);
            s2 ^= s0.wrapping_mul(self.rk[2]);
            s3 = s3.rotate_right(11).wrapping_add(s1 ^ s2);
        }

        for r in 0..8usize {
            let k_a = self.rk[4 + r];
            let k_b = self.rk[4 + ((r + 3) & 7)];
            let k_c = self.rk[4 + ((r + 5) & 7)];
            let k_d = self.rk[4 + ((r + 7) & 7)];
            s0 ^= self.round_f(s1, k_a);
            s2 = s2.wrapping_add(self.round_f(s3, k_b));
            s1 ^= self.round_f(s2, k_c);
            s3 = s3.wrapping_add(self.round_f(s0, k_d));
            let tmp = s0;
            s0 = s1;
            s1 = s2;
            s2 = s3;
            s3 = tmp;
        }

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&s0.to_le_bytes());
        out[8..16].copy_from_slice(&s1.to_le_bytes());
        out[16..24].copy_from_slice(&s2.to_le_bytes());
        out[24..32].copy_from_slice(&s3.to_le_bytes());
        out
    }

    fn emit_code(&self, out: &mut String, rng: &mut BuildRng) {
        for (i, &v) in self.iv.iter().enumerate() {
            emit_split_u64(out, &format!("vm_wb_iv{i}"), v, rng);
        }
        for (i, &v) in self.rk.iter().enumerate() {
            emit_split_u64(out, &format!("vm_wb_rk{i}"), v, rng);
        }
        emit_split_u64(out, "vm_wb_p0", self.poly.a0, rng);
        emit_split_u64(out, "vm_wb_p1", self.poly.a1, rng);
        emit_split_u64(out, "vm_wb_p2", self.poly.a2, rng);

        for (i, tbl) in self.ks.iter().enumerate() {
            emit_masked_byte_table(out, &format!("vm_wb_ks{i}"), tbl, rng);
        }

        let mut kt_s0 = [0u64; 256];
        let mut kt_s1 = [0u64; 256];
        let kt_rot = rng.next_range(5, 59);
        let kt_idx_mask = rng.next_u8() | 1;
        for (i, &val) in self.kt64.iter().enumerate() {
            let p = rng.next_u64();
            let slot = i ^ (kt_idx_mask as usize);
            kt_s1[slot] = p;
            kt_s0[slot] = val.rotate_left(kt_rot) ^ p;
        }
        out.push_str("static VM_WB_KT64_S0: [u64; 256] = [\n");
        for chunk in kt_s0.chunks(4) {
            out.push_str("    ");
            for v in chunk {
                out.push_str(&format!("0x{v:016X}, "));
            }
            out.push('\n');
        }
        out.push_str("];\nstatic VM_WB_KT64_S1: [u64; 256] = [\n");
        for chunk in kt_s1.chunks(4) {
            out.push_str("    ");
            for v in chunk {
                out.push_str(&format!("0x{v:016X}, "));
            }
            out.push('\n');
        }
        out.push_str(&format!(
            "];\n#[inline(always)]\nfn vm_wb_kt64(idx: u8) -> u64 {{\n\
             \tlet slot = (idx ^ 0x{kt_idx_mask:02X}) as usize;\n\
             \tlet a = unsafe {{ core::ptr::read_volatile(&VM_WB_KT64_S0[slot]) }};\n\
             \tlet b = unsafe {{ core::ptr::read_volatile(&VM_WB_KT64_S1[slot]) }};\n\
             \tcore::hint::black_box((a ^ b).rotate_right({kt_rot}))\n\
             }}\n\n"
        ));

        out.push_str(
            "#[inline(always)]\nfn vm_wb_rk_idx(idx: usize) -> u64 {\n\
             \tmatch idx {\n\
             \t\t0 => vm_wb_rk4(),\n\
             \t\t1 => vm_wb_rk5(),\n\
             \t\t2 => vm_wb_rk6(),\n\
             \t\t3 => vm_wb_rk7(),\n\
             \t\t4 => vm_wb_rk8(),\n\
             \t\t5 => vm_wb_rk9(),\n\
             \t\t6 => vm_wb_rk10(),\n\
             \t\t_ => vm_wb_rk11(),\n\
             \t}\n\
             }\n\n\
             #[inline(always)]\nfn vm_wb_round_f(x: u64, rk: u64, p0: u64, p1: u64, p2: u64) -> u64 {\n\
             \tlet mut bytes = x.to_le_bytes();\n\
             \tlet mut acc = rk;\n\
             \tfor (i, b) in bytes.iter_mut().enumerate() {\n\
             \t\tlet s = match i & 3 {\n\
             \t\t\t0 => vm_wb_ks0(*b as usize),\n\
             \t\t\t1 => vm_wb_ks1(*b as usize),\n\
             \t\t\t2 => vm_wb_ks2(*b as usize),\n\
             \t\t\t_ => vm_wb_ks3(*b as usize),\n\
             \t\t};\n\
             \t\t*b = s;\n\
             \t\tacc = acc.rotate_left(9) ^ vm_wb_kt64(s ^ (i as u8));\n\
             \t}\n\
             \tlet sub = u64::from_le_bytes(bytes);\n\
             \tlet y = sub ^ acc;\n\
             \tp0.wrapping_add(p1.wrapping_mul(y))\n\
             \t\t.wrapping_add(p2.wrapping_mul(y).wrapping_mul(y))\n\
             \t\t.rotate_left(13)\n\
             }\n\n\
             #[inline(never)]\npub fn vm_wb_derive_key(domain_tag: u64, context_salt: &[u8]) -> [u8; 32] {\n\
             \tlet rk0 = vm_wb_rk0();\n\
             \tlet rk1 = vm_wb_rk1();\n\
             \tlet rk2 = vm_wb_rk2();\n\
             \tlet p0 = vm_wb_p0();\n\
             \tlet p1 = vm_wb_p1();\n\
             \tlet p2 = vm_wb_p2();\n\
             \tlet mut s0 = vm_wb_iv0() ^ domain_tag;\n\
             \tlet mut s1 = vm_wb_iv1().wrapping_add(domain_tag.rotate_left(17));\n\
             \tlet mut s2 = vm_wb_iv2() ^ domain_tag.wrapping_mul(rk0);\n\
             \tlet mut s3 = vm_wb_iv3().wrapping_sub(domain_tag.rotate_right(23));\n\
             \tlet len_u64 = context_salt.len() as u64;\n\
             \ts0 ^= len_u64.wrapping_mul(rk1);\n\
             \ts2 = s2.wrapping_add(len_u64.rotate_left(29));\n\
             \tfor (idx, &b) in context_salt.iter().enumerate() {\n\
             \t\tlet t = vm_wb_kt64(b ^ (idx as u8));\n\
             \t\tlet sb = vm_wb_ks0(b.wrapping_add(idx as u8) as usize) as u64;\n\
             \t\ts0 = s0.rotate_left(7) ^ t;\n\
             \t\ts1 = s1.wrapping_add(t.rotate_right(19) ^ sb);\n\
             \t\ts2 ^= s0.wrapping_mul(rk2);\n\
             \t\ts3 = s3.rotate_right(11).wrapping_add(s1 ^ s2);\n\
             \t}\n\
             \tfor r in 0..8usize {\n\
             \t\tlet k_a = vm_wb_rk_idx(r);\n\
             \t\tlet k_b = vm_wb_rk_idx((r + 3) & 7);\n\
             \t\tlet k_c = vm_wb_rk_idx((r + 5) & 7);\n\
             \t\tlet k_d = vm_wb_rk_idx((r + 7) & 7);\n\
             \t\ts0 ^= vm_wb_round_f(s1, k_a, p0, p1, p2);\n\
             \t\ts2 = s2.wrapping_add(vm_wb_round_f(s3, k_b, p0, p1, p2));\n\
             \t\ts1 ^= vm_wb_round_f(s2, k_c, p0, p1, p2);\n\
             \t\ts3 = s3.wrapping_add(vm_wb_round_f(s0, k_d, p0, p1, p2));\n\
             \t\tlet tmp = s0;\n\
             \t\ts0 = s1;\n\
             \t\ts1 = s2;\n\
             \t\ts2 = s3;\n\
             \t\ts3 = tmp;\n\
             \t}\n\
             \tlet mut out = [0u8; 32];\n\
             \tout[0..8].copy_from_slice(&s0.to_le_bytes());\n\
             \tout[8..16].copy_from_slice(&s1.to_le_bytes());\n\
             \tout[16..24].copy_from_slice(&s2.to_le_bytes());\n\
             \tout[24..32].copy_from_slice(&s3.to_le_bytes());\n\
             \tout\n\
             }\n\n",
        );
    }
}

fn emit_wb_nib_table(out: &mut String, name: &str, raw: &[u8; 256], rng: &mut BuildRng) {
    let im = rng.next_u8() | 1;
    let om = rng.next_u8() | 1;
    let mut enc = [0u8; 256];
    for i in 0..256usize {
        enc[i ^ (im as usize)] = raw[i] ^ om;
    }
    let upper = name.to_ascii_uppercase();
    out.push_str(&format!("static {upper}_T: [u8; 256] = [\n"));
    for chunk in enc.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "];\n#[inline(always)]\npub fn {name}(hi: u8, lo: u8) -> u8 {{\n\
         \tlet idx = (((hi & 0x0F) << 4) | (lo & 0x0F)) ^ 0x{im:02X};\n\
         \tcore::hint::black_box({upper}_T[idx as usize] ^ 0x{om:02X})\n\
         }}\n"
    ));
}

fn emit_wb_nib16(out: &mut String, name: &str, raw: &[u8; 16], rng: &mut BuildRng) {
    let im = (rng.next_u8() & 0x0F) | 1;
    let om = rng.next_u8() | 1;
    let mut enc = [0u8; 16];
    for i in 0..16usize {
        enc[i ^ (im as usize)] = raw[i] ^ om;
    }
    let upper = name.to_ascii_uppercase();
    out.push_str(&format!("static {upper}_T: [u8; 16] = {enc:?};\n"));
    out.push_str(&format!(
        "#[inline(always)]\npub fn {name}(nib: u8) -> u8 {{\n\
         \tlet idx = ((nib & 0x0F) ^ 0x{im:02X}) as usize;\n\
         \tcore::hint::black_box(({upper}_T[idx] ^ 0x{om:02X}) & 0x0F)\n\
         }}\n"
    ));
}

fn emit_wb_tboxes(out: &mut String, rng: &mut BuildRng) {
    let make_perm16 = |r: &mut BuildRng| -> ([u8; 16], [u8; 16]) {
        let mut p = [0u8; 16];
        for (i, slot) in p.iter_mut().enumerate() {
            *slot = i as u8;
        }
        r.shuffle(&mut p);
        let mut inv = [0u8; 16];
        for (i, &v) in p.iter().enumerate() {
            inv[v as usize] = i as u8;
        }
        (p, inv)
    };

    let (e_a, e_a_inv) = make_perm16(rng);
    let (e_b, e_b_inv) = make_perm16(rng);
    let (e_out, e_out_inv) = make_perm16(rng);

    let mut sub_a0 = [0u8; 256];
    let mut sub_a1 = [0u8; 256];
    let mut sub_b0 = [0u8; 256];
    let mut sub_b1 = [0u8; 256];
    for z in 0..16u8 {
        for b in 0..16u8 {
            let idx = ((z << 4) | b) as usize;
            let d0 = (z as i8) - (b as i8);
            let (x0, nb0) = if d0 < 0 {
                ((d0 + 16) as u8, 1u8)
            } else {
                (d0 as u8, 0u8)
            };
            sub_a0[idx] = (nb0 << 4) | e_a[x0 as usize];
            sub_b0[idx] = (nb0 << 4) | e_b[x0 as usize];

            let d1 = (z as i8) - (b as i8) - 1;
            let (x1, nb1) = if d1 < 0 {
                ((d1 + 16) as u8, 1u8)
            } else {
                (d1 as u8, 0u8)
            };
            sub_a1[idx] = (nb1 << 4) | e_a[x1 as usize];
            sub_b1[idx] = (nb1 << 4) | e_b[x1 as usize];
        }
    }

    let mut nib_xor = [0u8; 256];
    let mut nib_and = [0u8; 256];
    let mut nib_or = [0u8; 256];
    let mut nib_add0 = [0u8; 256];
    let mut nib_add1 = [0u8; 256];
    let mut nib_sub0 = [0u8; 256];
    let mut nib_sub1 = [0u8; 256];
    for ea in 0..16u8 {
        for eb in 0..16u8 {
            let idx = ((ea << 4) | eb) as usize;
            let a = e_a_inv[ea as usize];
            let b = e_b_inv[eb as usize];
            nib_xor[idx] = e_out[(a ^ b) as usize];
            nib_and[idx] = e_out[(a & b) as usize];
            nib_or[idx] = e_out[(a | b) as usize];

            let s0 = a + b;
            nib_add0[idx] = ((s0 >> 4) << 4) | e_out[(s0 & 0x0F) as usize];
            let s1 = a + b + 1;
            nib_add1[idx] = ((s1 >> 4) << 4) | e_out[(s1 & 0x0F) as usize];

            let ds0 = (a as i8) - (b as i8);
            let (rs0, br0) = if ds0 < 0 {
                ((ds0 + 16) as u8, 1u8)
            } else {
                (ds0 as u8, 0u8)
            };
            nib_sub0[idx] = (br0 << 4) | e_out[rs0 as usize];

            let ds1 = (a as i8) - (b as i8) - 1;
            let (rs1, br1) = if ds1 < 0 {
                ((ds1 + 16) as u8, 1u8)
            } else {
                (ds1 as u8, 0u8)
            };
            nib_sub1[idx] = (br1 << 4) | e_out[rs1 as usize];
        }
    }

    let mut reblind0 = [0u8; 256];
    let mut reblind1 = [0u8; 256];
    for eo in 0..16u8 {
        for bo in 0..16u8 {
            let idx = ((eo << 4) | bo) as usize;
            let v = e_out_inv[eo as usize];
            let s0 = v + bo;
            reblind0[idx] = ((s0 >> 4) << 4) | (s0 & 0x0F);
            let s1 = v + bo + 1;
            reblind1[idx] = ((s1 >> 4) << 4) | (s1 & 0x0F);
        }
    }

    emit_wb_nib16(out, "vm_wb_enc_a_nib", &e_a, rng);
    emit_wb_nib16(out, "vm_wb_enc_b_nib", &e_b, rng);
    emit_wb_nib16(out, "vm_wb_dec_out_nib", &e_out_inv, rng);
    emit_wb_nib_table(out, "vm_wb_unblind_sub_a0", &sub_a0, rng);
    emit_wb_nib_table(out, "vm_wb_unblind_sub_a1", &sub_a1, rng);
    emit_wb_nib_table(out, "vm_wb_unblind_sub_b0", &sub_b0, rng);
    emit_wb_nib_table(out, "vm_wb_unblind_sub_b1", &sub_b1, rng);
    emit_wb_nib_table(out, "vm_wb_nib_xor", &nib_xor, rng);
    emit_wb_nib_table(out, "vm_wb_nib_and", &nib_and, rng);
    emit_wb_nib_table(out, "vm_wb_nib_or", &nib_or, rng);
    emit_wb_nib_table(out, "vm_wb_nib_add0", &nib_add0, rng);
    emit_wb_nib_table(out, "vm_wb_nib_add1", &nib_add1, rng);
    emit_wb_nib_table(out, "vm_wb_nib_sub0", &nib_sub0, rng);
    emit_wb_nib_table(out, "vm_wb_nib_sub1", &nib_sub1, rng);
    emit_wb_nib_table(out, "vm_wb_reblind_add0", &reblind0, rng);
    emit_wb_nib_table(out, "vm_wb_reblind_add1", &reblind1, rng);

    out.push_str(
        "\n#[inline(always)]\npub fn vm_wb_tbox_xor_blinded(z1: u64, b1: u64, z2: u64, b2: u64, b_out: u64) -> u64 {\n\
         \tlet mut br1 = 0u8;\n\
         \tlet mut br2 = 0u8;\n\
         \tlet mut cry = 0u8;\n\
         \tlet mut acc = 0u64;\n\
         \tfor n in 0..16u32 {\n\
         \t\tlet sh = n * 4;\n\
         \t\tlet r1 = if br1 == 0 { vm_wb_unblind_sub_a0((z1 >> sh) as u8, (b1 >> sh) as u8) } else { vm_wb_unblind_sub_a1((z1 >> sh) as u8, (b1 >> sh) as u8) };\n\
         \t\tbr1 = r1 >> 4;\n\
         \t\tlet r2 = if br2 == 0 { vm_wb_unblind_sub_b0((z2 >> sh) as u8, (b2 >> sh) as u8) } else { vm_wb_unblind_sub_b1((z2 >> sh) as u8, (b2 >> sh) as u8) };\n\
         \t\tbr2 = r2 >> 4;\n\
         \t\tlet eo = vm_wb_nib_xor(r1, r2);\n\
         \t\tlet rb = if cry == 0 { vm_wb_reblind_add0(eo, (b_out >> sh) as u8) } else { vm_wb_reblind_add1(eo, (b_out >> sh) as u8) };\n\
         \t\tcry = rb >> 4;\n\
         \t\tacc |= ((rb & 0x0F) as u64) << sh;\n\
         \t}\n\
         \tcore::hint::black_box(acc)\n\
         }\n\n\
         #[inline(always)]\npub fn vm_wb_tbox_and_blinded(z1: u64, b1: u64, z2: u64, b2: u64, b_out: u64) -> u64 {\n\
         \tlet mut br1 = 0u8;\n\
         \tlet mut br2 = 0u8;\n\
         \tlet mut cry = 0u8;\n\
         \tlet mut acc = 0u64;\n\
         \tfor n in 0..16u32 {\n\
         \t\tlet sh = n * 4;\n\
         \t\tlet r1 = if br1 == 0 { vm_wb_unblind_sub_a0((z1 >> sh) as u8, (b1 >> sh) as u8) } else { vm_wb_unblind_sub_a1((z1 >> sh) as u8, (b1 >> sh) as u8) };\n\
         \t\tbr1 = r1 >> 4;\n\
         \t\tlet r2 = if br2 == 0 { vm_wb_unblind_sub_b0((z2 >> sh) as u8, (b2 >> sh) as u8) } else { vm_wb_unblind_sub_b1((z2 >> sh) as u8, (b2 >> sh) as u8) };\n\
         \t\tbr2 = r2 >> 4;\n\
         \t\tlet eo = vm_wb_nib_and(r1, r2);\n\
         \t\tlet rb = if cry == 0 { vm_wb_reblind_add0(eo, (b_out >> sh) as u8) } else { vm_wb_reblind_add1(eo, (b_out >> sh) as u8) };\n\
         \t\tcry = rb >> 4;\n\
         \t\tacc |= ((rb & 0x0F) as u64) << sh;\n\
         \t}\n\
         \tcore::hint::black_box(acc)\n\
         }\n\n\
         #[inline(always)]\npub fn vm_wb_tbox_or_blinded(z1: u64, b1: u64, z2: u64, b2: u64, b_out: u64) -> u64 {\n\
         \tlet mut br1 = 0u8;\n\
         \tlet mut br2 = 0u8;\n\
         \tlet mut cry = 0u8;\n\
         \tlet mut acc = 0u64;\n\
         \tfor n in 0..16u32 {\n\
         \t\tlet sh = n * 4;\n\
         \t\tlet r1 = if br1 == 0 { vm_wb_unblind_sub_a0((z1 >> sh) as u8, (b1 >> sh) as u8) } else { vm_wb_unblind_sub_a1((z1 >> sh) as u8, (b1 >> sh) as u8) };\n\
         \t\tbr1 = r1 >> 4;\n\
         \t\tlet r2 = if br2 == 0 { vm_wb_unblind_sub_b0((z2 >> sh) as u8, (b2 >> sh) as u8) } else { vm_wb_unblind_sub_b1((z2 >> sh) as u8, (b2 >> sh) as u8) };\n\
         \t\tbr2 = r2 >> 4;\n\
         \t\tlet eo = vm_wb_nib_or(r1, r2);\n\
         \t\tlet rb = if cry == 0 { vm_wb_reblind_add0(eo, (b_out >> sh) as u8) } else { vm_wb_reblind_add1(eo, (b_out >> sh) as u8) };\n\
         \t\tcry = rb >> 4;\n\
         \t\tacc |= ((rb & 0x0F) as u64) << sh;\n\
         \t}\n\
         \tcore::hint::black_box(acc)\n\
         }\n\n\
         #[inline(always)]\npub fn vm_wb_tbox_add_blinded(z1: u64, b1: u64, z2: u64, b2: u64, b_out: u64) -> u64 {\n\
         \tlet mut br1 = 0u8;\n\
         \tlet mut br2 = 0u8;\n\
         \tlet mut add_c = 0u8;\n\
         \tlet mut cry = 0u8;\n\
         \tlet mut acc = 0u64;\n\
         \tfor n in 0..16u32 {\n\
         \t\tlet sh = n * 4;\n\
         \t\tlet r1 = if br1 == 0 { vm_wb_unblind_sub_a0((z1 >> sh) as u8, (b1 >> sh) as u8) } else { vm_wb_unblind_sub_a1((z1 >> sh) as u8, (b1 >> sh) as u8) };\n\
         \t\tbr1 = r1 >> 4;\n\
         \t\tlet r2 = if br2 == 0 { vm_wb_unblind_sub_b0((z2 >> sh) as u8, (b2 >> sh) as u8) } else { vm_wb_unblind_sub_b1((z2 >> sh) as u8, (b2 >> sh) as u8) };\n\
         \t\tbr2 = r2 >> 4;\n\
         \t\tlet eo = if add_c == 0 { vm_wb_nib_add0(r1, r2) } else { vm_wb_nib_add1(r1, r2) };\n\
         \t\tadd_c = eo >> 4;\n\
         \t\tlet rb = if cry == 0 { vm_wb_reblind_add0(eo, (b_out >> sh) as u8) } else { vm_wb_reblind_add1(eo, (b_out >> sh) as u8) };\n\
         \t\tcry = rb >> 4;\n\
         \t\tacc |= ((rb & 0x0F) as u64) << sh;\n\
         \t}\n\
         \tcore::hint::black_box(acc)\n\
         }\n\n\
         #[inline(always)]\npub fn vm_wb_tbox_sub_blinded(z1: u64, b1: u64, z2: u64, b2: u64, b_out: u64) -> u64 {\n\
         \tlet mut br1 = 0u8;\n\
         \tlet mut br2 = 0u8;\n\
         \tlet mut sub_b = 0u8;\n\
         \tlet mut cry = 0u8;\n\
         \tlet mut acc = 0u64;\n\
         \tfor n in 0..16u32 {\n\
         \t\tlet sh = n * 4;\n\
         \t\tlet r1 = if br1 == 0 { vm_wb_unblind_sub_a0((z1 >> sh) as u8, (b1 >> sh) as u8) } else { vm_wb_unblind_sub_a1((z1 >> sh) as u8, (b1 >> sh) as u8) };\n\
         \t\tbr1 = r1 >> 4;\n\
         \t\tlet r2 = if br2 == 0 { vm_wb_unblind_sub_b0((z2 >> sh) as u8, (b2 >> sh) as u8) } else { vm_wb_unblind_sub_b1((z2 >> sh) as u8, (b2 >> sh) as u8) };\n\
         \t\tbr2 = r2 >> 4;\n\
         \t\tlet eo = if sub_b == 0 { vm_wb_nib_sub0(r1, r2) } else { vm_wb_nib_sub1(r1, r2) };\n\
         \t\tsub_b = eo >> 4;\n\
         \t\tlet rb = if cry == 0 { vm_wb_reblind_add0(eo, (b_out >> sh) as u8) } else { vm_wb_reblind_add1(eo, (b_out >> sh) as u8) };\n\
         \t\tcry = rb >> 4;\n\
         \t\tacc |= ((rb & 0x0F) as u64) << sh;\n\
         \t}\n\
         \tcore::hint::black_box(acc)\n\
         }\n\n\
         #[inline(always)]\npub fn vm_wb_add_to_xor_blind(z: u64, b_add: u64, m_xor: u64) -> u64 {\n\
         \tlet mut br = 0u8;\n\
         \tlet mut acc = 0u64;\n\
         \tfor n in 0..16u32 {\n\
         \t\tlet sh = n * 4;\n\
         \t\tlet r = if br == 0 { vm_wb_unblind_sub_a0((z >> sh) as u8, (b_add >> sh) as u8) } else { vm_wb_unblind_sub_a1((z >> sh) as u8, (b_add >> sh) as u8) };\n\
         \t\tbr = r >> 4;\n\
         \t\tlet em = vm_wb_enc_b_nib((m_xor >> sh) as u8);\n\
         \t\tlet eo = vm_wb_nib_xor(r, em);\n\
         \t\tlet out_n = vm_wb_dec_out_nib(eo);\n\
         \t\tacc |= (out_n as u64) << sh;\n\
         \t}\n\
         \tcore::hint::black_box(acc)\n\
         }\n\n\
         #[inline(always)]\npub fn vm_wb_xor_to_add_blind(u: u64, m_xor: u64, b_out: u64) -> u64 {\n\
         \tlet mut cry = 0u8;\n\
         \tlet mut acc = 0u64;\n\
         \tfor n in 0..16u32 {\n\
         \t\tlet sh = n * 4;\n\
         \t\tlet ea = vm_wb_enc_a_nib((u >> sh) as u8);\n\
         \t\tlet eb = vm_wb_enc_b_nib((m_xor >> sh) as u8);\n\
         \t\tlet eo = vm_wb_nib_xor(ea, eb);\n\
         \t\tlet rb = if cry == 0 { vm_wb_reblind_add0(eo, (b_out >> sh) as u8) } else { vm_wb_reblind_add1(eo, (b_out >> sh) as u8) };\n\
         \t\tcry = rb >> 4;\n\
         \t\tacc |= ((rb & 0x0F) as u64) << sh;\n\
         \t}\n\
         \tcore::hint::black_box(acc)\n\
         }\n\n\
         #[inline(always)]\npub fn vm_wb_tbox_cmpge_blinded(z1: u64, b1: u64, z2: u64, b2: u64, b_out: u64) -> u64 {\n\
         \tlet mut br1 = 0u8;\n\
         \tlet mut br2 = 0u8;\n\
         \tlet mut sub_b = 0u8;\n\
         \tfor n in 0..16u32 {\n\
         \t\tlet sh = n * 4;\n\
         \t\tlet r1 = if br1 == 0 { vm_wb_unblind_sub_a0((z1 >> sh) as u8, (b1 >> sh) as u8) } else { vm_wb_unblind_sub_a1((z1 >> sh) as u8, (b1 >> sh) as u8) };\n\
         \t\tbr1 = r1 >> 4;\n\
         \t\tlet r2 = if br2 == 0 { vm_wb_unblind_sub_b0((z2 >> sh) as u8, (b2 >> sh) as u8) } else { vm_wb_unblind_sub_b1((z2 >> sh) as u8, (b2 >> sh) as u8) };\n\
         \t\tbr2 = r2 >> 4;\n\
         \t\tlet eo = if sub_b == 0 { vm_wb_nib_sub0(r1, r2) } else { vm_wb_nib_sub1(r1, r2) };\n\
         \t\tsub_b = eo >> 4;\n\
         \t}\n\
         \tlet ge_bit = u64::from(sub_b == 0);\n\
         \tlet ge_mask = 0u64.wrapping_sub(ge_bit);\n\
         \tlet b_ge = b_out.wrapping_add(1);\n\
         \tcore::hint::black_box((b_ge & ge_mask) | (b_out & !ge_mask))\n\
         }\n\n",
    );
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
    fn init_stream(
        &self,
        wb: &WbKeyNetwork,
        dom_keystream: u64,
        iv0: u64,
        iv1: u64,
        iv_rot0: u32,
        iv_rot1: u32,
        build_id: u64,
        stream_nonce: u64,
    ) -> (u64, u64, u8) {
        let mut salt = [0u8; 16];
        salt[0..8].copy_from_slice(&build_id.to_le_bytes());
        salt[8..16].copy_from_slice(&stream_nonce.to_le_bytes());
        let derived = wb.derive(dom_keystream, &salt);
        let s0 = u64::from_le_bytes(derived[0..8].try_into().unwrap())
            ^ iv0
            ^ stream_nonce.rotate_left(iv_rot0);
        let s1 = u64::from_le_bytes(derived[8..16].try_into().unwrap())
            ^ iv1
            ^ stream_nonce.rotate_right(iv_rot1);
        let prev = derived[16] ^ ((build_id & 0xFF) as u8);
        (s0, s1, prev)
    }

    #[allow(clippy::too_many_arguments)]
    fn reseed_block(
        &self,
        wb: &WbKeyNetwork,
        dom_keystream: u64,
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
        let mut salt = [0u8; 20];
        salt[0..8].copy_from_slice(&stream_nonce.to_le_bytes());
        salt[8..16].copy_from_slice(&block_pc.to_le_bytes());
        salt[16..20].copy_from_slice(&label_id.to_le_bytes());
        let derived = wb.derive(dom_keystream, &salt);
        let lid = (label_id as u64).wrapping_mul(reg_step_mul) ^ trace_salt;
        let mut s0 = u64::from_le_bytes(derived[0..8].try_into().unwrap())
            ^ iv0
            ^ stream_nonce.rotate_left(iv_rot0)
            ^ block_pc.rotate_left(17)
            ^ lid;
        let mut s1 = u64::from_le_bytes(derived[8..16].try_into().unwrap())
            ^ iv1
            ^ stream_nonce.rotate_right(iv_rot1)
            ^ block_pc.wrapping_mul(reg_step_weyl)
            ^ lid.rotate_left(29);
        let p0 = derived[16] ^ (((s0 ^ s1 ^ block_pc) & 0xFF) as u8);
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
            "#[inline(never)]\npub fn vm_advance_keystream(s0: &mut u64, s1: &mut u64, pc: u64, cipher_feedback: u8) -> u8 {{\n\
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
             #[inline]\npub fn vm_init_keystream(stream_nonce: u64) -> (u64, u64, u8) {{\n\
             \tlet mut salt = [0u8; 16];\n\
             \tsalt[0..8].copy_from_slice(&VM_BUILD_ID.to_le_bytes());\n\
             \tsalt[8..16].copy_from_slice(&stream_nonce.to_le_bytes());\n\
             \tlet derived = vm_wb_derive_key(vm_dom_keystream(), &salt);\n\
             \tlet s0 = u64::from_le_bytes(derived[0..8].try_into().unwrap()) ^ vm_keystream_iv0() ^ stream_nonce.rotate_left(VM_IV_ROT);\n\
             \tlet s1 = u64::from_le_bytes(derived[8..16].try_into().unwrap()) ^ vm_keystream_iv1() ^ stream_nonce.rotate_right(VM_IV_ROT1);\n\
             \tlet prev = derived[16] ^ ((VM_BUILD_ID & 0xFF) as u8);\n\
             \t(s0, s1, prev)\n\
             }}\n\n\
             #[inline]\npub fn vm_reseed_block_keystream(stream_nonce: u64, block_pc: u64, label_id: u32) -> (u64, u64, u8) {{\n\
             \tlet mut salt = [0u8; 20];\n\
             \tsalt[0..8].copy_from_slice(&stream_nonce.to_le_bytes());\n\
             \tsalt[8..16].copy_from_slice(&block_pc.to_le_bytes());\n\
             \tsalt[16..20].copy_from_slice(&label_id.to_le_bytes());\n\
             \tlet derived = vm_wb_derive_key(vm_dom_keystream(), &salt);\n\
             \tlet lid = (label_id as u64).wrapping_mul(vm_reg_step_mul()) ^ vm_trace_salt();\n\
             \tlet mut s0 = u64::from_le_bytes(derived[0..8].try_into().unwrap()) ^ vm_keystream_iv0() ^ stream_nonce.rotate_left(VM_IV_ROT) ^ block_pc.rotate_left(17) ^ lid;\n\
             \tlet mut s1 = u64::from_le_bytes(derived[8..16].try_into().unwrap()) ^ vm_keystream_iv1() ^ stream_nonce.rotate_right(VM_IV_ROT1) ^ block_pc.wrapping_mul(vm_reg_step_weyl()) ^ lid.rotate_left(29);\n\
             \tlet p0 = derived[16] ^ (((s0 ^ s1 ^ block_pc) & 0xFF) as u8);\n\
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
            out.push_str(&format!("static {upper}_S0: u64 = 0x{a:016X};\n"));
            out.push_str(&format!("static {upper}_S1: u64 = 0x{b:016X};\n"));
            out.push_str(&format!("static {upper}_S2: u64 = 0x{c:016X};\n"));
            out.push_str(&format!(
                "#[inline(never)]\npub fn {fn_name}() -> u64 {{\n\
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
            out.push_str(&format!("static {upper}_S0: u64 = 0x{a:016X};\n"));
            out.push_str(&format!("static {upper}_S1: u64 = 0x{b:016X};\n"));
            out.push_str(&format!("static {upper}_S2: u64 = 0x{c:016X};\n"));
            out.push_str(&format!(
                "#[inline(never)]\npub fn {fn_name}() -> u64 {{\n\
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
            out.push_str(&format!("static {upper}_S0: u64 = 0x{a:016X};\n"));
            out.push_str(&format!("static {upper}_S1: u64 = 0x{b:016X};\n"));
            out.push_str(&format!("static {upper}_S2: u64 = 0x{c:016X};\n"));
            out.push_str(&format!(
                "#[inline(never)]\npub fn {fn_name}() -> u64 {{\n\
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
            out.push_str(&format!("static {upper}_S0: u64 = 0x{a:016X};\n"));
            out.push_str(&format!("static {upper}_S1: u64 = 0x{b:016X};\n"));
            out.push_str(&format!("static {upper}_S2: u64 = 0x{c:016X};\n"));
            out.push_str(&format!(
                "#[inline(never)]\npub fn {fn_name}() -> u64 {{\n\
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
    out.push_str(&format!("static {upper}_S0: u8 = 0x{s0:02X};\n"));
    out.push_str(&format!("static {upper}_S1: u8 = 0x{s1:02X};\n"));
    out.push_str(&format!("static {upper}_S2: u8 = 0x{s2:02X};\n"));
    out.push_str(&format!(
        "#[inline(never)]\npub fn {fn_name}() -> u8 {{\n\
         \tlet s0 = unsafe {{ core::ptr::read_volatile(&{upper}_S0) }};\n\
         \tlet s1 = unsafe {{ core::ptr::read_volatile(&{upper}_S1) }};\n\
         \tlet s2 = unsafe {{ core::ptr::read_volatile(&{upper}_S2) }};\n\
         \tcore::hint::black_box((s0 ^ s1).wrapping_sub(s2).rotate_right({rot}))\n\
         }}\n"
    ));
}

fn emit_masked_byte_table(out: &mut String, fn_name: &str, raw: &[u8], rng: &mut BuildRng) {
    let n = raw.len();
    let mut s0 = vec![0u8; n];
    let mut s1 = vec![0u8; n];
    let mut s2 = vec![0u8; n];
    let rot = rng.next_range(1, 7);
    let add_bias = (rng.next_u8() | 1).max(3);
    for i in 0..n {
        let p1 = rng.next_u8();
        let p2 = rng.next_u8();
        let step = (i as u8).wrapping_mul(add_bias);
        s1[i] = p1;
        s2[i] = p2;
        s0[i] = raw[i].rotate_left(rot).wrapping_add(step) ^ p1 ^ p2;
    }
    let upper = fn_name.to_ascii_uppercase();
    out.push_str(&format!("static {upper}_S0: [u8; {n}] = [\n"));
    for chunk in s0.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str(&format!("];\nstatic {upper}_S1: [u8; {n}] = [\n"));
    for chunk in s1.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str(&format!("];\nstatic {upper}_S2: [u8; {n}] = [\n"));
    for chunk in s2.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "];\npub fn {fn_name}(idx: usize) -> u8 {{\n\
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
        0 => {
            "\tlet b0 = core::hint::black_box(x & y);\n\
             \tlet b1 = core::hint::black_box(x | y);\n\
             \tlet b2 = core::hint::black_box(x ^ y);\n\
             \tlet b3 = core::hint::black_box(!x & y);\n\
             \tlet b4 = core::hint::black_box(x & !y);\n\
             \tlet raw = b0.wrapping_add(b1).wrapping_add(b2).wrapping_sub(b3).wrapping_sub(b4);\n"
        }
        1 => {
            "\tlet b0 = core::hint::black_box((x | y).wrapping_shl(1));\n\
             \tlet b1 = core::hint::black_box(x ^ y);\n\
             \tlet b2 = core::hint::black_box(!(x ^ y));\n\
             \tlet b3 = core::hint::black_box(!(x | y));\n\
             \tlet b4 = core::hint::black_box(x & y);\n\
             \tlet raw = b0.wrapping_sub(b1).wrapping_add(b2).wrapping_sub(b3).wrapping_sub(b4);\n"
        }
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
        0 => {
            "\tlet b0 = core::hint::black_box((x & !y).wrapping_shl(1));\n\
             \tlet b1 = core::hint::black_box(x ^ y);\n\
             \tlet b2 = core::hint::black_box(!(x | y));\n\
             \tlet b3 = core::hint::black_box(x & y);\n\
             \tlet b4 = core::hint::black_box(!(x ^ y));\n\
             \tlet raw = b0.wrapping_sub(b1).wrapping_add(b2).wrapping_add(b3).wrapping_sub(b4);\n"
        }
        1 => {
            "\tlet b0 = core::hint::black_box(x | y);\n\
             \tlet b1 = core::hint::black_box(!x & y);\n\
             \tlet b2 = core::hint::black_box(x & y);\n\
             \tlet b3 = core::hint::black_box(!y);\n\
             \tlet b4 = core::hint::black_box(!x);\n\
             \tlet b5 = core::hint::black_box(x & !y);\n\
             \tlet raw = b0.wrapping_sub(b1).wrapping_sub(b2).wrapping_add(b3).wrapping_sub(b4).wrapping_sub(b5);\n"
        }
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
        0 => {
            "\tlet b0 = core::hint::black_box(x | y);\n\
             \tlet b1 = core::hint::black_box((x & y).wrapping_shl(1));\n\
             \tlet b2 = core::hint::black_box(!(x ^ y));\n\
             \tlet b3 = core::hint::black_box(!(x | y));\n\
             \tlet raw = b0.wrapping_sub(b1).wrapping_add(b2).wrapping_sub(b3);\n"
        }
        1 => {
            "\tlet b0 = core::hint::black_box(!x & y);\n\
             \tlet b1 = core::hint::black_box(x & !y);\n\
             \tlet b2 = core::hint::black_box(!(x & y));\n\
             \tlet b3 = core::hint::black_box(!(x | y));\n\
             \tlet b4 = core::hint::black_box(x | y);\n\
             \tlet b5 = core::hint::black_box(x & y);\n\
             \tlet raw = b0.wrapping_add(b1).wrapping_add(b2).wrapping_sub(b3).wrapping_sub(b4).wrapping_add(b5);\n"
        }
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
    let add_v0 = (rng.next_u64() % 3) as u8;
    let add_v1 = (add_v0 + 1) % 3;
    let add_v2 = (add_v0 + 2) % 3;
    let sub_v0 = (rng.next_u64() % 3) as u8;
    let sub_v1 = (sub_v0 + 1) % 3;
    let sub_v2 = (sub_v0 + 2) % 3;
    let xor_v0 = (rng.next_u64() % 3) as u8;
    let xor_v1 = (xor_v0 + 1) % 3;
    let xor_v2 = (xor_v0 + 2) % 3;

    out.push_str(
        "#[inline(always)]\npub fn vm_gen_nonlinear_zero_inline(x: u64, y: u64) -> u64 {\n\
         \tlet x = core::hint::black_box(x);\n\
         \tlet y = core::hint::black_box(y);\n\
         \tlet d1 = vm_pred_poly_a(x) ^ vm_pred_poly_b(x);\n\
         \tlet z1 = ((d1 | d1.wrapping_neg()) >> 63) ^ 1;\n\
         \tlet d2 = vm_pred_sbox_ne(x ^ y.rotate_left(7));\n\
         \tlet z2 = ((d2 | d2.wrapping_neg()) >> 63) ^ 1;\n\
         \tcore::hint::black_box(z1 | z2)\n\
         }\n\n\
         #[inline(never)]\npub fn vm_gen_nonlinear_zero(x: u64, y: u64) -> u64 {\n\
         \tvm_gen_nonlinear_zero_inline(x, y)\n\
         }\n\n",
    );

    for (name, body) in [
        ("vm_inline_mba_add_0", emit_mba_add_body(add_v0)),
        ("vm_inline_mba_add_1", emit_mba_add_body(add_v1)),
        ("vm_inline_mba_add_2", emit_mba_add_body(add_v2)),
        ("vm_inline_mba_sub_0", emit_mba_sub_body(sub_v0)),
        ("vm_inline_mba_sub_1", emit_mba_sub_body(sub_v1)),
        ("vm_inline_mba_sub_2", emit_mba_sub_body(sub_v2)),
        ("vm_inline_mba_xor_0", emit_mba_xor_body(xor_v0)),
        ("vm_inline_mba_xor_1", emit_mba_xor_body(xor_v1)),
        ("vm_inline_mba_xor_2", emit_mba_xor_body(xor_v2)),
    ] {
        let slot_salt = rng.next_odd_u64();
        let mem_mask = rng.next_odd_u64();
        let d0 = rng.next_u64();
        let d1 = rng.next_u64();
        let d2 = rng.next_u64();
        let d3 = rng.next_u64();
        out.push_str(&format!(
            "#[inline(always)]\npub fn {name}(x: u64, y: u64) -> u64 {{\n\
             \tlet x = core::hint::black_box(x);\n\
             \tlet y = core::hint::black_box(y);\n\
             {body}\
             \tlet __kw_mem: [::core::sync::atomic::AtomicU64; 4] = [\n\
             \t\t::core::sync::atomic::AtomicU64::new(0x{d0:016X}),\n\
             \t\t::core::sync::atomic::AtomicU64::new(0x{d1:016X}),\n\
             \t\t::core::sync::atomic::AtomicU64::new(0x{d2:016X}),\n\
             \t\t::core::sync::atomic::AtomicU64::new(0x{d3:016X}),\n\
             \t];\n\
             \tlet __kw_ptr = core::hint::black_box(&__kw_mem);\n\
             \tlet __kw_slot = ((x ^ y ^ 0x{slot_salt:016X}) & 3) as usize;\n\
             \t__kw_ptr[__kw_slot].store(raw ^ 0x{mem_mask:016X}, ::core::sync::atomic::Ordering::Relaxed);\n\
             \tlet raw_mem = __kw_ptr[__kw_slot].load(::core::sync::atomic::Ordering::Relaxed) ^ 0x{mem_mask:016X};\n\
             \tcore::hint::black_box(raw_mem ^ vm_gen_nonlinear_zero_inline(x, y))\n\
             }}\n\n"
        ));
    }

    out.push_str(
        "#[inline(never)]\npub fn vm_gen_mba_add(x: u64, y: u64) -> u64 {\n\
         \tlet b1 = vm_mba_mask_a();\n\
         \tlet b2 = vm_mba_mask_b();\n\
         \tlet s = vm_wb_tbox_add_blinded(x.wrapping_add(b1), b1, y.wrapping_add(b2), b2, vm_mba_mask_c());\n\
         \tcore::hint::black_box(vm_inline_mba_sub_0(s, vm_mba_mask_c()))\n\
         }\n\n\
         #[inline(never)]\npub fn vm_gen_mba_sub(x: u64, y: u64) -> u64 {\n\
         \tlet b1 = vm_mba_mask_b();\n\
         \tlet b2 = vm_mba_mask_c();\n\
         \tlet s = vm_wb_tbox_sub_blinded(x.wrapping_add(b1), b1, y.wrapping_add(b2), b2, vm_mba_mask_a());\n\
         \tcore::hint::black_box(vm_inline_mba_sub_1(s, vm_mba_mask_a()))\n\
         }\n\n\
         #[inline(never)]\npub fn vm_gen_mba_xor(x: u64, y: u64) -> u64 {\n\
         \tlet b1 = vm_mba_mask_c();\n\
         \tlet b2 = vm_mba_mask_a();\n\
         \tlet s = vm_wb_tbox_xor_blinded(x.wrapping_add(b1), b1, y.wrapping_add(b2), b2, vm_mba_mask_b());\n\
         \tcore::hint::black_box(vm_inline_mba_sub_2(s, vm_mba_mask_b()))\n\
         }\n",
    );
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

    let emit_hash256_check =
        |ops: &mut Vec<BuildIr>, actual_base: u8, expected_base: u8, tag_nz: u64, tag_eq: u64| {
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

    let mut vm_build_id = rng.next_u64() | 1;
    if Some(vm_build_id) == parsed_seed {
        vm_build_id = rng.next_u64() | 1;
    }

    let mut pool: [u8; 256] = [0; 256];
    for (i, slot) in pool.iter_mut().enumerate() {
        *slot = i as u8;
    }
    rng.shuffle(&mut pool);

    let op_specs: [(&str, &str); 62] = [
        ("op_nop_noise", "h_nop_noise"),
        ("op_load_imm", "h_load_imm_a"),
        ("op_load_imm_b", "h_load_imm_b"),
        ("op_load_imm_c", "h_load_imm_c"),
        ("op_load_imm_lo32", "h_load_imm_lo32"),
        ("op_load_imm_hi32_mix", "h_load_imm_hi32_mix"),
        ("op_load_input", "h_load_input"),
        ("op_mba_add", "h_mba_add_a"),
        ("op_mba_add_b", "h_mba_add_b"),
        ("op_mba_add_c", "h_mba_add_c"),
        ("op_mba_sub", "h_mba_sub_a"),
        ("op_mba_sub_b", "h_mba_sub_b"),
        ("op_mba_sub_c", "h_mba_sub_c"),
        ("op_mba_xor", "h_mba_xor_a"),
        ("op_mba_xor_b", "h_mba_xor_b"),
        ("op_mba_xor_c", "h_mba_xor_c"),
        ("op_rotl", "h_rotl_a"),
        ("op_rotl_b", "h_rotl_b"),
        ("op_rotl_c", "h_rotl_c"),
        ("op_cmpeq", "h_cmpeq_a"),
        ("op_cmpeq_b", "h_cmpeq_b"),
        ("op_cmpeq_c", "h_cmpeq_c"),
        ("op_cmpge", "h_cmpge"),
        ("op_cmpge_b", "h_cmpge_alt"),
        ("op_fold_trace", "h_fold_trace"),
        ("op_assert_zero", "h_assert_zero_a"),
        ("op_assert_zero_b", "h_assert_zero_b"),
        ("op_assert_zero_c", "h_assert_zero_c"),
        ("op_assert_nonzero", "h_assert_nonzero_a"),
        ("op_assert_nonzero_b", "h_assert_nonzero_b"),
        ("op_assert_nonzero_c", "h_assert_nonzero_c"),
        ("op_select", "h_select"),
        ("op_mix_sbox", "h_mix_sbox"),
        ("op_push", "h_push"),
        ("op_pop", "h_pop"),
        ("op_verify_self", "h_verify_self"),
        ("op_opaque_guard", "h_opaque_guard"),
        ("op_finalize_proof", "h_finalize_proof"),
        ("op_halt", "h_halt"),
        ("op_block_sync", "h_block_sync"),
        ("op_jmp", "h_jmp"),
        ("op_jz", "h_jz"),
        ("op_jnz", "h_jnz"),
        ("op_call", "h_call"),
        ("op_ret", "h_ret"),
        ("op_mba_mul", "h_mba_mul"),
        ("op_bit_and", "h_bit_and"),
        ("op_bit_or", "h_bit_or"),
        ("op_shr", "h_shr"),
        ("op_trap", "h_trap_poison"),
        ("op_opaque_skip", "h_opaque_skip"),
        ("op_load_mem", "h_load_mem"),
        ("op_store_mem", "h_store_mem"),
        ("op_jmp_reg", "h_jmp_reg"),
        ("op_fused_add_xor", "h_fused_add_xor"),
        ("op_fused_add_rotl", "h_fused_add_rotl"),
        ("op_fused_xor_rotl", "h_fused_xor_rotl"),
        ("op_fused_cmpeq_assert_nz", "h_fused_cmpeq_assert_nz"),
        ("op_fused_load_imm_add", "h_fused_load_imm_add"),
        ("op_fused_load_imm_xor", "h_fused_load_imm_xor"),
        ("op_fused_xor_add", "h_fused_xor_add"),
        ("op_fused_sbox_add", "h_fused_sbox_add"),
    ];
    let op_count = op_specs.len();
    let op_bytes: Vec<u8> = pool[..op_count].to_vec();

    let op_nop = op_bytes[0];
    let op_load_imm_a = op_bytes[1];
    let op_load_imm_b = op_bytes[2];
    let op_load_imm_c = op_bytes[3];
    let op_load_imm_lo32 = op_bytes[4];
    let op_load_imm_hi32_mix = op_bytes[5];
    let op_load_in = op_bytes[6];
    let op_mba_add_a = op_bytes[7];
    let op_mba_add_b = op_bytes[8];
    let op_mba_add_c = op_bytes[9];
    let op_mba_sub_a = op_bytes[10];
    let op_mba_xor_a = op_bytes[13];
    let op_mba_xor_b = op_bytes[14];
    let op_mba_xor_c = op_bytes[15];
    let op_rotl_a = op_bytes[16];
    let op_rotl_b = op_bytes[17];
    let op_rotl_c = op_bytes[18];
    let op_cmpeq_a = op_bytes[19];
    let op_cmpeq_b = op_bytes[20];
    let op_cmpeq_c = op_bytes[21];
    let op_cmpge_a = op_bytes[22];
    let op_cmpge_b = op_bytes[23];
    let op_fold = op_bytes[24];
    let op_assert_z_a = op_bytes[25];
    let op_assert_z_b = op_bytes[26];
    let op_assert_z_c = op_bytes[27];
    let op_assert_nz_a = op_bytes[28];
    let op_assert_nz_b = op_bytes[29];
    let op_assert_nz_c = op_bytes[30];
    let op_mix_sbox = op_bytes[32];
    let op_push = op_bytes[33];
    let op_pop = op_bytes[34];
    let op_verify_self = op_bytes[35];
    let op_opaque = op_bytes[36];
    let op_finalize = op_bytes[37];
    let op_halt = op_bytes[38];
    let op_block_sync = op_bytes[39];
    let op_bit_or = op_bytes[47];
    let op_trap = op_bytes[49];
    let op_opaque_skip = op_bytes[50];
    let op_load_mem = op_bytes[51];
    let op_store_mem = op_bytes[52];
    let op_fused_add_xor = op_bytes[54];
    let op_fused_xor_rotl = op_bytes[56];
    let op_fused_cmpeq_assert_nz = op_bytes[57];
    let op_fused_xor_add = op_bytes[60];
    let op_fused_sbox_add = op_bytes[61];

    let mut reg_perm: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    rng.shuffle(&mut reg_perm);

    let keystream_spec = KeystreamSpec::random(&mut rng);
    let bijection_spec = BijectionSpec::random(&mut rng);
    let twin_pred_spec = DisguisedTwinPredSpec::random(&mut rng);
    let wb_key_net = WbKeyNetwork::random(&mut rng);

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
    let imm_rot = rng.next_range(3, 59);
    let iv_rot0 = rng.next_range(5, 57);
    let iv_rot1 = rng.next_range(7, 55);
    let compile_rng_salt = rng.next_u64();
    let compile_rng_weyl = rng.next_odd_u64();
    let compile_rng_m1 = rng.next_odd_u64();
    let compile_rng_m2 = rng.next_odd_u64();

    let ptr_masks: [u64; 4] = [
        rng.next_odd_u64(),
        rng.next_odd_u64(),
        rng.next_odd_u64(),
        rng.next_odd_u64(),
    ];
    let slot_salt_muls: [u64; 4] = [
        rng.next_odd_u64(),
        rng.next_odd_u64(),
        rng.next_odd_u64(),
        rng.next_odd_u64(),
    ];
    let dispatch_xors: [u8; 4] = [
        rng.next_u8() | 1,
        rng.next_u8() | 1,
        rng.next_u8() | 1,
        rng.next_u8() | 1,
    ];
    let dispatch_aux1 = rng.next_u8() | 1;
    let dispatch_mul3 = rng.next_u8() | 1;

    let mut sbox = [0u8; 256];
    for (i, slot) in sbox.iter_mut().enumerate() {
        *slot = i as u8;
    }
    rng.shuffle(&mut sbox);

    let dom_mac = rng.next_odd_u64();
    let dom_seal = rng.next_odd_u64();
    let dom_trace = rng.next_odd_u64();
    let dom_poison = rng.next_odd_u64();
    let dom_commit = rng.next_odd_u64();
    let dom_dual = rng.next_odd_u64();
    let dom_prog_digest = rng.next_odd_u64();
    let dom_ctx = rng.next_odd_u64();
    let dom_baseline = rng.next_odd_u64();
    let dom_policy_tag = rng.next_odd_u64();
    let dom_release = rng.next_odd_u64();
    let dom_keystream = rng.next_odd_u64();
    let dom_interlock = rng.next_odd_u64();
    let sbox_arx_mul = rng.next_odd_u64();
    let sbox_arx_rot = rng.next_range(7, 55);

    let mask_reg_at = |reg: u8, pc: usize| -> u8 {
        let lo = (reg & 0x0F) ^ ((pc as u8).wrapping_mul(reg_op_mask_salt) & 0x0F);
        let chaff = ((pc as u64).wrapping_mul(reg_step_mul) ^ imm_xor_mask).rotate_right(11) as u8;
        (chaff & 0xF0) | lo
    };

    let emit_dead_path = |plain: &mut Vec<u8>,
                          nonce: u64,
                          lid: u32,
                          label_pcs: &mut BTreeMap<usize, u32>,
                          rng_ref: &mut BuildRng| {
        let probe = (rng_ref.next_u64() & 0x0F) as u8;
        let tmp1 = (probe + 1) & 0x0F;
        let tmp2 = (probe + 2) & 0x0F;
        let lid_mask = (imm_xor_mask as u32) ^ (nonce as u32);
        let pc_mask = ((imm_xor_mask >> 32) as u32) ^ (nonce.rotate_left(13) as u32);

        plain.push(op_opaque_skip);
        let rp = plain.len();
        plain.push(mask_reg_at(probe, rp));
        let fixup_pos = plain.len();
        plain.extend_from_slice(&[0u8; 4]);
        plain.extend_from_slice(&(lid ^ lid_mask).to_le_bytes());

        match rng_ref.next_u64() % 3 {
            0 => {
                plain.push(op_mba_add_a);
                let p = plain.len();
                plain.push(mask_reg_at(tmp1, p));
                let p = plain.len();
                plain.push(mask_reg_at(probe, p));
                let p = plain.len();
                plain.push(mask_reg_at(tmp2, p));

                plain.push(op_mba_xor_a);
                let p = plain.len();
                plain.push(mask_reg_at(tmp2, p));
                let p = plain.len();
                plain.push(mask_reg_at(tmp1, p));
                let p = plain.len();
                plain.push(mask_reg_at(probe, p));

                plain.push(op_rotl_a);
                let p = plain.len();
                plain.push(mask_reg_at(tmp2, p));
                let p = plain.len();
                plain.push(mask_reg_at(tmp2, p));
                plain.push((rng_ref.next_u8() & 63).max(1));

                plain.push(op_assert_nz_a);
                let dp = plain.len();
                plain.push(mask_reg_at(tmp2, dp));
                let d_tag_pc = plain.len() as u64;
                let d_enc_tag = rng_ref.next_odd_u64()
                    ^ imm_xor_mask
                    ^ nonce.rotate_left(imm_rot)
                    ^ d_tag_pc.wrapping_mul(reg_step_mul);
                plain.extend_from_slice(&d_enc_tag.to_le_bytes());
                plain.push(op_trap);
            }
            1 => {
                let scratch_slot = 48u64 + (rng_ref.next_u64() & 15);
                plain.push(op_load_imm_a);
                let p = plain.len();
                plain.push(mask_reg_at(tmp1, p));
                let imm_pc = plain.len() as u64;
                let s0 = rng_ref.next_u64();
                let s1 = scratch_slot.wrapping_sub(s0);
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

                plain.push(op_store_mem);
                let p = plain.len();
                plain.push(mask_reg_at(tmp1, p));
                let p = plain.len();
                plain.push(mask_reg_at(probe, p));

                plain.push(op_load_mem);
                let p = plain.len();
                plain.push(mask_reg_at(tmp2, p));
                let p = plain.len();
                plain.push(mask_reg_at(tmp1, p));

                plain.push(op_assert_z_a);
                let dp = plain.len();
                plain.push(mask_reg_at(tmp2, dp));
                let d_tag_pc = plain.len() as u64;
                let d_enc_tag = rng_ref.next_odd_u64()
                    ^ imm_xor_mask
                    ^ nonce.rotate_left(imm_rot)
                    ^ d_tag_pc.wrapping_mul(reg_step_mul);
                plain.extend_from_slice(&d_enc_tag.to_le_bytes());
                plain.push(op_trap);
            }
            _ => {
                plain.push(op_push);
                let p = plain.len();
                plain.push(mask_reg_at(probe, p));

                plain.push(op_mix_sbox);
                let p = plain.len();
                plain.push(mask_reg_at(tmp1, p));
                let p = plain.len();
                plain.push(mask_reg_at(probe, p));

                plain.push(op_mba_sub_a);
                let p = plain.len();
                plain.push(mask_reg_at(tmp1, p));
                let p = plain.len();
                plain.push(mask_reg_at(tmp1, p));
                let p = plain.len();
                plain.push(mask_reg_at(probe, p));

                plain.push(op_pop);
                let p = plain.len();
                plain.push(mask_reg_at(tmp2, p));

                plain.push(op_fold);
                let p = plain.len();
                plain.push(mask_reg_at(tmp2, p));
                plain.push(op_trap);
            }
        }

        plain.push(op_block_sync);
        plain.extend_from_slice(&(lid ^ lid_mask).to_le_bytes());
        let block_pc = plain.len();
        label_pcs.insert(block_pc, lid);

        let encoded_pc = ((block_pc as u32) ^ pc_mask).to_le_bytes();
        plain[fixup_pos..fixup_pos + 4].copy_from_slice(&encoded_pc);
    };

    let compile_build_policy = |ops: &[BuildIr],
                                nonce: u64,
                                prefer_alt: bool,
                                rng_ref: &mut BuildRng|
     -> (Vec<u8>, [u8; 32]) {
        let mut plain = Vec::with_capacity(ops.len() * 24);
        let mut emitted_non_nop: u64 = 0;
        let mut label_pcs: BTreeMap<usize, u32> = BTreeMap::new();
        let mut next_dead_label: u32 = 0xD000_0001;
        let mut idx = 0usize;

        while idx < ops.len() {
            let op = ops[idx];
            if !matches!(op, BuildIr::Halt | BuildIr::FinalizeProof)
                && (rng_ref.next_u64() & 3) == 0
            {
                plain.push(op_nop);
                plain.extend_from_slice(&rng_ref.next_u64().to_le_bytes());
            }
            if idx > 0 && idx % 5 == 0 && !matches!(op, BuildIr::Halt) {
                plain.push(op_opaque);
                let r = (rng_ref.next_u64() & 0x0F) as u8;
                let pc = plain.len();
                plain.push(mask_reg_at(r, pc));
                emitted_non_nop += 1;
            }

            if (idx == 8 || idx == 20 || idx == 34)
                && !matches!(op, BuildIr::Halt | BuildIr::FinalizeProof)
            {
                let lid = next_dead_label;
                next_dead_label = next_dead_label.wrapping_add(1);
                emit_dead_path(&mut plain, nonce, lid, &mut label_pcs, rng_ref);
                emitted_non_nop += 1;
            }

            if idx + 1 < ops.len() {
                match (op, ops[idx + 1]) {
                    (BuildIr::CmpEq(d1, l1, r1), BuildIr::AssertNonZero(r2, tag)) => {
                        plain.push(op_fused_cmpeq_assert_nz);
                        for r in [d1, l1, r1, r2] {
                            let p = plain.len();
                            plain.push(mask_reg_at(r, p));
                        }
                        let tag_pc = plain.len() as u64;
                        let enc_tag = tag
                            ^ imm_xor_mask
                            ^ nonce.rotate_left(imm_rot)
                            ^ tag_pc.wrapping_mul(reg_step_mul);
                        plain.extend_from_slice(&enc_tag.to_le_bytes());
                        emitted_non_nop += 1;
                        idx += 2;
                        continue;
                    }
                    (BuildIr::MbaAdd(d1, l1, r1), BuildIr::MbaXor(d2, l2, r2)) => {
                        plain.push(op_fused_add_xor);
                        for r in [d1, l1, r1, d2, l2, r2] {
                            let p = plain.len();
                            plain.push(mask_reg_at(r, p));
                        }
                        emitted_non_nop += 1;
                        idx += 2;
                        continue;
                    }
                    (BuildIr::MbaXor(d1, l1, r1), BuildIr::Rotl(d2, s2, bits)) => {
                        plain.push(op_fused_xor_rotl);
                        for r in [d1, l1, r1, d2, s2] {
                            let p = plain.len();
                            plain.push(mask_reg_at(r, p));
                        }
                        plain.push(bits & 63);
                        emitted_non_nop += 1;
                        idx += 2;
                        continue;
                    }
                    (BuildIr::MbaXor(d1, l1, r1), BuildIr::MbaAdd(d2, l2, r2)) => {
                        plain.push(op_fused_xor_add);
                        for r in [d1, l1, r1, d2, l2, r2] {
                            let p = plain.len();
                            plain.push(mask_reg_at(r, p));
                        }
                        emitted_non_nop += 1;
                        idx += 2;
                        continue;
                    }
                    (BuildIr::MixSbox(d1, s1), BuildIr::MbaAdd(d2, l2, r2)) => {
                        plain.push(op_fused_sbox_add);
                        for r in [d1, s1, d2, l2, r2] {
                            let p = plain.len();
                            plain.push(mask_reg_at(r, p));
                        }
                        emitted_non_nop += 1;
                        idx += 2;
                        continue;
                    }
                    _ => {}
                }
            }

            let clone_sel = ((rng_ref.next_u64() + u64::from(prefer_alt)) % 3) as u8;
            let use_b = ((rng_ref.next_u64() & 1) == 1) ^ prefer_alt;

            match op {
                BuildIr::LoadImm(d, imm) => {
                    if (rng_ref.next_u64() & 1) == 1 {
                        let lo_raw = imm as u32;
                        let hi_raw = (imm >> 32) as u32;
                        let salt = rng_ref.next_u32();
                        let xor_fix = rng_ref.next_u32();
                        plain.push(op_load_imm_lo32);
                        let p = plain.len();
                        plain.push(mask_reg_at(d, p));
                        let pc1 = plain.len() as u64;
                        let enc_lo = (lo_raw ^ xor_fix)
                            ^ (imm_xor_mask as u32)
                            ^ (nonce.rotate_left(imm_rot) as u32)
                            ^ (pc1.wrapping_mul(reg_step_mul) as u32);
                        let enc_salt = salt
                            ^ ((imm_xor_mask >> 32) as u32)
                            ^ (nonce.rotate_right(imm_rot) as u32)
                            ^ (pc1.wrapping_mul(reg_step_weyl) as u32);
                        plain.extend_from_slice(&enc_lo.to_le_bytes());
                        plain.extend_from_slice(&enc_salt.to_le_bytes());

                        plain.push(op_load_imm_hi32_mix);
                        let p = plain.len();
                        plain.push(mask_reg_at(d, p));
                        let pc2 = plain.len() as u64;
                        let enc_hi = (hi_raw ^ salt)
                            ^ (mba_mask_a as u32)
                            ^ (nonce.rotate_left(imm_rot) as u32)
                            ^ (pc2.wrapping_mul(reg_step_mul) as u32);
                        let enc_fix = xor_fix
                            ^ ((mba_mask_a >> 32) as u32)
                            ^ (nonce.rotate_right(imm_rot) as u32)
                            ^ (pc2.wrapping_mul(reg_step_weyl) as u32);
                        plain.extend_from_slice(&enc_hi.to_le_bytes());
                        plain.extend_from_slice(&enc_fix.to_le_bytes());
                        emitted_non_nop += 2;
                    } else {
                        match clone_sel {
                            0 => {
                                plain.push(op_load_imm_a);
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
                            }
                            1 => {
                                plain.push(op_load_imm_b);
                                let imm_pc = plain.len() as u64;
                                let s0 = rng_ref.next_u64();
                                let s1 = imm ^ s0;
                                let enc0 = s0
                                    ^ imm_xor_mask
                                    ^ nonce.rotate_left(imm_rot)
                                    ^ imm_pc.wrapping_mul(reg_step_mul);
                                let enc1 = s1
                                    ^ mba_mask_b
                                    ^ nonce.rotate_right(imm_rot)
                                    ^ imm_pc.wrapping_mul(reg_step_weyl);
                                plain.extend_from_slice(&enc0.to_le_bytes());
                                let p1 = plain.len();
                                plain.push(mask_reg_at(d, p1));
                                plain.extend_from_slice(&enc1.to_le_bytes());
                            }
                            _ => {
                                plain.push(op_load_imm_c);
                                let imm_pc = plain.len() as u64;
                                let s1 = rng_ref.next_u64();
                                let s0 = imm.wrapping_add(s1);
                                let enc1 = s1
                                    ^ mba_mask_c
                                    ^ nonce.rotate_right(imm_rot)
                                    ^ imm_pc.wrapping_mul(reg_step_weyl);
                                let enc0 = s0
                                    ^ imm_xor_mask
                                    ^ nonce.rotate_left(imm_rot)
                                    ^ imm_pc.wrapping_mul(reg_step_mul);
                                plain.extend_from_slice(&enc1.to_le_bytes());
                                plain.extend_from_slice(&enc0.to_le_bytes());
                                let p1 = plain.len();
                                plain.push(mask_reg_at(d, p1));
                            }
                        }
                        emitted_non_nop += 1;
                    }
                }
                BuildIr::LoadInput(d, slot) => {
                    plain.push(op_load_in);
                    let pc = plain.len();
                    plain.push(mask_reg_at(d, pc));
                    let slot_pc = plain.len() as u8;
                    let masked_slot =
                        slot ^ slot_pc.wrapping_mul(reg_op_mask_salt) ^ (imm_xor_mask as u8);
                    plain.push(masked_slot);
                    emitted_non_nop += 1;
                }
                BuildIr::MbaAdd(d, l, r) => {
                    let (opc, order) = match clone_sel {
                        0 => (op_mba_add_a, [d, l, r]),
                        1 => (op_mba_add_b, [l, d, r]),
                        _ => (op_mba_add_c, [r, l, d]),
                    };
                    plain.push(opc);
                    for reg in order {
                        let p = plain.len();
                        plain.push(mask_reg_at(reg, p));
                    }
                    emitted_non_nop += 1;
                }
                BuildIr::MbaXor(d, l, r) => {
                    let (opc, order) = match clone_sel {
                        0 => (op_mba_xor_a, [d, l, r]),
                        1 => (op_mba_xor_b, [l, r, d]),
                        _ => (op_mba_xor_c, [r, d, l]),
                    };
                    plain.push(opc);
                    for reg in order {
                        let p = plain.len();
                        plain.push(mask_reg_at(reg, p));
                    }
                    emitted_non_nop += 1;
                }
                BuildIr::BitOr(d, l, r) => {
                    plain.push(op_bit_or);
                    for reg in [d, l, r] {
                        let p = plain.len();
                        plain.push(mask_reg_at(reg, p));
                    }
                    emitted_non_nop += 1;
                }
                BuildIr::Rotl(d, s, b) => {
                    match clone_sel {
                        0 => {
                            plain.push(op_rotl_a);
                            let p1 = plain.len();
                            plain.push(mask_reg_at(d, p1));
                            let p2 = plain.len();
                            plain.push(mask_reg_at(s, p2));
                            plain.push(b & 63);
                        }
                        1 => {
                            plain.push(op_rotl_b);
                            let p1 = plain.len();
                            plain.push(mask_reg_at(s, p1));
                            let bp = plain.len() as u8;
                            plain.push((b & 63) ^ (bp.wrapping_mul(reg_op_mask_salt) & 63));
                            let p2 = plain.len();
                            plain.push(mask_reg_at(d, p2));
                        }
                        _ => {
                            plain.push(op_rotl_c);
                            let bp = plain.len() as u8;
                            plain.push((b & 63) ^ (bp.wrapping_mul(reg_op_mask_salt) & 63));
                            let p1 = plain.len();
                            plain.push(mask_reg_at(d, p1));
                            let p2 = plain.len();
                            plain.push(mask_reg_at(s, p2));
                        }
                    }
                    emitted_non_nop += 1;
                }
                BuildIr::CmpEq(d, l, r) => {
                    let (opc, order) = match clone_sel {
                        0 => (op_cmpeq_a, [d, l, r]),
                        1 => (op_cmpeq_b, [l, r, d]),
                        _ => (op_cmpeq_c, [r, d, l]),
                    };
                    plain.push(opc);
                    for reg in order {
                        let p = plain.len();
                        plain.push(mask_reg_at(reg, p));
                    }
                    emitted_non_nop += 1;
                }
                BuildIr::CmpGe(d, l, r) => {
                    let (opc, order) = if use_b {
                        (op_cmpge_b, [l, d, r])
                    } else {
                        (op_cmpge_a, [d, l, r])
                    };
                    plain.push(opc);
                    for reg in order {
                        let p = plain.len();
                        plain.push(mask_reg_at(reg, p));
                    }
                    emitted_non_nop += 1;
                }
                BuildIr::FoldTrace(r) => {
                    plain.push(op_fold);
                    let p1 = plain.len();
                    plain.push(mask_reg_at(r, p1));
                    emitted_non_nop += 1;
                }
                BuildIr::AssertZero(r, tag) => {
                    match clone_sel {
                        0 => {
                            plain.push(op_assert_z_a);
                            let p1 = plain.len();
                            plain.push(mask_reg_at(r, p1));
                            let tag_pc = plain.len() as u64;
                            let enc_tag = tag
                                ^ imm_xor_mask
                                ^ nonce.rotate_left(imm_rot)
                                ^ tag_pc.wrapping_mul(reg_step_mul);
                            plain.extend_from_slice(&enc_tag.to_le_bytes());
                        }
                        1 => {
                            plain.push(op_assert_z_b);
                            let tag_pc = plain.len() as u64;
                            let enc_tag = tag
                                ^ imm_xor_mask
                                ^ nonce.rotate_left(imm_rot)
                                ^ tag_pc.wrapping_mul(reg_step_mul);
                            plain.extend_from_slice(&enc_tag.to_le_bytes());
                            let p1 = plain.len();
                            plain.push(mask_reg_at(r, p1));
                        }
                        _ => {
                            plain.push(op_assert_z_c);
                            let p1 = plain.len();
                            plain.push(mask_reg_at(r, p1));
                            let tag_pc = plain.len() as u64;
                            let enc_tag = tag
                                ^ mba_mask_a
                                ^ nonce.rotate_right(imm_rot)
                                ^ tag_pc.wrapping_mul(reg_step_weyl);
                            plain.extend_from_slice(&enc_tag.to_le_bytes());
                        }
                    }
                    emitted_non_nop += 1;
                }
                BuildIr::AssertNonZero(r, tag) => {
                    match clone_sel {
                        0 => {
                            plain.push(op_assert_nz_a);
                            let p1 = plain.len();
                            plain.push(mask_reg_at(r, p1));
                            let tag_pc = plain.len() as u64;
                            let enc_tag = tag
                                ^ imm_xor_mask
                                ^ nonce.rotate_left(imm_rot)
                                ^ tag_pc.wrapping_mul(reg_step_mul);
                            plain.extend_from_slice(&enc_tag.to_le_bytes());
                        }
                        1 => {
                            plain.push(op_assert_nz_b);
                            let tag_pc = plain.len() as u64;
                            let enc_tag = tag
                                ^ imm_xor_mask
                                ^ nonce.rotate_left(imm_rot)
                                ^ tag_pc.wrapping_mul(reg_step_mul);
                            plain.extend_from_slice(&enc_tag.to_le_bytes());
                            let p1 = plain.len();
                            plain.push(mask_reg_at(r, p1));
                        }
                        _ => {
                            plain.push(op_assert_nz_c);
                            let p1 = plain.len();
                            plain.push(mask_reg_at(r, p1));
                            let tag_pc = plain.len() as u64;
                            let enc_tag = tag
                                ^ mba_mask_b
                                ^ nonce.rotate_right(imm_rot)
                                ^ tag_pc.wrapping_mul(reg_step_weyl);
                            plain.extend_from_slice(&enc_tag.to_le_bytes());
                        }
                    }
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
            idx += 1;
        }

        let (mut ks_s0, mut ks_s1, mut prev_cipher) = keystream_spec.init_stream(
            &wb_key_net,
            dom_keystream,
            keystream_iv0,
            keystream_iv1,
            iv_rot0,
            iv_rot1,
            vm_build_id,
            nonce,
        );
        let mut ct = Vec::with_capacity(plain.len());
        for (pc, &p) in plain.iter().enumerate() {
            if let Some(&lid) = label_pcs.get(&pc) {
                let (ns0, ns1, np) = keystream_spec.reseed_block(
                    &wb_key_net,
                    dom_keystream,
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

        let mut salt = [0u8; 16];
        salt[0..8].copy_from_slice(&vm_build_id.to_le_bytes());
        salt[8..16].copy_from_slice(&nonce.to_le_bytes());
        let mac_key = wb_key_net.derive(dom_mac, &salt);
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
    let (policy_ct, policy_mac) =
        compile_build_policy(&policy_ops_a, policy_nonce, false, &mut rng);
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

    let mut out = String::new();
    out.push_str(&format!(
        "pub const VM_BUILD_ID: u64 = 0x{vm_build_id:016X};\n"
    ));
    out.push_str(&format!("pub const VM_OP_COUNT: usize = {op_count};\n"));
    out.push_str(&format!(
        "pub const VM_REG_STEP_ROT: u32 = {reg_step_rot};\n"
    ));
    out.push_str(&format!("pub const VM_IMM_ROT: u32 = {imm_rot};\n"));
    out.push_str(&format!("pub const VM_IV_ROT: u32 = {iv_rot0};\n"));
    out.push_str(&format!("pub const VM_IV_ROT1: u32 = {iv_rot1};\n\n"));

    for t in 0..4usize {
        emit_split_u64(
            &mut out,
            &format!("vm_ptr_mask_t{t}_u64"),
            ptr_masks[t],
            &mut rng,
        );
        out.push_str(&format!(
            "#[inline(always)]\npub fn vm_ptr_mask_t{t}() -> usize {{ vm_ptr_mask_t{t}_u64() as usize }}\n"
        ));
        emit_split_u64(
            &mut out,
            &format!("vm_slot_salt_mul_t{t}_u64"),
            slot_salt_muls[t],
            &mut rng,
        );
        out.push_str(&format!(
            "#[inline(always)]\npub fn vm_slot_salt_mul_t{t}() -> usize {{ vm_slot_salt_mul_t{t}_u64() as usize }}\n"
        ));
        emit_split_u8(
            &mut out,
            &format!("vm_dispatch_xor_t{t}"),
            dispatch_xors[t],
            &mut rng,
        );
    }
    emit_split_u8(&mut out, "vm_dispatch_aux1", dispatch_aux1, &mut rng);
    emit_split_u8(&mut out, "vm_dispatch_mul3", dispatch_mul3, &mut rng);
    emit_split_u8(&mut out, "vm_reg_op_mask_salt", reg_op_mask_salt, &mut rng);

    out.push_str(
        "\n#[inline(always)]\npub fn vm_dispatch_slot_t0(op: u8) -> usize {\n\
         \t(op ^ vm_dispatch_xor_t0()) as usize\n\
         }\n\
         #[inline(always)]\npub fn vm_dispatch_slot_t1(op: u8) -> usize {\n\
         \t(op.wrapping_add(vm_dispatch_aux1()) ^ vm_dispatch_xor_t1()) as usize\n\
         }\n\
         #[inline(always)]\npub fn vm_dispatch_slot_t2(op: u8) -> usize {\n\
         \t(op.rotate_left(3) ^ vm_dispatch_xor_t2()) as usize\n\
         }\n\
         #[inline(always)]\npub fn vm_dispatch_slot_t3(op: u8) -> usize {\n\
         \t((op ^ vm_dispatch_xor_t3()).wrapping_mul(vm_dispatch_mul3())) as usize\n\
         }\n\n",
    );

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
    emit_split_u64(
        &mut out,
        "precompiled_policy_b_nonce",
        policy_nonce_b,
        &mut rng,
    );
    emit_split_u64(
        &mut out,
        "precompiled_policy_v2_nonce",
        policy_v2_nonce,
        &mut rng,
    );
    emit_split_u64(
        &mut out,
        "precompiled_policy_v2_b_nonce",
        policy_v2_nonce_b,
        &mut rng,
    );
    out.push('\n');

    emit_split_u64(&mut out, "vm_dom_mac", dom_mac, &mut rng);
    emit_split_u64(&mut out, "vm_dom_seal", dom_seal, &mut rng);
    emit_split_u64(&mut out, "vm_dom_trace", dom_trace, &mut rng);
    emit_split_u64(&mut out, "vm_dom_poison", dom_poison, &mut rng);
    emit_split_u64(&mut out, "vm_dom_commit", dom_commit, &mut rng);
    emit_split_u64(&mut out, "vm_dom_dual", dom_dual, &mut rng);
    emit_split_u64(&mut out, "vm_dom_prog_digest", dom_prog_digest, &mut rng);
    emit_split_u64(&mut out, "vm_dom_ctx", dom_ctx, &mut rng);
    emit_split_u64(&mut out, "vm_dom_baseline", dom_baseline, &mut rng);
    emit_split_u64(&mut out, "vm_dom_policy_tag", dom_policy_tag, &mut rng);
    emit_split_u64(&mut out, "vm_dom_release", dom_release, &mut rng);
    emit_split_u64(&mut out, "vm_dom_keystream", dom_keystream, &mut rng);
    emit_split_u64(&mut out, "vm_dom_interlock", dom_interlock, &mut rng);
    emit_split_u64(&mut out, "vm_sbox_arx_mul", sbox_arx_mul, &mut rng);
    out.push('\n');

    emit_quad_poly(&mut out, "vm_poly", &poly1, &mut rng);
    out.push('\n');
    emit_quad_poly(&mut out, "vm_poly2", &poly2, &mut rng);
    out.push('\n');

    bijection_spec.emit_code(&mut out, &mut rng);
    twin_pred_spec.emit_code(&mut out, &mut rng);
    wb_key_net.emit_code(&mut out, &mut rng);
    emit_wb_tboxes(&mut out, &mut rng);
    keystream_spec.emit_code(&mut out, &mut rng);
    out.push('\n');
    emit_mba_variants(&mut out, &mut rng);
    out.push('\n');

    emit_masked_byte_table(&mut out, "vm_op", &op_bytes, &mut rng);
    for (idx, (fn_name, _)) in op_specs.iter().enumerate() {
        out.push_str(&format!(
            "#[inline(always)]\npub fn {fn_name}() -> u8 {{ vm_op({idx}) }}\n"
        ));
    }
    out.push('\n');

    for t in 0..4usize {
        let mut order: Vec<usize> = (0..op_count).collect();
        rng.shuffle(&mut order);
        out.push_str(&format!(
            "#[inline(never)]\npub(crate) fn vm_build_dispatch_table_{t}(rt_mask: usize) -> [usize; 256] {{\n\
             \tlet mut tbl = [0usize; 256];\n\
             \tfor (slot, entry) in tbl.iter_mut().enumerate() {{\n\
             \t\t*entry = super::mask_handler_t{t}(super::h_trap_poison, slot, rt_mask);\n\
             \t}}\n"
        ));
        for &idx in &order {
            let (op_fn, handler_fn) = op_specs[idx];
            out.push_str(&format!(
                "\tlet s = vm_dispatch_slot_t{t}({op_fn}());\n\
                 \ttbl[s] = super::mask_handler_t{t}(super::{handler_fn}, s, rt_mask);\n"
            ));
        }
        out.push_str("\ttbl\n}\n\n");
    }

    emit_masked_byte_table(&mut out, "vm_reg_perm_u8", &reg_perm, &mut rng);
    out.push_str(
        "#[inline(always)]\npub fn vm_reg_perm(idx: usize) -> usize { (vm_reg_perm_u8(idx & 0x0F) & 0x0F) as usize }\n\n",
    );

    emit_masked_byte_table(&mut out, "vm_sbox_lookup_usize", &sbox, &mut rng);
    out.push_str(&format!(
        "#[inline(always)]\npub fn vm_sbox_lookup(b: u8) -> u8 {{ vm_sbox_lookup_usize(b as usize) }}\n\n\
         #[inline(never)]\npub fn vm_sbox_arx64(state: u64, salt: u64) -> u64 {{\n\
         \tlet v0 = core::hint::black_box(state.wrapping_add(salt).wrapping_mul(vm_sbox_arx_mul()));\n\
         \tlet v1 = v0 ^ v0.rotate_left({sbox_arx_rot});\n\
         \tlet s0 = vm_sbox_lookup((v1 & 0xFF) as u8) as u64;\n\
         \tlet s1 = vm_sbox_lookup(((v1 >> 24) & 0xFF) as u8) as u64;\n\
         \tlet fold = (s0 << 11) ^ (s1 << 43);\n\
         \tcore::hint::black_box(v1 ^ (v1 >> 19) ^ fold)\n\
         }}\n\n"
    ));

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
    out.push_str(&format!(
        "\n#[used]\npub static VM_BUILD_NONCE: [u8; {decoy_len}] = ["
    ));
    for _ in 0..decoy_len {
        out.push_str(&format!("0x{:02X}, ", rng.next_u8()));
    }
    out.push_str("];\n");

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    fs::write(Path::new(&out_dir).join("generated_vm.rs"), out)
        .expect("failed to write generated_vm.rs");
}
