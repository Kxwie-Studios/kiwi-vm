use std::collections::hash_map::RandomState;
use std::env;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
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

fn advance_keystream(state: &mut u64, pc: u64, cipher_feedback: u8) -> u8 {
    let mixed = state
        .wrapping_add(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(pc.rotate_left(13))
        ^ ((cipher_feedback as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    let mut z = mixed;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    *state = z ^ (z >> 31);
    (*state & 0xFF) as u8
}

fn derive_build_seed() -> u64 {
    if let Ok(raw) = env::var("KIWI_VM_BUILD_SEED") {
        let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
        if let Ok(parsed) = u64::from_str_radix(trimmed, 16) {
            return parsed;
        }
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

fn emit_split_u64(out: &mut String, fn_name: &str, val: u64, rng: &mut SplitMix64) {
    let pad = rng.next_u64();
    let enc = val ^ pad;
    let upper = fn_name.to_ascii_uppercase();
    out.push_str(&format!("const {upper}_ENC: u64 = 0x{enc:016X};\n"));
    out.push_str(&format!("const {upper}_PAD: u64 = 0x{pad:016X};\n"));
    out.push_str(&format!(
        "#[inline(always)]\npub fn {fn_name}() -> u64 {{\n\
         \tlet a = unsafe {{ core::ptr::read_volatile(&{upper}_ENC) }};\n\
         \tlet b = unsafe {{ core::ptr::read_volatile(&{upper}_PAD) }};\n\
         \tcore::hint::black_box(a ^ b)\n\
         }}\n"
    ));
}

fn emit_masked_tag(out: &mut String, fn_name: &str, raw: &[u8], rng: &mut SplitMix64) {
    let n = raw.len();
    let mut enc = Vec::with_capacity(n);
    let mut pad = Vec::with_capacity(n);
    for &b in raw {
        let p = rng.next_u8();
        pad.push(p);
        enc.push(b ^ p);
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
         \t\tout[i] = core::hint::black_box(e ^ p);\n\
         \t}}\n\
         \tout\n\
         }}\n"
    ));
}

fn main() {
    println!("cargo:rerun-if-env-changed=KIWI_VM_BUILD_SEED");
    println!("cargo:rerun-if-changed=build.rs");

    let seed = derive_build_seed();
    let mut rng = SplitMix64(seed);

    let mut pool: [u8; 256] = [0; 256];
    for (i, slot) in pool.iter_mut().enumerate() {
        *slot = i as u8;
    }
    for i in (1..256).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        pool.swap(i, j);
    }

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
    for i in (1..16).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        reg_perm.swap(i, j);
    }

    let keystream_iv = rng.next_u64() | 1;
    let trace_salt = rng.next_u64();
    let mba_mask_a = rng.next_u64();
    let mba_mask_b = rng.next_u64();
    let mba_mask_c = rng.next_u64();
    let poly_a = (rng.next_u64() | 1) | 0x0001_0001_0001_0001;
    let poly_a_inv = mod_inv_u64(poly_a);
    let poly_c = rng.next_u64();
    let imm_xor_mask = rng.next_u64();
    let reg_file_seed = rng.next_u64() | 1;
    let ptr_mask = rng.next_u64() | 0x0001_0001_0001_0001;
    let dispatch_xor = rng.next_u8() | 1;

    let mut sbox = [0u8; 256];
    for (i, slot) in sbox.iter_mut().enumerate() {
        *slot = i as u8;
    }
    for i in (1..256).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        sbox.swap(i, j);
    }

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

    let policy_nonce = rng.next_u64() | 1;
    let policy_ops = [
        BuildIr::VerifySelf,
        BuildIr::LoadInput(0, 0),
        BuildIr::LoadInput(1, 1),
        BuildIr::LoadInput(2, 2),
        BuildIr::LoadInput(3, 3),
        BuildIr::LoadInput(4, 4),
        BuildIr::LoadInput(5, 5),
        BuildIr::LoadInput(6, 6),
        BuildIr::LoadInput(7, 7),
        BuildIr::LoadInput(8, 8),
        BuildIr::LoadInput(9, 9),
        BuildIr::Push(9),
        BuildIr::OpaqueGuard(3),
        BuildIr::CmpGe(10, 0, 1),
        BuildIr::AssertNonZero(10, 0xA101_55AA_9011_0001),
        BuildIr::AssertZero(2, 0xB202_CC33_4422_0002),
        BuildIr::CmpEq(11, 3, 5),
        BuildIr::CmpEq(12, 4, 6),
        BuildIr::MbaAdd(13, 11, 12),
        BuildIr::LoadImm(14, 2),
        BuildIr::CmpEq(15, 13, 14),
        BuildIr::AssertNonZero(15, 0xC303_77EE_1199_0003),
        BuildIr::CmpGe(11, 8, 7),
        BuildIr::AssertNonZero(11, 0xD404_88FF_2288_0004),
        BuildIr::LoadInput(5, 10),
        BuildIr::LoadInput(6, 11),
        BuildIr::LoadInput(10, 12),
        BuildIr::LoadInput(11, 13),
        BuildIr::CmpEq(12, 5, 10),
        BuildIr::CmpEq(13, 6, 11),
        BuildIr::MbaAdd(15, 12, 13),
        BuildIr::CmpEq(15, 15, 14),
        BuildIr::AssertNonZero(15, 0xE505_99AA_3377_0005),
        BuildIr::FoldTrace(5),
        BuildIr::FoldTrace(6),
        BuildIr::Pop(14),
        BuildIr::MbaXor(12, 3, 14),
        BuildIr::Rotl(12, 12, 17),
        BuildIr::MixSbox(12, 12),
        BuildIr::MbaAdd(13, 12, 4),
        BuildIr::MbaXor(13, 13, 0),
        BuildIr::FoldTrace(12),
        BuildIr::FoldTrace(13),
        BuildIr::FoldTrace(14),
        BuildIr::VerifySelf,
        BuildIr::FinalizeProof,
        BuildIr::Halt,
    ];

    let program_mac_tag = b"kiwi-vm-program-mac-v1";

    let compile_build_policy = |nonce: u64, salt_mix: u64, prefer_alt: bool| -> (Vec<u8>, [u8; 32]) {
        let mut comp_rng = SplitMix64(nonce ^ seed ^ salt_mix);
        let mut plain = Vec::with_capacity(policy_ops.len() * 16);
        let mut emitted_non_nop: u64 = 0;

        for (idx, &op) in policy_ops.iter().enumerate() {
            if !matches!(op, BuildIr::Halt | BuildIr::FinalizeProof)
                && (comp_rng.next_u64() & 3) == 0
            {
                plain.push(op_nop);
                plain.extend_from_slice(&comp_rng.next_u64().to_le_bytes());
            }
            if idx > 0 && idx % 4 == 0 && !matches!(op, BuildIr::Halt) {
                plain.push(op_opaque);
                plain.push((comp_rng.next_u64() & 0x0F) as u8);
                emitted_non_nop += 1;
            }
            let use_b = ((comp_rng.next_u64() & 1) == 1) ^ prefer_alt;
            match op {
                BuildIr::LoadImm(d, imm) => {
                    plain.push(op_load_imm);
                    plain.push(d & 0x0F);
                    let masked = imm ^ imm_xor_mask ^ nonce.rotate_left(7);
                    plain.extend_from_slice(&masked.to_le_bytes());
                    emitted_non_nop += 1;
                }
                BuildIr::LoadInput(d, slot) => {
                    plain.push(op_load_in);
                    plain.push(d & 0x0F);
                    plain.push(slot);
                    emitted_non_nop += 1;
                }
                BuildIr::MbaAdd(d, l, r) => {
                    plain.push(if use_b { op_mba_add_b } else { op_mba_add });
                    plain.push(d & 0x0F);
                    plain.push(l & 0x0F);
                    plain.push(r & 0x0F);
                    emitted_non_nop += 1;
                }
                BuildIr::MbaXor(d, l, r) => {
                    plain.push(if use_b { op_mba_xor_b } else { op_mba_xor });
                    plain.push(d & 0x0F);
                    plain.push(l & 0x0F);
                    plain.push(r & 0x0F);
                    emitted_non_nop += 1;
                }
                BuildIr::Rotl(d, s, b) => {
                    plain.push(op_rotl);
                    plain.push(d & 0x0F);
                    plain.push(s & 0x0F);
                    plain.push(b & 63);
                    emitted_non_nop += 1;
                }
                BuildIr::CmpEq(d, l, r) => {
                    plain.push(if use_b { op_cmpeq_b } else { op_cmpeq });
                    plain.push(d & 0x0F);
                    plain.push(l & 0x0F);
                    plain.push(r & 0x0F);
                    emitted_non_nop += 1;
                }
                BuildIr::CmpGe(d, l, r) => {
                    plain.push(if use_b { op_cmpge_b } else { op_cmpge });
                    plain.push(d & 0x0F);
                    plain.push(l & 0x0F);
                    plain.push(r & 0x0F);
                    emitted_non_nop += 1;
                }
                BuildIr::FoldTrace(r) => {
                    plain.push(op_fold);
                    plain.push(r & 0x0F);
                    emitted_non_nop += 1;
                }
                BuildIr::AssertZero(r, tag) => {
                    plain.push(if use_b { op_assert_z_b } else { op_assert_z });
                    plain.push(r & 0x0F);
                    plain.extend_from_slice(&(tag ^ imm_xor_mask).to_le_bytes());
                    emitted_non_nop += 1;
                }
                BuildIr::AssertNonZero(r, tag) => {
                    plain.push(if use_b { op_assert_nz_b } else { op_assert_nz });
                    plain.push(r & 0x0F);
                    plain.extend_from_slice(&(tag ^ imm_xor_mask).to_le_bytes());
                    emitted_non_nop += 1;
                }
                BuildIr::MixSbox(d, s) => {
                    plain.push(op_mix_sbox);
                    plain.push(d & 0x0F);
                    plain.push(s & 0x0F);
                    emitted_non_nop += 1;
                }
                BuildIr::Push(s) => {
                    plain.push(op_push);
                    plain.push(s & 0x0F);
                    emitted_non_nop += 1;
                }
                BuildIr::Pop(d) => {
                    plain.push(op_pop);
                    plain.push(d & 0x0F);
                    emitted_non_nop += 1;
                }
                BuildIr::VerifySelf => {
                    plain.push(op_verify_self);
                    emitted_non_nop += 1;
                }
                BuildIr::OpaqueGuard(r) => {
                    plain.push(op_opaque);
                    plain.push(r & 0x0F);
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

        let mut ks_state = keystream_iv ^ nonce.rotate_left(19);
        let mut prev_cipher = (seed & 0xFF) as u8;
        let mut ct = Vec::with_capacity(plain.len());
        for (pc, &p) in plain.iter().enumerate() {
            let ks = advance_keystream(&mut ks_state, pc as u64, prev_cipher);
            let c = p ^ ks;
            ct.push(c);
            prev_cipher = c;
        }

        let mut mac_hasher = blake3::Hasher::new();
        mac_hasher.update(program_mac_tag);
        mac_hasher.update(&seed.to_le_bytes());
        mac_hasher.update(&trace_salt.to_le_bytes());
        mac_hasher.update(&nonce.to_le_bytes());
        mac_hasher.update(&ct);
        let mac = *mac_hasher.finalize().as_bytes();
        (ct, mac)
    };

    let (policy_ct, policy_mac) = compile_build_policy(policy_nonce, 0xA5A5_5A5A_1234_5678, false);
    let policy_nonce_b = (rng.next_u64() | 1) ^ 0x55AA_33CC_9911_00FF;
    let (policy_ct_b, policy_mac_b) =
        compile_build_policy(policy_nonce_b, 0x3C3C_C3C3_9876_5432, true);

    let mut out = String::new();
    out.push_str(&format!("pub const VM_BUILD_ID: u64 = 0x{seed:016X};\n"));
    out.push_str(&format!("pub const VM_PTR_MASK: usize = 0x{ptr_mask:016X}u64 as usize;\n"));
    out.push_str(&format!("pub const VM_DISPATCH_XOR: u8 = 0x{dispatch_xor:02X};\n\n"));

    emit_split_u64(&mut out, "vm_keystream_iv", keystream_iv, &mut rng);
    emit_split_u64(&mut out, "vm_trace_salt", trace_salt, &mut rng);
    emit_split_u64(&mut out, "vm_mba_mask_a", mba_mask_a, &mut rng);
    emit_split_u64(&mut out, "vm_mba_mask_b", mba_mask_b, &mut rng);
    emit_split_u64(&mut out, "vm_mba_mask_c", mba_mask_c, &mut rng);
    emit_split_u64(&mut out, "vm_poly_a", poly_a, &mut rng);
    emit_split_u64(&mut out, "vm_poly_a_inv", poly_a_inv, &mut rng);
    emit_split_u64(&mut out, "vm_poly_c", poly_c, &mut rng);
    emit_split_u64(&mut out, "vm_imm_xor_mask", imm_xor_mask, &mut rng);
    emit_split_u64(&mut out, "vm_reg_file_seed", reg_file_seed, &mut rng);
    emit_split_u64(&mut out, "precompiled_policy_nonce", policy_nonce, &mut rng);
    emit_split_u64(&mut out, "precompiled_policy_b_nonce", policy_nonce_b, &mut rng);
    out.push('\n');

    emit_masked_tag(&mut out, "vm_tag_program_mac", program_mac_tag, &mut rng);
    emit_masked_tag(&mut out, "vm_tag_trace", b"kiwi-vm-trace-v1", &mut rng);
    emit_masked_tag(&mut out, "vm_tag_poison", b"kiwi-vm-poison-v1", &mut rng);
    emit_masked_tag(&mut out, "vm_tag_commit", b"kiwi-vm-commit-v1", &mut rng);
    emit_masked_tag(&mut out, "vm_tag_dual", b"kiwi-vm-dual-v1", &mut rng);
    out.push('\n');

    for (idx, name) in op_names.iter().enumerate() {
        out.push_str(&format!("pub const {name}: u8 = 0x{:02X};\n", pool[idx]));
    }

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
