//! Level 2 safe 1-to-1 hardware chip intrinsics (`std::arch` / Step 3 of Unified Ultra-Core).
//!
//! Zero `unsafe` in user code, zero opaque raw `asm!` strings, fail-closed bounds checks on all
//! slice/buffer intrinsics, and sound pure-LLVM IR fallbacks on non-ARM64 targets (x86_64, WASM,
//! NVPTX) so cross-target compilation always succeeds with bit-identical semantics.

use super::*;

const IEEE_CRC32_POLY: u32 = 0xEDB8_8320;
const CASTAGNOLI_CRC32C_POLY: u32 = 0x82F6_3B78;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl ModuleEmitter {
    pub(super) fn is_arm64(&self) -> bool {
        matches!(
            self.tctx.target,
            Target::NativeArm64
                | Target::IosArm64
                | Target::AndroidArm64
                | Target::LinuxArm64
                | Target::WindowsArm64
        )
    }

    pub(super) fn is_x86_64(&self) -> bool {
        matches!(
            self.tctx.target,
            Target::X86_64 | Target::LinuxX86_64 | Target::WindowsX86_64
        )
    }

    // One-time atomic-cached CPUID feature probe for x86_64.
    // Returns bit 0 = PCLMULQDQ (CPUID.1:ECX[1]), bit 1 = SSE4.2 (CPUID.1:ECX[20]),
    // bit 7 = initialized.
    fn ensure_x86_features_helper(&mut self) -> &'static str {
        let fn_name = "__phase_x86_features";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        self.globals
            .push("@__phase_x86_feat_state = internal global i8 0, align 1\n".to_string());
        self.fn_defs.push(
            "define internal i8 @__phase_x86_probe_features() noinline nounwind {\n\
             entry:\n\
             \x20 %max_leaf = call i32 asm \"cpuid\", \"={ax},{ax},~{bx},~{cx},~{dx},~{dirflag},~{fpsr},~{flags}\"(i32 0)\n\
             \x20 %has_leaf1 = icmp uge i32 %max_leaf, 1\n\
             \x20 br i1 %has_leaf1, label %leaf1, label %done\n\
             leaf1:\n\
             \x20 %ecx = call i32 asm \"cpuid\", \"={cx},{ax},{cx},~{ax},~{bx},~{dx},~{dirflag},~{fpsr},~{flags}\"(i32 1, i32 0)\n\
             \x20 %pcl = and i32 %ecx, 2\n\
             \x20 %has_pcl = icmp ne i32 %pcl, 0\n\
             \x20 %b0 = select i1 %has_pcl, i8 1, i8 0\n\
             \x20 %sse42 = and i32 %ecx, 1048576\n\
             \x20 %has_sse42 = icmp ne i32 %sse42, 0\n\
             \x20 %b1 = select i1 %has_sse42, i8 2, i8 0\n\
             \x20 %bits = or i8 %b0, %b1\n\
             \x20 br label %done\n\
             done:\n\
             \x20 %raw = phi i8 [ 0, %entry ], [ %bits, %leaf1 ]\n\
             \x20 %res = or i8 %raw, -128\n\
             \x20 store atomic i8 %res, ptr @__phase_x86_feat_state release, align 1\n\
             \x20 ret i8 %res\n\
             }\n\
             define internal i8 @__phase_x86_features() alwaysinline nounwind {\n\
             entry:\n\
             \x20 %v = load atomic i8, ptr @__phase_x86_feat_state acquire, align 1\n\
             \x20 %ok = icmp ne i8 %v, 0\n\
             \x20 br i1 %ok, label %ready, label %init\n\
             init:\n\
             \x20 %p = call i8 @__phase_x86_probe_features()\n\
             \x20 ret i8 %p\n\
             ready:\n\
             \x20 ret i8 %v\n\
             }\n"
            .to_string(),
        );
        fn_name
    }

    // Castagnoli CRC-32C only: x86_64 SSE4.2 crc32 uses polynomial 0x82f63b78.
    // IEEE CRC-32 (0xedb88320) must never route here.
    fn ensure_crc32c_x86(&mut self, width: u16) -> &'static str {
        let (fn_name, hw_name, intr, arg_ir, sw_fn) = match width {
            8 => (
                "__phase_hw_crc32c_x86_u8",
                "__phase_hw_crc32c_sse42_u8",
                "llvm.x86.sse42.crc32.32.8",
                "i8",
                self.ensure_crc_sw_u8(true),
            ),
            16 => (
                "__phase_hw_crc32c_x86_u16",
                "__phase_hw_crc32c_sse42_u16",
                "llvm.x86.sse42.crc32.32.16",
                "i16",
                self.ensure_crc_sw_u16(true),
            ),
            32 => (
                "__phase_hw_crc32c_x86_u32",
                "__phase_hw_crc32c_sse42_u32",
                "llvm.x86.sse42.crc32.32.32",
                "i32",
                self.ensure_crc_sw_u32(true),
            ),
            _ => (
                "__phase_hw_crc32c_x86_u64",
                "__phase_hw_crc32c_sse42_u64",
                "llvm.x86.sse42.crc32.64.64",
                "i64",
                self.ensure_crc_sw_u64(true),
            ),
        };
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        let feat_fn = self.ensure_x86_features_helper();
        let ret_ir = if width == 64 { "i64" } else { "i32" };
        self.declare_extern_raw(
            intr,
            format!("declare {ret_ir} @{intr}({ret_ir}, {arg_ir})"),
        );
        let hw_body = if width == 64 {
            format!(
                "  %c64 = zext i32 %crc to i64\n\
                 \x20 %r64 = call i64 @{intr}(i64 %c64, i64 %v)\n\
                 \x20 %r = trunc i64 %r64 to i32\n\
                 \x20 ret i32 %r\n"
            )
        } else {
            format!(
                "  %r = call i32 @{intr}(i32 %crc, {arg_ir} %v)\n\
                 \x20 ret i32 %r\n"
            )
        };
        self.fn_defs.push(format!(
            "define internal i32 @{hw_name}(i32 %crc, {arg_ir} %v) noinline nounwind \"target-features\"=\"+sse4.2,+crc32\" {{\n\
             entry:\n\
             {hw_body}}}\n\
             define internal i32 @{fn_name}(i32 %crc, {arg_ir} %v) nounwind {{\n\
             entry:\n\
             \x20 %f = call i8 @{feat_fn}()\n\
             \x20 %m = and i8 %f, 2\n\
             \x20 %ok = icmp ne i8 %m, 0\n\
             \x20 br i1 %ok, label %hw, label %sw\n\
             hw:\n\
             \x20 %rh = call i32 @{hw_name}(i32 %crc, {arg_ir} %v)\n\
             \x20 ret i32 %rh\n\
             sw:\n\
             \x20 %rs = call i32 @{sw_fn}(i32 %crc, {arg_ir} %v)\n\
             \x20 ret i32 %rs\n\
             }}\n"
        ));
        fn_name
    }

    fn ensure_pmull64_x86(&mut self) -> &'static str {
        let fn_name = "__phase_hw_pmull64_x86";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        let feat_fn = self.ensure_x86_features_helper();
        let sw_fn = self.ensure_pmull64_sw();
        self.declare_extern_raw(
            "llvm.x86.pclmulqdq",
            "declare <2 x i64> @llvm.x86.pclmulqdq(<2 x i64>, <2 x i64>, i8 immarg)".to_string(),
        );
        self.fn_defs.push(format!(
            "define internal i128 @__phase_hw_pmull64_pclmul(i64 %a, i64 %b) noinline nounwind \"target-features\"=\"+pclmul,+sse2\" {{\n\
             entry:\n\
             \x20 %va = insertelement <2 x i64> zeroinitializer, i64 %a, i64 0\n\
             \x20 %vb = insertelement <2 x i64> zeroinitializer, i64 %b, i64 0\n\
             \x20 %vp = call <2 x i64> @llvm.x86.pclmulqdq(<2 x i64> %va, <2 x i64> %vb, i8 0)\n\
             \x20 %r = bitcast <2 x i64> %vp to i128\n\
             \x20 ret i128 %r\n\
             }}\n\
             define internal i128 @{fn_name}(i64 %a, i64 %b) nounwind {{\n\
             entry:\n\
             \x20 %f = call i8 @{feat_fn}()\n\
             \x20 %m = and i8 %f, 1\n\
             \x20 %ok = icmp ne i8 %m, 0\n\
             \x20 br i1 %ok, label %hw, label %sw\n\
             hw:\n\
             \x20 %rh = call i128 @__phase_hw_pmull64_pclmul(i64 %a, i64 %b)\n\
             \x20 ret i128 %rh\n\
             sw:\n\
             \x20 %rs = call i128 @{sw_fn}(i64 %a, i64 %b)\n\
             \x20 ret i128 %rs\n\
             }}\n"
        ));
        fn_name
    }

    pub(super) fn arm64_hw_target_features(&self) -> Option<String> {
        if !self.is_arm64() {
            return None;
        }
        let mut feats: Vec<&'static str> = Vec::new();
        if self.uses_arm64_crc {
            feats.push("+crc");
        }
        if self.uses_arm64_sha2 {
            feats.push("+sha2");
        }
        if self.uses_arm64_dotprod {
            feats.push("+dotprod");
        }
        if self.uses_arm64_aes {
            feats.push("+aes");
        }
        if feats.is_empty() {
            None
        } else {
            Some(feats.join(","))
        }
    }

    fn ensure_crc_sw_u8(&mut self, castagnoli: bool) -> &'static str {
        let (fn_name, poly) = if castagnoli {
            ("__phase_hw_crc32c_sw_u8", CASTAGNOLI_CRC32C_POLY)
        } else {
            ("__phase_hw_crc32_sw_u8", IEEE_CRC32_POLY)
        };
        if self.emitted_hw_helpers.insert(fn_name.to_string()) {
            self.fn_defs.push(format!(
                "define internal i32 @{fn_name}(i32 %crc, i8 %b) #2 {{\n\
                 entry:\n\
                 \x20 %b32 = zext i8 %b to i32\n\
                 \x20 %c0 = xor i32 %crc, %b32\n\
                 \x20 br label %loop\n\
                 loop:\n\
                 \x20 %i = phi i32 [ 0, %entry ], [ %i_next, %loop ]\n\
                 \x20 %c = phi i32 [ %c0, %entry ], [ %c_next, %loop ]\n\
                 \x20 %lsb = and i32 %c, 1\n\
                 \x20 %mask = sub i32 0, %lsb\n\
                 \x20 %poly = and i32 %mask, {poly}\n\
                 \x20 %shr = lshr i32 %c, 1\n\
                 \x20 %c_next = xor i32 %shr, %poly\n\
                 \x20 %i_next = add nuw nsw i32 %i, 1\n\
                 \x20 %done = icmp eq i32 %i_next, 8\n\
                 \x20 br i1 %done, label %exit, label %loop\n\
                 exit:\n\
                 \x20 ret i32 %c_next\n\
                 }}\n"
            ));
        }
        fn_name
    }

    fn ensure_crc_sw_u16(&mut self, castagnoli: bool) -> &'static str {
        let u8_fn = self.ensure_crc_sw_u8(castagnoli);
        let fn_name = if castagnoli {
            "__phase_hw_crc32c_sw_u16"
        } else {
            "__phase_hw_crc32_sw_u16"
        };
        if self.emitted_hw_helpers.insert(fn_name.to_string()) {
            self.fn_defs.push(format!(
                "define internal i32 @{fn_name}(i32 %crc, i16 %v) #2 {{\n\
                 entry:\n\
                 \x20 %b0 = trunc i16 %v to i8\n\
                 \x20 %c0 = call i32 @{u8_fn}(i32 %crc, i8 %b0)\n\
                 \x20 %s1 = lshr i16 %v, 8\n\
                 \x20 %b1 = trunc i16 %s1 to i8\n\
                 \x20 %c1 = call i32 @{u8_fn}(i32 %c0, i8 %b1)\n\
                 \x20 ret i32 %c1\n\
                 }}\n"
            ));
        }
        fn_name
    }

    fn ensure_crc_sw_u32(&mut self, castagnoli: bool) -> &'static str {
        let u8_fn = self.ensure_crc_sw_u8(castagnoli);
        let fn_name = if castagnoli {
            "__phase_hw_crc32c_sw_u32"
        } else {
            "__phase_hw_crc32_sw_u32"
        };
        if self.emitted_hw_helpers.insert(fn_name.to_string()) {
            self.fn_defs.push(format!(
                "define internal i32 @{fn_name}(i32 %crc, i32 %v) #2 {{\n\
                 entry:\n\
                 \x20 %b0 = trunc i32 %v to i8\n\
                 \x20 %c0 = call i32 @{u8_fn}(i32 %crc, i8 %b0)\n\
                 \x20 %s1 = lshr i32 %v, 8\n\
                 \x20 %b1 = trunc i32 %s1 to i8\n\
                 \x20 %c1 = call i32 @{u8_fn}(i32 %c0, i8 %b1)\n\
                 \x20 %s2 = lshr i32 %v, 16\n\
                 \x20 %b2 = trunc i32 %s2 to i8\n\
                 \x20 %c2 = call i32 @{u8_fn}(i32 %c1, i8 %b2)\n\
                 \x20 %s3 = lshr i32 %v, 24\n\
                 \x20 %b3 = trunc i32 %s3 to i8\n\
                 \x20 %c3 = call i32 @{u8_fn}(i32 %c2, i8 %b3)\n\
                 \x20 ret i32 %c3\n\
                 }}\n"
            ));
        }
        fn_name
    }

    fn ensure_crc_sw_u64(&mut self, castagnoli: bool) -> &'static str {
        let u32_fn = self.ensure_crc_sw_u32(castagnoli);
        let fn_name = if castagnoli {
            "__phase_hw_crc32c_sw_u64"
        } else {
            "__phase_hw_crc32_sw_u64"
        };
        if self.emitted_hw_helpers.insert(fn_name.to_string()) {
            self.fn_defs.push(format!(
                "define internal i32 @{fn_name}(i32 %crc, i64 %v) #2 {{\n\
                 entry:\n\
                 \x20 %lo = trunc i64 %v to i32\n\
                 \x20 %c0 = call i32 @{u32_fn}(i32 %crc, i32 %lo)\n\
                 \x20 %hi64 = lshr i64 %v, 32\n\
                 \x20 %hi = trunc i64 %hi64 to i32\n\
                 \x20 %c1 = call i32 @{u32_fn}(i32 %c0, i32 %hi)\n\
                 \x20 ret i32 %c1\n\
                 }}\n"
            ));
        }
        fn_name
    }

    fn ensure_sha256_h_or_h2_sw(&mut self, is_h2: bool) -> &'static str {
        let fn_name = if is_h2 {
            "__phase_hw_sha256_h2_sw"
        } else {
            "__phase_hw_sha256_h_sw"
        };
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        self.declare_extern_raw(
            "llvm.fshr.i32",
            "declare i32 @llvm.fshr.i32(i32, i32, i32)".to_string(),
        );
        let mut ir = String::new();
        if is_h2 {
            let _ = writeln!(
                ir,
                "define internal <4 x i32> @{fn_name}(<4 x i32> %efgh, <4 x i32> %abcd, <4 x i32> %wk) #2 {{"
            );
        } else {
            let _ = writeln!(
                ir,
                "define internal <4 x i32> @{fn_name}(<4 x i32> %abcd, <4 x i32> %efgh, <4 x i32> %wk) #2 {{"
            );
        }
        let _ = writeln!(ir, "entry:");
        let _ = writeln!(ir, "  %a0 = extractelement <4 x i32> %abcd, i32 0");
        let _ = writeln!(ir, "  %b0 = extractelement <4 x i32> %abcd, i32 1");
        let _ = writeln!(ir, "  %c0 = extractelement <4 x i32> %abcd, i32 2");
        let _ = writeln!(ir, "  %d0 = extractelement <4 x i32> %abcd, i32 3");
        let _ = writeln!(ir, "  %e0 = extractelement <4 x i32> %efgh, i32 0");
        let _ = writeln!(ir, "  %f0 = extractelement <4 x i32> %efgh, i32 1");
        let _ = writeln!(ir, "  %g0 = extractelement <4 x i32> %efgh, i32 2");
        let _ = writeln!(ir, "  %h0 = extractelement <4 x i32> %efgh, i32 3");
        let mut a = "%a0".to_string();
        let mut b = "%b0".to_string();
        let mut c = "%c0".to_string();
        let mut d = "%d0".to_string();
        let mut e = "%e0".to_string();
        let mut f = "%f0".to_string();
        let mut g = "%g0".to_string();
        let mut h = "%h0".to_string();
        for r in 0..4 {
            let _ = writeln!(ir, "  %wk_{r} = extractelement <4 x i32> %wk, i32 {r}");
            // S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            let _ = writeln!(ir, "  %s1a_{r} = call i32 @llvm.fshr.i32(i32 {e}, i32 {e}, i32 6)");
            let _ = writeln!(ir, "  %s1b_{r} = call i32 @llvm.fshr.i32(i32 {e}, i32 {e}, i32 11)");
            let _ = writeln!(ir, "  %s1c_{r} = call i32 @llvm.fshr.i32(i32 {e}, i32 {e}, i32 25)");
            let _ = writeln!(ir, "  %s1x_{r} = xor i32 %s1a_{r}, %s1b_{r}");
            let _ = writeln!(ir, "  %s1_{r} = xor i32 %s1x_{r}, %s1c_{r}");
            // ch = ((f ^ g) & e) ^ g
            let _ = writeln!(ir, "  %fg_{r} = xor i32 {f}, {g}");
            let _ = writeln!(ir, "  %fge_{r} = and i32 %fg_{r}, {e}");
            let _ = writeln!(ir, "  %ch_{r} = xor i32 %fge_{r}, {g}");
            // t1 = h + S1 + ch + wk[r]
            let _ = writeln!(ir, "  %t1a_{r} = add i32 {h}, %s1_{r}");
            let _ = writeln!(ir, "  %t1b_{r} = add i32 %t1a_{r}, %ch_{r}");
            let _ = writeln!(ir, "  %t1_{r} = add i32 %t1b_{r}, %wk_{r}");
            // S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            let _ = writeln!(ir, "  %s0a_{r} = call i32 @llvm.fshr.i32(i32 {a}, i32 {a}, i32 2)");
            let _ = writeln!(ir, "  %s0b_{r} = call i32 @llvm.fshr.i32(i32 {a}, i32 {a}, i32 13)");
            let _ = writeln!(ir, "  %s0c_{r} = call i32 @llvm.fshr.i32(i32 {a}, i32 {a}, i32 22)");
            let _ = writeln!(ir, "  %s0x_{r} = xor i32 %s0a_{r}, %s0b_{r}");
            let _ = writeln!(ir, "  %s0_{r} = xor i32 %s0x_{r}, %s0c_{r}");
            // maj = (a & b) | (c & (a | b))
            let _ = writeln!(ir, "  %ab_{r} = and i32 {a}, {b}");
            let _ = writeln!(ir, "  %aob_{r} = or i32 {a}, {b}");
            let _ = writeln!(ir, "  %cab_{r} = and i32 {c}, %aob_{r}");
            let _ = writeln!(ir, "  %maj_{r} = or i32 %ab_{r}, %cab_{r}");
            // t2 = S0 + maj
            let _ = writeln!(ir, "  %t2_{r} = add i32 %s0_{r}, %maj_{r}");
            // next state
            let _ = writeln!(ir, "  %na_{r} = add i32 %t1_{r}, %t2_{r}");
            let _ = writeln!(ir, "  %ne_{r} = add i32 {d}, %t1_{r}");
            h = g;
            g = f;
            f = e;
            e = format!("%ne_{r}");
            d = c;
            c = b;
            b = a;
            a = format!("%na_{r}");
        }
        let (r0, r1, r2, r3) = if is_h2 {
            (e, f, g, h)
        } else {
            (a, b, c, d)
        };
        let _ = writeln!(ir, "  %v0 = insertelement <4 x i32> poison, i32 {r0}, i32 0");
        let _ = writeln!(ir, "  %v1 = insertelement <4 x i32> %v0, i32 {r1}, i32 1");
        let _ = writeln!(ir, "  %v2 = insertelement <4 x i32> %v1, i32 {r2}, i32 2");
        let _ = writeln!(ir, "  %v3 = insertelement <4 x i32> %v2, i32 {r3}, i32 3");
        let _ = writeln!(ir, "  ret <4 x i32> %v3");
        let _ = writeln!(ir, "}}");
        self.fn_defs.push(ir);
        fn_name
    }

    fn ensure_sha256_su0_sw(&mut self) -> &'static str {
        let fn_name = "__phase_hw_sha256_su0_sw";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        self.declare_extern_raw(
            "llvm.fshr.i32",
            "declare i32 @llvm.fshr.i32(i32, i32, i32)".to_string(),
        );
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define internal <4 x i32> @{fn_name}(<4 x i32> %w0, <4 x i32> %w1) #2 {{"
        );
        let _ = writeln!(ir, "entry:");
        // s = <w0[1], w0[2], w0[3], w1[0]>
        let _ = writeln!(ir, "  %x0 = extractelement <4 x i32> %w0, i32 0");
        let _ = writeln!(ir, "  %x1 = extractelement <4 x i32> %w0, i32 1");
        let _ = writeln!(ir, "  %x2 = extractelement <4 x i32> %w0, i32 2");
        let _ = writeln!(ir, "  %x3 = extractelement <4 x i32> %w0, i32 3");
        let _ = writeln!(ir, "  %y0 = extractelement <4 x i32> %w1, i32 0");
        let base_lanes = ["%x0", "%x1", "%x2", "%x3"];
        let shift_lanes = ["%x1", "%x2", "%x3", "%y0"];
        for i in 0..4 {
            let s = shift_lanes[i];
            let b = base_lanes[i];
            let _ = writeln!(ir, "  %r7_{i} = call i32 @llvm.fshr.i32(i32 {s}, i32 {s}, i32 7)");
            let _ = writeln!(ir, "  %r18_{i} = call i32 @llvm.fshr.i32(i32 {s}, i32 {s}, i32 18)");
            let _ = writeln!(ir, "  %sh3_{i} = lshr i32 {s}, 3");
            let _ = writeln!(ir, "  %sx_{i} = xor i32 %r7_{i}, %r18_{i}");
            let _ = writeln!(ir, "  %sig0_{i} = xor i32 %sx_{i}, %sh3_{i}");
            let _ = writeln!(ir, "  %out_{i} = add i32 {b}, %sig0_{i}");
        }
        let _ = writeln!(ir, "  %v0 = insertelement <4 x i32> poison, i32 %out_0, i32 0");
        let _ = writeln!(ir, "  %v1 = insertelement <4 x i32> %v0, i32 %out_1, i32 1");
        let _ = writeln!(ir, "  %v2 = insertelement <4 x i32> %v1, i32 %out_2, i32 2");
        let _ = writeln!(ir, "  %v3 = insertelement <4 x i32> %v2, i32 %out_3, i32 3");
        let _ = writeln!(ir, "  ret <4 x i32> %v3");
        let _ = writeln!(ir, "}}");
        self.fn_defs.push(ir);
        fn_name
    }

    fn ensure_sha256_su1_sw(&mut self) -> &'static str {
        let fn_name = "__phase_hw_sha256_su1_sw";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        self.declare_extern_raw(
            "llvm.fshr.i32",
            "declare i32 @llvm.fshr.i32(i32, i32, i32)".to_string(),
        );
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define internal <4 x i32> @{fn_name}(<4 x i32> %t, <4 x i32> %w2, <4 x i32> %w3) #2 {{"
        );
        let _ = writeln!(ir, "entry:");
        let _ = writeln!(ir, "  %t0 = extractelement <4 x i32> %t, i32 0");
        let _ = writeln!(ir, "  %t1 = extractelement <4 x i32> %t, i32 1");
        let _ = writeln!(ir, "  %t2 = extractelement <4 x i32> %t, i32 2");
        let _ = writeln!(ir, "  %t3 = extractelement <4 x i32> %t, i32 3");
        let _ = writeln!(ir, "  %c1 = extractelement <4 x i32> %w2, i32 1");
        let _ = writeln!(ir, "  %c2 = extractelement <4 x i32> %w2, i32 2");
        let _ = writeln!(ir, "  %c3 = extractelement <4 x i32> %w2, i32 3");
        let _ = writeln!(ir, "  %d0 = extractelement <4 x i32> %w3, i32 0");
        let _ = writeln!(ir, "  %d2 = extractelement <4 x i32> %w3, i32 2");
        let _ = writeln!(ir, "  %d3 = extractelement <4 x i32> %w3, i32 3");
        // lane 0: t0 + c1 + sigma1(d2)
        // lane 1: t1 + c2 + sigma1(d3)
        // lane 2: t2 + c3 + sigma1(out0)
        // lane 3: t3 + d0 + sigma1(out1)
        let steps = [
            ("%t0", "%c1", "%d2"),
            ("%t1", "%c2", "%d3"),
            ("%t2", "%c3", "%out_0"),
            ("%t3", "%d0", "%out_1"),
        ];
        for (i, (ti, ci, si)) in steps.iter().enumerate() {
            let _ = writeln!(ir, "  %r17_{i} = call i32 @llvm.fshr.i32(i32 {si}, i32 {si}, i32 17)");
            let _ = writeln!(ir, "  %r19_{i} = call i32 @llvm.fshr.i32(i32 {si}, i32 {si}, i32 19)");
            let _ = writeln!(ir, "  %sh10_{i} = lshr i32 {si}, 10");
            let _ = writeln!(ir, "  %sx_{i} = xor i32 %r17_{i}, %r19_{i}");
            let _ = writeln!(ir, "  %sig1_{i} = xor i32 %sx_{i}, %sh10_{i}");
            let _ = writeln!(ir, "  %sum_{i} = add i32 {ti}, {ci}");
            let _ = writeln!(ir, "  %out_{i} = add i32 %sum_{i}, %sig1_{i}");
        }
        let _ = writeln!(ir, "  %v0 = insertelement <4 x i32> poison, i32 %out_0, i32 0");
        let _ = writeln!(ir, "  %v1 = insertelement <4 x i32> %v0, i32 %out_1, i32 1");
        let _ = writeln!(ir, "  %v2 = insertelement <4 x i32> %v1, i32 %out_2, i32 2");
        let _ = writeln!(ir, "  %v3 = insertelement <4 x i32> %v2, i32 %out_3, i32 3");
        let _ = writeln!(ir, "  ret <4 x i32> %v3");
        let _ = writeln!(ir, "}}");
        self.fn_defs.push(ir);
        fn_name
    }

    fn ensure_tbl_i8x16_sw(&mut self) -> &'static str {
        let fn_name = "__phase_hw_tbl_i8x16_sw";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define internal <16 x i8> @{fn_name}(<16 x i8> %lut, <16 x i8> %idx) #2 {{"
        );
        let _ = writeln!(ir, "entry:");
        let _ = writeln!(ir, "  %lut_mem = alloca [16 x i8], align 1");
        let _ = writeln!(ir, "  store <16 x i8> %lut, ptr %lut_mem, align 1");
        for lane in 0..16 {
            let _ = writeln!(ir, "  %i_{lane} = extractelement <16 x i8> %idx, i32 {lane}");
            let _ = writeln!(ir, "  %ok_{lane} = icmp ult i8 %i_{lane}, 16");
            let _ = writeln!(ir, "  %m_{lane} = and i8 %i_{lane}, 15");
            let _ = writeln!(ir, "  %mz_{lane} = zext i8 %m_{lane} to i32");
            let _ = writeln!(
                ir,
                "  %p_{lane} = getelementptr inbounds i8, ptr %lut_mem, i32 %mz_{lane}"
            );
            let _ = writeln!(ir, "  %v_{lane} = load i8, ptr %p_{lane}, align 1");
            let _ = writeln!(
                ir,
                "  %r_{lane} = select i1 %ok_{lane}, i8 %v_{lane}, i8 0"
            );
            let prev = if lane == 0 {
                "poison".to_string()
            } else {
                format!("%out_{}", lane - 1)
            };
            let _ = writeln!(
                ir,
                "  %out_{lane} = insertelement <16 x i8> {prev}, i8 %r_{lane}, i32 {lane}"
            );
        }
        let _ = writeln!(ir, "  ret <16 x i8> %out_15");
        let _ = writeln!(ir, "}}");
        self.fn_defs.push(ir);
        fn_name
    }

    fn ensure_tbl_i8x16_op(&mut self) -> &'static str {
        if self.is_arm64() {
            self.declare_extern_raw(
                "llvm.aarch64.neon.tbl1.v16i8",
                "declare <16 x i8> @llvm.aarch64.neon.tbl1.v16i8(<16 x i8>, <16 x i8>)"
                    .to_string(),
            );
            "llvm.aarch64.neon.tbl1.v16i8"
        } else {
            self.ensure_tbl_i8x16_sw()
        }
    }

    fn ensure_udot_u8x16_sw(&mut self) -> &'static str {
        let fn_name = "__phase_hw_udot_u8x16_sw";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define internal <4 x i32> @{fn_name}(<4 x i32> %acc, <16 x i8> %a, <16 x i8> %b) #2 {{"
        );
        let _ = writeln!(ir, "entry:");
        for lane in 0..4 {
            let _ = writeln!(ir, "  %acc_{lane} = extractelement <4 x i32> %acc, i32 {lane}");
            let mut sum = format!("%acc_{lane}");
            for k in 0..4 {
                let idx = lane * 4 + k;
                let _ = writeln!(ir, "  %a8_{idx} = extractelement <16 x i8> %a, i32 {idx}");
                let _ = writeln!(ir, "  %b8_{idx} = extractelement <16 x i8> %b, i32 {idx}");
                let _ = writeln!(ir, "  %a32_{idx} = zext i8 %a8_{idx} to i32");
                let _ = writeln!(ir, "  %b32_{idx} = zext i8 %b8_{idx} to i32");
                let _ = writeln!(ir, "  %p_{idx} = mul i32 %a32_{idx}, %b32_{idx}");
                let next = format!("%s_{lane}_{k}");
                let _ = writeln!(ir, "  {next} = add i32 {sum}, %p_{idx}");
                sum = next;
            }
            let prev = if lane == 0 {
                "poison".to_string()
            } else {
                format!("%out_{}", lane - 1)
            };
            let _ = writeln!(
                ir,
                "  %out_{lane} = insertelement <4 x i32> {prev}, i32 {sum}, i32 {lane}"
            );
        }
        let _ = writeln!(ir, "  ret <4 x i32> %out_3");
        let _ = writeln!(ir, "}}");
        self.fn_defs.push(ir);
        fn_name
    }

    fn ensure_udot_u8x16_op(&mut self) -> &'static str {
        if self.is_arm64() {
            self.uses_arm64_dotprod = true;
            self.declare_extern_raw(
                "llvm.aarch64.neon.udot.v4i32.v16i8",
                "declare <4 x i32> @llvm.aarch64.neon.udot.v4i32.v16i8(<4 x i32>, <16 x i8>, <16 x i8>)"
                    .to_string(),
            );
            "llvm.aarch64.neon.udot.v4i32.v16i8"
        } else {
            self.ensure_udot_u8x16_sw()
        }
    }


    fn ensure_pmull64_sw(&mut self) -> &'static str {
        let fn_name = "__phase_hw_pmull64_sw";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        let ir = "\
define internal i128 @__phase_hw_pmull64_sw(i64 %a, i64 %b) #0 {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
  %lo = phi i64 [ 0, %entry ], [ %nlo, %loop ]
  %hi = phi i64 [ 0, %entry ], [ %nhi, %loop ]
  %sh = lshr i64 %b, %i
  %bit = and i64 %sh, 1
  %cond = icmp ne i64 %bit, 0
  %tlo = shl i64 %a, %i
  %rsh = sub i64 64, %i
  %thi_raw = lshr i64 %a, %rsh
  %is0 = icmp eq i64 %i, 0
  %thi = select i1 %is0, i64 0, i64 %thi_raw
  %xlo = xor i64 %lo, %tlo
  %xhi = xor i64 %hi, %thi
  %nlo = select i1 %cond, i64 %xlo, i64 %lo
  %nhi = select i1 %cond, i64 %xhi, i64 %hi
  %ni = add i64 %i, 1
  %done = icmp eq i64 %ni, 64
  br i1 %done, label %exit, label %loop
exit:
  %lo128 = zext i64 %nlo to i128
  %hi128 = zext i64 %nhi to i128
  %hish = shl i128 %hi128, 64
  %res = or i128 %lo128, %hish
  ret i128 %res
}
"
        .to_string();
        self.fn_defs.push(ir);
        fn_name
    }

    fn ensure_pmull64_op(&mut self) -> &'static str {
        if self.is_arm64() {
            self.uses_arm64_aes = true;
            self.declare_extern_raw(
                "llvm.aarch64.neon.pmull64",
                "declare <16 x i8> @llvm.aarch64.neon.pmull64(i64, i64)".to_string(),
            );
            "llvm.aarch64.neon.pmull64"
        } else if self.is_x86_64() {
            self.ensure_pmull64_x86()
        } else {
            self.ensure_pmull64_sw()
        }
    }


    fn ensure_sdot_i8x16_sw(&mut self) -> &'static str {
        let fn_name = "__phase_hw_sdot_i8x16_sw";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define internal <4 x i32> @{fn_name}(<4 x i32> %acc, <16 x i8> %a, <16 x i8> %b) #2 {{"
        );
        let _ = writeln!(ir, "entry:");
        for lane in 0..4 {
            let _ = writeln!(ir, "  %acc_{lane} = extractelement <4 x i32> %acc, i32 {lane}");
            let mut sum = format!("%acc_{lane}");
            for k in 0..4 {
                let idx = lane * 4 + k;
                let _ = writeln!(ir, "  %a8_{idx} = extractelement <16 x i8> %a, i32 {idx}");
                let _ = writeln!(ir, "  %b8_{idx} = extractelement <16 x i8> %b, i32 {idx}");
                let _ = writeln!(ir, "  %a32_{idx} = sext i8 %a8_{idx} to i32");
                let _ = writeln!(ir, "  %b32_{idx} = sext i8 %b8_{idx} to i32");
                let _ = writeln!(ir, "  %p_{idx} = mul i32 %a32_{idx}, %b32_{idx}");
                let next = format!("%s_{lane}_{k}");
                let _ = writeln!(ir, "  {next} = add i32 {sum}, %p_{idx}");
                sum = next;
            }
            let prev = if lane == 0 {
                "poison".to_string()
            } else {
                format!("%out_{}", lane - 1)
            };
            let _ = writeln!(
                ir,
                "  %out_{lane} = insertelement <4 x i32> {prev}, i32 {sum}, i32 {lane}"
            );
        }
        let _ = writeln!(ir, "  ret <4 x i32> %out_3");
        let _ = writeln!(ir, "}}");
        self.fn_defs.push(ir);
        fn_name
    }

    fn ensure_sdot_i8x16_op(&mut self) -> &'static str {
        if self.is_arm64() {
            self.uses_arm64_dotprod = true;
            self.declare_extern_raw(
                "llvm.aarch64.neon.sdot.v4i32.v16i8",
                "declare <4 x i32> @llvm.aarch64.neon.sdot.v4i32.v16i8(<4 x i32>, <16 x i8>, <16 x i8>)"
                    .to_string(),
            );
            "llvm.aarch64.neon.sdot.v4i32.v16i8"
        } else {
            self.ensure_sdot_i8x16_sw()
        }
    }

    fn ensure_aes_enc_round_sw(&mut self) -> &'static str {
        const AES_SBOX: [u8; 256] = [
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
            0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
            0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
            0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
            0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
            0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
            0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
            0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
            0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
            0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
            0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
            0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
            0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
            0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
        ];
        const SHIFT_ROWS: [usize; 16] = [
            0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11,
        ];
        let fn_name = "__phase_hw_aes_enc_round_sw";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        let sbox_items: Vec<String> = AES_SBOX.iter().map(|b| format!("i8 {b}")).collect();
        self.globals.push(format!(
            "@__phase_hw_aes_sbox = private unnamed_addr constant [256 x i8] [{}], align 1",
            sbox_items.join(", ")
        ));
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define internal <16 x i8> @{fn_name}(<16 x i8> %st, <16 x i8> %rk) #2 {{"
        );
        let _ = writeln!(ir, "entry:");
        // SubBytes + ShiftRows
        for (dst_i, &src_i) in SHIFT_ROWS.iter().enumerate() {
            let _ = writeln!(ir, "  %in_{dst_i} = extractelement <16 x i8> %st, i32 {src_i}");
            let _ = writeln!(ir, "  %idx_{dst_i} = zext i8 %in_{dst_i} to i32");
            let _ = writeln!(
                ir,
                "  %sp_{dst_i} = getelementptr inbounds i8, ptr @__phase_hw_aes_sbox, i32 %idx_{dst_i}"
            );
            let _ = writeln!(ir, "  %sb_{dst_i} = load i8, ptr %sp_{dst_i}, align 1");
        }
        // MixColumns (GF(2^8) xtime with polynomial 0x1B)
        for col in 0..4 {
            let i0 = col * 4;
            let i1 = i0 + 1;
            let i2 = i0 + 2;
            let i3 = i0 + 3;
            let _ = writeln!(ir, "  %x01_{col} = xor i8 %sb_{i0}, %sb_{i1}");
            let _ = writeln!(ir, "  %x23_{col} = xor i8 %sb_{i2}, %sb_{i3}");
            let _ = writeln!(ir, "  %t_{col} = xor i8 %x01_{col}, %x23_{col}");
            let pairs = [
                (i0, i1, format!("%sb_{i0}")),
                (i1, i2, format!("%sb_{i1}")),
                (i2, i3, format!("%sb_{i2}")),
                (i3, i0, format!("%sb_{i3}")),
            ];
            for (row, (ai, bi, av)) in pairs.iter().enumerate() {
                let d = format!("%d_{ai}_{bi}");
                let _ = writeln!(ir, "  {d} = xor i8 {av}, %sb_{bi}");
                let _ = writeln!(ir, "  %sh_{ai} = shl i8 {d}, 1");
                let _ = writeln!(ir, "  %hi_{ai} = icmp slt i8 {d}, 0");
                let _ = writeln!(ir, "  %red_{ai} = select i1 %hi_{ai}, i8 27, i8 0");
                let _ = writeln!(ir, "  %xt_{ai} = xor i8 %sh_{ai}, %red_{ai}");
                let _ = writeln!(ir, "  %mt_{ai} = xor i8 %xt_{ai}, %t_{col}");
                let _ = writeln!(ir, "  %mc_{ai} = xor i8 {av}, %mt_{ai}");
                let _ = row;
            }
        }
        for i in 0..16 {
            let prev = if i == 0 {
                "poison".to_string()
            } else {
                format!("%mv_{}", i - 1)
            };
            let _ = writeln!(
                ir,
                "  %mv_{i} = insertelement <16 x i8> {prev}, i8 %mc_{i}, i32 {i}"
            );
        }
        let _ = writeln!(ir, "  %out = xor <16 x i8> %mv_15, %rk");
        let _ = writeln!(ir, "  ret <16 x i8> %out");
        let _ = writeln!(ir, "}}");
        self.fn_defs.push(ir);
        fn_name
    }

    fn ensure_aes_dec_round_sw(&mut self) -> &'static str {
        const AES_INV_SBOX: [u8; 256] = [
            0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
            0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
            0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
            0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
            0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
            0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
            0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
            0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
            0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
            0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
            0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
            0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
            0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
            0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
            0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
            0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
        ];
        const INV_SHIFT_ROWS: [usize; 16] = [
            0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3,
        ];
        let fn_name = "__phase_hw_aes_dec_round_sw";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        let sbox_items: Vec<String> = AES_INV_SBOX.iter().map(|b| format!("i8 {b}")).collect();
        self.globals.push(format!(
            "@__phase_hw_aes_inv_sbox = private unnamed_addr constant [256 x i8] [{}], align 1",
            sbox_items.join(", ")
        ));
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define internal <16 x i8> @{fn_name}(<16 x i8> %st, <16 x i8> %irk) #2 {{"
        );
        let _ = writeln!(ir, "entry:");
        // InvSubBytes + InvShiftRows
        for (dst_i, &src_i) in INV_SHIFT_ROWS.iter().enumerate() {
            let _ = writeln!(ir, "  %in_{dst_i} = extractelement <16 x i8> %st, i32 {src_i}");
            let _ = writeln!(ir, "  %idx_{dst_i} = zext i8 %in_{dst_i} to i32");
            let _ = writeln!(
                ir,
                "  %sp_{dst_i} = getelementptr inbounds i8, ptr @__phase_hw_aes_inv_sbox, i32 %idx_{dst_i}"
            );
            let _ = writeln!(ir, "  %sb_{dst_i} = load i8, ptr %sp_{dst_i}, align 1");
        }
        // InvMixColumns using FIPS-197 identity:
        // InvMix(c) = Mix(c) ^ u * (c0^c2) ^ v * (c1^c3) where u = xtime(xtime(c0^c2)), v = xtime(xtime(c1^c3))
        let emit_xtime = |ir: &mut String, name: &str, src: &str| {
            let _ = writeln!(ir, "  %{name}_sh = shl i8 {src}, 1");
            let _ = writeln!(ir, "  %{name}_hi = icmp slt i8 {src}, 0");
            let _ = writeln!(ir, "  %{name}_red = select i1 %{name}_hi, i8 27, i8 0");
            let _ = writeln!(ir, "  %{name} = xor i8 %{name}_sh, %{name}_red");
        };
        for col in 0..4 {
            let i0 = col * 4;
            let i1 = i0 + 1;
            let i2 = i0 + 2;
            let i3 = i0 + 3;
            let _ = writeln!(ir, "  %x01_{col} = xor i8 %sb_{i0}, %sb_{i1}");
            let _ = writeln!(ir, "  %x23_{col} = xor i8 %sb_{i2}, %sb_{i3}");
            let _ = writeln!(ir, "  %t_{col} = xor i8 %x01_{col}, %x23_{col}");
            // Pre-compute InvMix extra terms: u = xtime^2(s0^s2), v = xtime^2(s1^s3)
            let _ = writeln!(ir, "  %d02_{col} = xor i8 %sb_{i0}, %sb_{i2}");
            let _ = writeln!(ir, "  %d13_{col} = xor i8 %sb_{i1}, %sb_{i3}");
            emit_xtime(&mut ir, &format!("u1_{col}"), &format!("%d02_{col}"));
            emit_xtime(&mut ir, &format!("u_{col}"), &format!("%u1_{col}"));
            emit_xtime(&mut ir, &format!("v1_{col}"), &format!("%d13_{col}"));
            emit_xtime(&mut ir, &format!("v_{col}"), &format!("%v1_{col}"));
            let _ = writeln!(ir, "  %b_{i0} = xor i8 %sb_{i0}, %u_{col}");
            let _ = writeln!(ir, "  %b_{i1} = xor i8 %sb_{i1}, %v_{col}");
            let _ = writeln!(ir, "  %b_{i2} = xor i8 %sb_{i2}, %u_{col}");
            let _ = writeln!(ir, "  %b_{i3} = xor i8 %sb_{i3}, %v_{col}");
            let _ = writeln!(ir, "  %bx01_{col} = xor i8 %b_{i0}, %b_{i1}");
            let _ = writeln!(ir, "  %bx12_{col} = xor i8 %b_{i1}, %b_{i2}");
            let _ = writeln!(ir, "  %bx23_{col} = xor i8 %b_{i2}, %b_{i3}");
            let _ = writeln!(ir, "  %bx30_{col} = xor i8 %b_{i3}, %b_{i0}");
            let rows = [
                (i0, format!("%bx01_{col}")),
                (i1, format!("%bx12_{col}")),
                (i2, format!("%bx23_{col}")),
                (i3, format!("%bx30_{col}")),
            ];
            for (ai, diff) in &rows {
                emit_xtime(&mut ir, &format!("xt_{ai}"), diff);
                let _ = writeln!(ir, "  %mt_{ai} = xor i8 %xt_{ai}, %t_{col}");
                let _ = writeln!(ir, "  %mc_{ai} = xor i8 %b_{ai}, %mt_{ai}");
            }
        }
        for i in 0..16 {
            let prev = if i == 0 {
                "poison".to_string()
            } else {
                format!("%mv_{}", i - 1)
            };
            let _ = writeln!(
                ir,
                "  %mv_{i} = insertelement <16 x i8> {prev}, i8 %mc_{i}, i32 {i}"
            );
        }
        let _ = writeln!(ir, "  %out = xor <16 x i8> %mv_15, %irk");
        let _ = writeln!(ir, "  ret <16 x i8> %out");
        let _ = writeln!(ir, "}}");
        self.fn_defs.push(ir);
        fn_name
    }


    fn ensure_sha256_ops(&mut self) -> (&'static str, &'static str, &'static str, &'static str) {
        if self.is_arm64() {
            self.uses_arm64_sha2 = true;
            self.declare_extern_raw(
                "llvm.aarch64.crypto.sha256h",
                "declare <4 x i32> @llvm.aarch64.crypto.sha256h(<4 x i32>, <4 x i32>, <4 x i32>)"
                    .to_string(),
            );
            self.declare_extern_raw(
                "llvm.aarch64.crypto.sha256h2",
                "declare <4 x i32> @llvm.aarch64.crypto.sha256h2(<4 x i32>, <4 x i32>, <4 x i32>)"
                    .to_string(),
            );
            self.declare_extern_raw(
                "llvm.aarch64.crypto.sha256su0",
                "declare <4 x i32> @llvm.aarch64.crypto.sha256su0(<4 x i32>, <4 x i32>)"
                    .to_string(),
            );
            self.declare_extern_raw(
                "llvm.aarch64.crypto.sha256su1",
                "declare <4 x i32> @llvm.aarch64.crypto.sha256su1(<4 x i32>, <4 x i32>, <4 x i32>)"
                    .to_string(),
            );
            (
                "llvm.aarch64.crypto.sha256h",
                "llvm.aarch64.crypto.sha256h2",
                "llvm.aarch64.crypto.sha256su0",
                "llvm.aarch64.crypto.sha256su1",
            )
        } else {
            let h = self.ensure_sha256_h_or_h2_sw(false);
            let h2 = self.ensure_sha256_h_or_h2_sw(true);
            let su0 = self.ensure_sha256_su0_sw();
            let su1 = self.ensure_sha256_su1_sw();
            (h, h2, su0, su1)
        }
    }

    fn ensure_sha256_compress_helper(&mut self) -> &'static str {
        let fn_name = "__phase_hw_sha256_compress";
        if !self.emitted_hw_helpers.insert(fn_name.to_string()) {
            return fn_name;
        }
        let (h_fn, h2_fn, su0_fn, su1_fn) = self.ensure_sha256_ops();
        self.declare_extern_raw(
            "llvm.bswap.v4i32",
            "declare <4 x i32> @llvm.bswap.v4i32(<4 x i32>)".to_string(),
        );
        let uty = if self.tctx.target.ptr_bits() == 32 {
            "i32"
        } else {
            "i64"
        };
        let mut ir = String::new();
        let _ = writeln!(
            ir,
            "define internal void @{fn_name}(ptr %state_ptr, ptr %block_ptr) #2 {{"
        );
        let _ = writeln!(ir, "entry:");
        let _ = writeln!(ir, "  %init_abcd = load <4 x i32>, ptr %state_ptr, align 4");
        let _ = writeln!(
            ir,
            "  %state_hi = getelementptr inbounds i32, ptr %state_ptr, {uty} 4"
        );
        let _ = writeln!(ir, "  %init_efgh = load <4 x i32>, ptr %state_hi, align 4");
        // Load 64-byte block as 4 big-endian <4 x i32> vectors (single rev32.16b each on ARM64).
        let mut msg = [
            "%m0".to_string(),
            "%m1".to_string(),
            "%m2".to_string(),
            "%m3".to_string(),
        ];
        for i in 0..4 {
            let byte_off = i * 16;
            if byte_off == 0 {
                let _ = writeln!(ir, "  %raw_{i} = load <4 x i32>, ptr %block_ptr, align 1");
            } else {
                let _ = writeln!(
                    ir,
                    "  %bptr_{i} = getelementptr inbounds i8, ptr %block_ptr, {uty} {byte_off}"
                );
                let _ = writeln!(ir, "  %raw_{i} = load <4 x i32>, ptr %bptr_{i}, align 1");
            }
            let _ = writeln!(
                ir,
                "  %m{i} = call <4 x i32> @llvm.bswap.v4i32(<4 x i32> %raw_{i})"
            );
        }
        let mut abcd = "%init_abcd".to_string();
        let mut efgh = "%init_efgh".to_string();
        for g in 0..16 {
            let idx = g % 4;
            if g >= 4 {
                let m0 = &msg[idx];
                let m1 = &msg[(idx + 1) % 4];
                let m2 = &msg[(idx + 2) % 4];
                let m3 = &msg[(idx + 3) % 4];
                let _ = writeln!(
                    ir,
                    "  %su0_{g} = call <4 x i32> @{su0_fn}(<4 x i32> {m0}, <4 x i32> {m1})"
                );
                let _ = writeln!(
                    ir,
                    "  %m_g{g} = call <4 x i32> @{su1_fn}(<4 x i32> %su0_{g}, <4 x i32> {m2}, <4 x i32> {m3})"
                );
                msg[idx] = format!("%m_g{g}");
            }
            let k0 = SHA256_K[g * 4];
            let k1 = SHA256_K[g * 4 + 1];
            let k2 = SHA256_K[g * 4 + 2];
            let k3 = SHA256_K[g * 4 + 3];
            let cur_m = &msg[idx];
            let _ = writeln!(
                ir,
                "  %wk_{g} = add <4 x i32> {cur_m}, <i32 {k0}, i32 {k1}, i32 {k2}, i32 {k3}>"
            );
            let _ = writeln!(
                ir,
                "  %abcd_{g} = call <4 x i32> @{h_fn}(<4 x i32> {abcd}, <4 x i32> {efgh}, <4 x i32> %wk_{g})"
            );
            let _ = writeln!(
                ir,
                "  %efgh_{g} = call <4 x i32> @{h2_fn}(<4 x i32> {efgh}, <4 x i32> {abcd}, <4 x i32> %wk_{g})"
            );
            abcd = format!("%abcd_{g}");
            efgh = format!("%efgh_{g}");
        }
        let _ = writeln!(ir, "  %out_abcd = add <4 x i32> %init_abcd, {abcd}");
        let _ = writeln!(ir, "  %out_efgh = add <4 x i32> %init_efgh, {efgh}");
        let _ = writeln!(ir, "  store <4 x i32> %out_abcd, ptr %state_ptr, align 4");
        let _ = writeln!(ir, "  store <4 x i32> %out_efgh, ptr %state_hi, align 4");
        let _ = writeln!(ir, "  ret void");
        let _ = writeln!(ir, "}}");
        self.fn_defs.push(ir);
        fn_name
    }
}

impl<'a> FnEmitter<'a> {
    fn emit_min_len_guard(
        &mut self,
        expr: &Expr,
        len_reg: &str,
        min_len: u64,
        msg: &str,
        line: u32,
    ) {
        if let Ok(static_len) = len_reg.parse::<u64>() {
            if static_len >= min_len {
                self.mod_emit.bce_elided += 1;
                return;
            }
        }
        if let ExprKind::Path(p) = &expr.kind {
            if p.segments.len() == 1
                && self
                    .proven_min_slice_lens
                    .get(&p.segments[0])
                    .is_some_and(|&proven| proven >= min_len)
            {
                self.mod_emit.bce_elided += 1;
                return;
            }
        }
        self.mod_emit.bce_remaining += 1;
        let uty = self.usize_ir();
        let ok = self.next_reg("hw_len_ok");
        self.emit_line(format!("{ok} = icmp uge {uty} {len_reg}, {min_len}"));
        let ok_bb = self.next_bb("hw_len_ok");
        let fail_bb = self.next_bb("hw_len_oob");
        self.emit_line(format!("br i1 {ok}, label %{ok_bb}, label %{fail_bb}"));
        self.start_bb(&fail_bb);
        self.emit_trap(msg, line);
        self.start_bb(&ok_bb);
    }

    fn emit_window_offset_guard(
        &mut self,
        buf_expr: &Expr,
        buf_len: &str,
        off_expr: &Expr,
        width: u64,
        neg_msg: &str,
        oob_msg: &str,
        line: u32,
    ) -> Result<Option<(IrVal, bool)>, CodegenError> {
        let uty = self.usize_ir();
        let u_type = self.usize_ty();
        let Some(off_raw) = self.emit_expr(off_expr, Some(&u_type))? else {
            return Ok(None);
        };
        let wuffs_ok = match &buf_expr.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => {
                self.wuffs_prove_slice_window(&p.segments[0], off_expr, width)
            }
            _ => false,
        };
        if wuffs_ok {
            self.mod_emit.bce_elided += 1;
            self.mod_emit.wuffs_bce_elided += 1;
            return Ok(Some((self.coerce(off_raw, &u_type), true)));
        }
        self.mod_emit.bce_remaining += 1;
        if let ValType::Int(w) = off_raw.ty {
            let nonneg = self.next_reg("hw_off_nn");
            self.emit_line(format!("{nonneg} = icmp sge i{w} {}, 0", off_raw.reg));
            let ok0 = self.next_bb("hw_nn_ok");
            let fail0 = self.next_bb("hw_nn_oob");
            self.emit_line(format!("br i1 {nonneg}, label %{ok0}, label %{fail0}"));
            self.start_bb(&fail0);
            self.emit_trap(neg_msg, line);
            self.start_bb(&ok0);
        }
        let off_u = self.coerce(off_raw, &u_type);
        let ok_len = self.next_reg("hw_ok_len");
        let max_off = self.next_reg("hw_max_off");
        let ok_off = self.next_reg("hw_ok_off");
        let ok = self.next_reg("hw_ok");
        self.emit_line(format!("{ok_len} = icmp uge {uty} {buf_len}, {width}"));
        self.emit_line(format!("{max_off} = sub {uty} {buf_len}, {width}"));
        self.emit_line(format!("{ok_off} = icmp ule {uty} {}, {max_off}", off_u.reg));
        self.emit_line(format!("{ok} = and i1 {ok_len}, {ok_off}"));
        let ok_bb = self.next_bb("hw_win_ok");
        let fail_bb = self.next_bb("hw_win_oob");
        self.emit_line(format!("br i1 {ok}, label %{ok_bb}, label %{fail_bb}"));
        self.start_bb(&fail_bb);
        self.emit_trap(oob_msg, line);
        self.start_bb(&ok_bb);
        Ok(Some((off_u, false)))
    }

    pub(super) fn emit_hw_intrinsic_call(
        &mut self,
        name: &str,
        args: &[Arg],
        line: u32,
    ) -> Result<Option<Option<IrVal>>, CodegenError> {
        match name {
            // --- Bit manipulation (1-to-1 target-independent LLVM intrinsics) ---
            "bswap_u16" | "bswap_u32" | "bswap_u64" => {
                let (bits, intr) = match name {
                    "bswap_u16" => (16u16, "llvm.bswap.i16"),
                    "bswap_u32" => (32u16, "llvm.bswap.i32"),
                    _ => (64u16, "llvm.bswap.i64"),
                };
                let ty = ValType::UInt(bits);
                self.mod_emit
                    .declare_extern_raw(intr, format!("declare i{bits} @{intr}(i{bits})"));
                let Some(x) = self.emit_expr(&args[0].value, Some(&ty))? else {
                    return Ok(Some(None));
                };
                let x = self.coerce(x, &ty);
                let r = self.next_reg("hw_bswap");
                self.emit_line(format!("{r} = call i{bits} @{intr}(i{bits} {})", x.reg));
                Ok(Some(Some(IrVal { reg: r, ty })))
            }
            "rbit_u32" | "rbit32" | "rbit_u64" | "rbit64" => {
                let (bits, intr) = match name {
                    "rbit_u32" | "rbit32" => (32u16, "llvm.bitreverse.i32"),
                    _ => (64u16, "llvm.bitreverse.i64"),
                };
                let ty = ValType::UInt(bits);
                self.mod_emit
                    .declare_extern_raw(intr, format!("declare i{bits} @{intr}(i{bits})"));
                let Some(x) = self.emit_expr(&args[0].value, Some(&ty))? else {
                    return Ok(Some(None));
                };
                let x = self.coerce(x, &ty);
                let r = self.next_reg("hw_rbit");
                self.emit_line(format!("{r} = call i{bits} @{intr}(i{bits} {})", x.reg));
                Ok(Some(Some(IrVal { reg: r, ty })))
            }
            "clz_u32" | "ctz_u32" | "clz_u64" | "ctz_u64" => {
                let (bits, intr) = match name {
                    "clz_u32" => (32u16, "llvm.ctlz.i32"),
                    "ctz_u32" => (32u16, "llvm.cttz.i32"),
                    "clz_u64" => (64u16, "llvm.ctlz.i64"),
                    _ => (64u16, "llvm.cttz.i64"),
                };
                let ty = ValType::UInt(bits);
                self.mod_emit.declare_extern_raw(
                    intr,
                    format!("declare i{bits} @{intr}(i{bits}, i1 immarg)"),
                );
                let Some(x) = self.emit_expr(&args[0].value, Some(&ty))? else {
                    return Ok(Some(None));
                };
                let x = self.coerce(x, &ty);
                let r = self.next_reg("hw_bitcnt");
                self.emit_line(format!(
                    "{r} = call i{bits} @{intr}(i{bits} {}, i1 false)",
                    x.reg
                ));
                Ok(Some(Some(IrVal { reg: r, ty })))
            }
            "popcnt_u32" | "popcnt_u64" => {
                let (bits, intr) = if name == "popcnt_u32" {
                    (32u16, "llvm.ctpop.i32")
                } else {
                    (64u16, "llvm.ctpop.i64")
                };
                let ty = ValType::UInt(bits);
                self.mod_emit
                    .declare_extern_raw(intr, format!("declare i{bits} @{intr}(i{bits})"));
                let Some(x) = self.emit_expr(&args[0].value, Some(&ty))? else {
                    return Ok(Some(None));
                };
                let x = self.coerce(x, &ty);
                let r = self.next_reg("hw_popcnt");
                self.emit_line(format!("{r} = call i{bits} @{intr}(i{bits} {})", x.reg));
                Ok(Some(Some(IrVal { reg: r, ty })))
            }

            // --- Wide multiply high-half (single ARM64 umulh / smulh) ---
            "umulh_u64" => {
                let u64_ty = ValType::UInt(64);
                let Some(a) = self.emit_expr(&args[0].value, Some(&u64_ty))? else {
                    return Ok(Some(None));
                };
                let Some(b) = self.emit_expr(&args[1].value, Some(&u64_ty))? else {
                    return Ok(Some(None));
                };
                let a = self.coerce(a, &u64_ty);
                let b = self.coerce(b, &u64_ty);
                let a128 = self.next_reg("umulh_a");
                let b128 = self.next_reg("umulh_b");
                let prod = self.next_reg("umulh_p");
                let hi = self.next_reg("umulh_hi");
                let out = self.next_reg("umulh");
                self.emit_line(format!("{a128} = zext i64 {} to i128", a.reg));
                self.emit_line(format!("{b128} = zext i64 {} to i128", b.reg));
                self.emit_line(format!("{prod} = mul nuw i128 {a128}, {b128}"));
                self.emit_line(format!("{hi} = lshr i128 {prod}, 64"));
                self.emit_line(format!("{out} = trunc i128 {hi} to i64"));
                Ok(Some(Some(IrVal {
                    reg: out,
                    ty: u64_ty,
                })))
            }
            "smulh_i64" => {
                let i64_ty = ValType::Int(64);
                let Some(a) = self.emit_expr(&args[0].value, Some(&i64_ty))? else {
                    return Ok(Some(None));
                };
                let Some(b) = self.emit_expr(&args[1].value, Some(&i64_ty))? else {
                    return Ok(Some(None));
                };
                let a = self.coerce(a, &i64_ty);
                let b = self.coerce(b, &i64_ty);
                let a128 = self.next_reg("smulh_a");
                let b128 = self.next_reg("smulh_b");
                let prod = self.next_reg("smulh_p");
                let hi = self.next_reg("smulh_hi");
                let out = self.next_reg("smulh");
                self.emit_line(format!("{a128} = sext i64 {} to i128", a.reg));
                self.emit_line(format!("{b128} = sext i64 {} to i128", b.reg));
                self.emit_line(format!("{prod} = mul nsw i128 {a128}, {b128}"));
                self.emit_line(format!("{hi} = ashr i128 {prod}, 64"));
                self.emit_line(format!("{out} = trunc i128 {hi} to i64"));
                Ok(Some(Some(IrVal {
                    reg: out,
                    ty: i64_ty,
                })))
            }

            // --- Safe 64-bit unaligned byte loads (companion for hw_crc32_u64) ---
            "load_le64" | "load_be64" => {
                let uty = self.usize_ir();
                let Some((buf_ptr, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &buf_len,
                    &args[1].value,
                    8,
                    "load_64 byte offset out of bounds (negative)",
                    "load_64 byte offset out of bounds",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let bptr = self.next_reg("hw_ld64_ptr");
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{bptr} = getelementptr {gep_flags} i8, ptr {buf_ptr}, {uty} {}",
                    off_u.reg
                ));
                let raw = self.next_reg("hw_ld64_raw");
                self.emit_line(format!("{raw} = load i64, ptr {bptr}, align 1"));
                let out_reg = if name == "load_be64" {
                    self.mod_emit.declare_extern_raw(
                        "llvm.bswap.i64",
                        "declare i64 @llvm.bswap.i64(i64)".to_string(),
                    );
                    let sw = self.next_reg("hw_ld64_be");
                    self.emit_line(format!("{sw} = call i64 @llvm.bswap.i64(i64 {raw})"));
                    sw
                } else {
                    raw
                };
                Ok(Some(Some(IrVal {
                    reg: out_reg,
                    ty: ValType::UInt(64),
                })))
            }

            // --- Hardware CRC32 (IEEE 802.3) & CRC32C (Castagnoli) ---
            "hw_crc32_u8"
            | "hw_crc32_u16"
            | "hw_crc32_u32"
            | "hw_crc32_u64"
            | "crc32_u8"
            | "crc32_u16"
            | "crc32_u32"
            | "crc32_u64"
            | "hw_crc32c_u8"
            | "hw_crc32c_u16"
            | "hw_crc32c_u32"
            | "hw_crc32c_u64"
            | "crc32c_u8"
            | "crc32c_u16"
            | "crc32c_u32"
            | "crc32c_u64" => {
                let castagnoli = name.contains("crc32c");
                let width: u16 = if name.ends_with("_u8") {
                    8
                } else if name.ends_with("_u16") {
                    16
                } else if name.ends_with("_u32") {
                    32
                } else {
                    64
                };
                let crc_ty = ValType::UInt(32);
                let val_ty = ValType::UInt(width);
                let Some(crc_raw) = self.emit_expr(&args[0].value, Some(&crc_ty))? else {
                    return Ok(Some(None));
                };
                let Some(val_raw) = self.emit_expr(&args[1].value, Some(&val_ty))? else {
                    return Ok(Some(None));
                };
                let crc = self.coerce(crc_raw, &crc_ty);
                let val = self.coerce(val_raw, &val_ty);
                let out = self.next_reg("hw_crc32");
                if self.mod_emit.is_arm64() {
                    self.mod_emit.uses_arm64_crc = true;
                    let (intr, arg_ir) = match (castagnoli, width) {
                        (false, 8) => ("llvm.aarch64.crc32b", "i32"),
                        (false, 16) => ("llvm.aarch64.crc32h", "i32"),
                        (false, 32) => ("llvm.aarch64.crc32w", "i32"),
                        (false, _) => ("llvm.aarch64.crc32x", "i64"),
                        (true, 8) => ("llvm.aarch64.crc32cb", "i32"),
                        (true, 16) => ("llvm.aarch64.crc32ch", "i32"),
                        (true, 32) => ("llvm.aarch64.crc32cw", "i32"),
                        (true, _) => ("llvm.aarch64.crc32cx", "i64"),
                    };
                    self.mod_emit.declare_extern_raw(
                        intr,
                        format!("declare i32 @{intr}(i32, {arg_ir})"),
                    );
                    let arg_reg = if width < 32 {
                        let z = self.next_reg("hw_crc_zext");
                        self.emit_line(format!("{z} = zext i{width} {} to i32", val.reg));
                        z
                    } else {
                        val.reg
                    };
                    self.emit_line(format!(
                        "{out} = call i32 @{intr}(i32 {}, {arg_ir} {arg_reg})",
                        crc.reg
                    ));
                } else if castagnoli && self.mod_emit.is_x86_64() {
                    let x86_fn = self.mod_emit.ensure_crc32c_x86(width);
                    self.emit_line(format!(
                        "{out} = call i32 @{x86_fn}(i32 {}, i{width} {})",
                        crc.reg, val.reg
                    ));
                } else {
                    let sw_fn = match width {
                        8 => self.mod_emit.ensure_crc_sw_u8(castagnoli),
                        16 => self.mod_emit.ensure_crc_sw_u16(castagnoli),
                        32 => self.mod_emit.ensure_crc_sw_u32(castagnoli),
                        _ => self.mod_emit.ensure_crc_sw_u64(castagnoli),
                    };
                    self.emit_line(format!(
                        "{out} = call i32 @{sw_fn}(i32 {}, i{width} {})",
                        crc.reg, val.reg
                    ));
                }
                Ok(Some(Some(IrVal {
                    reg: out,
                    ty: crc_ty,
                })))
            }

            // --- ARM64 Crypto SHA-256 (with exact FIPS 180-4 portable fallback) ---
            "hw_sha256_compress" => {
                let Some((st_ptr, st_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(32), true)?
                else {
                    return Ok(Some(None));
                };
                let Some((blk_ptr, blk_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &st_len,
                    8,
                    "hw_sha256_compress state slice length < 8",
                    line,
                );
                self.emit_min_len_guard(
                    &args[1].value,
                    &blk_len,
                    64,
                    "hw_sha256_compress block slice length < 64",
                    line,
                );
                let helper = self.mod_emit.ensure_sha256_compress_helper();
                self.emit_line(format!("call void @{helper}(ptr {st_ptr}, ptr {blk_ptr})"));
                Ok(Some(None))
            }
            "hw_sha256_compress_at" => {
                let uty = self.usize_ir();
                let Some((st_ptr, st_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(32), true)?
                else {
                    return Ok(Some(None));
                };
                let Some((buf_ptr, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &st_len,
                    8,
                    "hw_sha256_compress_at state slice length < 8",
                    line,
                );
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[1].value,
                    &buf_len,
                    &args[2].value,
                    64,
                    "hw_sha256_compress_at block offset out of bounds (negative)",
                    "hw_sha256_compress_at block window out of bounds (requires 64 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let blk_ptr = self.next_reg("hw_sha_blk");
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{blk_ptr} = getelementptr {gep_flags} i8, ptr {buf_ptr}, {uty} {}",
                    off_u.reg
                ));
                let helper = self.mod_emit.ensure_sha256_compress_helper();
                self.emit_line(format!("call void @{helper}(ptr {st_ptr}, ptr {blk_ptr})"));
                Ok(Some(None))
            }
            "hw_sha256_h" | "hw_sha256_h2" | "hw_sha256_su1" => {
                let Some((a_ptr, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(32), true)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_ptr, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::UInt(32), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((c_ptr, c_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &ValType::UInt(32), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &a_len,
                    4,
                    "hw_sha256 dst slice length < 4",
                    line,
                );
                self.emit_min_len_guard(
                    &args[1].value,
                    &b_len,
                    4,
                    "hw_sha256 arg2 slice length < 4",
                    line,
                );
                self.emit_min_len_guard(
                    &args[2].value,
                    &c_len,
                    4,
                    "hw_sha256 arg3 slice length < 4",
                    line,
                );
                let (h_fn, h2_fn, _, su1_fn) = self.mod_emit.ensure_sha256_ops();
                let op_fn = match name {
                    "hw_sha256_h" => h_fn,
                    "hw_sha256_h2" => h2_fn,
                    _ => su1_fn,
                };
                let va = self.next_reg("hw_sha_va");
                let vb = self.next_reg("hw_sha_vb");
                let vc = self.next_reg("hw_sha_vc");
                let res = self.next_reg("hw_sha_res");
                self.emit_line(format!("{va} = load <4 x i32>, ptr {a_ptr}, align 4"));
                self.emit_line(format!("{vb} = load <4 x i32>, ptr {b_ptr}, align 4"));
                self.emit_line(format!("{vc} = load <4 x i32>, ptr {c_ptr}, align 4"));
                self.emit_line(format!(
                    "{res} = call <4 x i32> @{op_fn}(<4 x i32> {va}, <4 x i32> {vb}, <4 x i32> {vc})"
                ));
                self.emit_line(format!("store <4 x i32> {res}, ptr {a_ptr}, align 4"));
                Ok(Some(None))
            }
            "hw_sha256_su0" => {
                let Some((a_ptr, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(32), true)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_ptr, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::UInt(32), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &a_len,
                    4,
                    "hw_sha256_su0 dst slice length < 4",
                    line,
                );
                self.emit_min_len_guard(
                    &args[1].value,
                    &b_len,
                    4,
                    "hw_sha256_su0 arg2 slice length < 4",
                    line,
                );
                let (_, _, su0_fn, _) = self.mod_emit.ensure_sha256_ops();
                let va = self.next_reg("hw_sha_va");
                let vb = self.next_reg("hw_sha_vb");
                let res = self.next_reg("hw_sha_res");
                self.emit_line(format!("{va} = load <4 x i32>, ptr {a_ptr}, align 4"));
                self.emit_line(format!("{vb} = load <4 x i32>, ptr {b_ptr}, align 4"));
                self.emit_line(format!(
                    "{res} = call <4 x i32> @{su0_fn}(<4 x i32> {va}, <4 x i32> {vb})"
                ));
                self.emit_line(format!("store <4 x i32> {res}, ptr {a_ptr}, align 4"));
                Ok(Some(None))
            }
            // --- IEEE-754 binary16 bits -> f32 (ARM64 `fcvt s, h`, zero LUT) ---
            "hw_f16_to_f32" => {
                if args.len() != 1 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_f16_to_f32 expects 1 argument, got {}",
                        args.len()
                    )));
                }
                let u16_ty = ValType::UInt(16);
                let Some(bits_raw) = self.emit_expr(&args[0].value, Some(&u16_ty))? else {
                    return Ok(Some(None));
                };
                let bits = self.coerce(bits_raw, &u16_ty);
                let h = self.next_reg("hw_f16_h");
                let f = self.next_reg("hw_f16_f");
                self.emit_line(format!("{h} = bitcast i16 {} to half", bits.reg));
                self.emit_line(format!("{f} = fpext half {h} to float"));
                Ok(Some(Some(IrVal {
                    reg: f,
                    ty: ValType::Float(32),
                })))
            }

            // --- NEON 16-byte table lookup `tbl.16b` (with bit-identical portable fallback) ---
            "hw_tbl_i8x16" => {
                if args.len() != 3 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_tbl_i8x16 expects 3 arguments, got {}",
                        args.len()
                    )));
                }
                let Some((dst_ptr, dst_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::Int(8), true)?
                else {
                    return Ok(Some(None));
                };
                let Some((lut_ptr, lut_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::Int(8), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((idx_ptr, idx_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &dst_len,
                    16,
                    "hw_tbl_i8x16 dst slice length < 16",
                    line,
                );
                self.emit_min_len_guard(
                    &args[1].value,
                    &lut_len,
                    16,
                    "hw_tbl_i8x16 lut slice length < 16",
                    line,
                );
                self.emit_min_len_guard(
                    &args[2].value,
                    &idx_len,
                    16,
                    "hw_tbl_i8x16 idx slice length < 16",
                    line,
                );
                let op_fn = self.mod_emit.ensure_tbl_i8x16_op();
                let vlut = self.next_reg("hw_tbl_lut");
                let vidx = self.next_reg("hw_tbl_idx");
                let vres = self.next_reg("hw_tbl_res");
                self.emit_line(format!("{vlut} = load <16 x i8>, ptr {lut_ptr}, align 1"));
                self.emit_line(format!("{vidx} = load <16 x i8>, ptr {idx_ptr}, align 1"));
                self.emit_line(format!(
                    "{vres} = call <16 x i8> @{op_fn}(<16 x i8> {vlut}, <16 x i8> {vidx})"
                ));
                self.emit_line(format!("store <16 x i8> {vres}, ptr {dst_ptr}, align 1"));
                Ok(Some(None))
            }

            // --- IEEE-754 f32 -> binary16 bits (ARM64 `fcvt h, s`, zero LUT) ---
            "hw_f32_to_f16" => {
                if args.len() != 1 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_f32_to_f16 expects 1 argument, got {}",
                        args.len()
                    )));
                }
                let f32_ty = ValType::Float(32);
                let Some(val_raw) = self.emit_expr(&args[0].value, Some(&f32_ty))? else {
                    return Ok(Some(None));
                };
                let val = self.coerce(val_raw, &f32_ty);
                let h = self.next_reg("hw_f16_h");
                let bits = self.next_reg("hw_f16_bits");
                self.emit_line(format!("{h} = fptrunc float {} to half", val.reg));
                self.emit_line(format!("{bits} = bitcast half {h} to i16"));
                Ok(Some(Some(IrVal {
                    reg: bits,
                    ty: ValType::UInt(16),
                })))
            }

            // --- ARM64 DotProd unsigned u8x16 -> u32x4 UDOT (with bit-identical portable fallback) ---
            "hw_udot_u8x16" => {
                if args.len() != 2 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_udot_u8x16 expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let Some((a_ptr, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_ptr, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &a_len,
                    16,
                    "hw_udot_u8x16 lhs slice length < 16",
                    line,
                );
                self.emit_min_len_guard(
                    &args[1].value,
                    &b_len,
                    16,
                    "hw_udot_u8x16 rhs slice length < 16",
                    line,
                );
                let op_fn = self.mod_emit.ensure_udot_u8x16_op();
                let va = self.next_reg("hw_udot_va");
                let vb = self.next_reg("hw_udot_vb");
                let vres = self.next_reg("hw_udot_v");
                let l0 = self.next_reg("hw_udot_l0");
                let l1 = self.next_reg("hw_udot_l1");
                let l2 = self.next_reg("hw_udot_l2");
                let l3 = self.next_reg("hw_udot_l3");
                let s01 = self.next_reg("hw_udot_01");
                let s23 = self.next_reg("hw_udot_23");
                let sum = self.next_reg("hw_udot_sum");
                self.emit_line(format!("{va} = load <16 x i8>, ptr {a_ptr}, align 1"));
                self.emit_line(format!("{vb} = load <16 x i8>, ptr {b_ptr}, align 1"));
                self.emit_line(format!(
                    "{vres} = call <4 x i32> @{op_fn}(<4 x i32> zeroinitializer, <16 x i8> {va}, <16 x i8> {vb})"
                ));
                self.emit_line(format!("{l0} = extractelement <4 x i32> {vres}, i32 0"));
                self.emit_line(format!("{l1} = extractelement <4 x i32> {vres}, i32 1"));
                self.emit_line(format!("{l2} = extractelement <4 x i32> {vres}, i32 2"));
                self.emit_line(format!("{l3} = extractelement <4 x i32> {vres}, i32 3"));
                self.emit_line(format!("{s01} = add i32 {l0}, {l1}"));
                self.emit_line(format!("{s23} = add i32 {l2}, {l3}"));
                self.emit_line(format!("{sum} = add i32 {s01}, {s23}"));
                Ok(Some(Some(IrVal {
                    reg: sum,
                    ty: ValType::UInt(32),
                })))
            }
            "hw_udot_u8x16_at" => {
                if args.len() != 4 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_udot_u8x16_at expects 4 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &a_len,
                    &args[1].value,
                    16,
                    "hw_udot_u8x16_at lhs offset out of bounds (negative)",
                    "hw_udot_u8x16_at lhs window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &b_len,
                    &args[3].value,
                    16,
                    "hw_udot_u8x16_at rhs offset out of bounds (negative)",
                    "hw_udot_u8x16_at rhs window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let a_ptr = self.next_reg("hw_udot_ap");
                let b_ptr = self.next_reg("hw_udot_bp");
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{a_ptr} = getelementptr {a_flags} i8, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{b_ptr} = getelementptr {b_flags} i8, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                let op_fn = self.mod_emit.ensure_udot_u8x16_op();
                let va = self.next_reg("hw_udot_va");
                let vb = self.next_reg("hw_udot_vb");
                let vres = self.next_reg("hw_udot_v");
                let l0 = self.next_reg("hw_udot_l0");
                let l1 = self.next_reg("hw_udot_l1");
                let l2 = self.next_reg("hw_udot_l2");
                let l3 = self.next_reg("hw_udot_l3");
                let s01 = self.next_reg("hw_udot_01");
                let s23 = self.next_reg("hw_udot_23");
                let sum = self.next_reg("hw_udot_sum");
                self.emit_line(format!("{va} = load <16 x i8>, ptr {a_ptr}, align 1"));
                self.emit_line(format!("{vb} = load <16 x i8>, ptr {b_ptr}, align 1"));
                self.emit_line(format!(
                    "{vres} = call <4 x i32> @{op_fn}(<4 x i32> zeroinitializer, <16 x i8> {va}, <16 x i8> {vb})"
                ));
                self.emit_line(format!("{l0} = extractelement <4 x i32> {vres}, i32 0"));
                self.emit_line(format!("{l1} = extractelement <4 x i32> {vres}, i32 1"));
                self.emit_line(format!("{l2} = extractelement <4 x i32> {vres}, i32 2"));
                self.emit_line(format!("{l3} = extractelement <4 x i32> {vres}, i32 3"));
                self.emit_line(format!("{s01} = add i32 {l0}, {l1}"));
                self.emit_line(format!("{s23} = add i32 {l2}, {l3}"));
                self.emit_line(format!("{sum} = add i32 {s01}, {s23}"));
                Ok(Some(Some(IrVal {
                    reg: sum,
                    ty: ValType::UInt(32),
                })))
            }

            // --- ARM64 DotProd signed i8x16 -> i32x4 SDOT (with bit-identical portable fallback) ---
            // --- Carryless 64x64->128 multiply (ARM64 +aes pmull64 + portable XOR-loop fallback) ---
            "hw_pmull64" => {
                if args.len() != 3 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_pmull64 expects 3 arguments, got {}",
                        args.len()
                    )));
                }
                let Some((dst_ptr, dst_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(64), true)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &dst_len,
                    2,
                    "hw_pmull64 dst slice length < 2",
                    line,
                );
                let u64_ty = ValType::UInt(64);
                let Some(a_raw) = self.emit_expr(&args[1].value, Some(&u64_ty))? else {
                    return Ok(Some(None));
                };
                let Some(b_raw) = self.emit_expr(&args[2].value, Some(&u64_ty))? else {
                    return Ok(Some(None));
                };
                let a = self.coerce(a_raw, &u64_ty);
                let b = self.coerce(b_raw, &u64_ty);
                let op_fn = self.mod_emit.ensure_pmull64_op();
                let prod = self.next_reg("hw_pmull_p");
                let lo = self.next_reg("hw_pmull_lo");
                let hi_w = self.next_reg("hw_pmull_hiw");
                let hi = self.next_reg("hw_pmull_hi");
                let dst_hi = self.next_reg("hw_pmull_dhi");
                if self.mod_emit.is_arm64() {
                    let vec = self.next_reg("hw_pmull_v");
                    self.emit_line(format!(
                        "{vec} = call <16 x i8> @{op_fn}(i64 {}, i64 {})",
                        a.reg, b.reg
                    ));
                    self.emit_line(format!("{prod} = bitcast <16 x i8> {vec} to i128"));
                } else {
                    self.emit_line(format!(
                        "{prod} = call i128 @{op_fn}(i64 {}, i64 {})",
                        a.reg, b.reg
                    ));
                }
                self.emit_line(format!("{lo} = trunc i128 {prod} to i64"));
                self.emit_line(format!("{hi_w} = lshr i128 {prod}, 64"));
                self.emit_line(format!("{hi} = trunc i128 {hi_w} to i64"));
                self.emit_line(format!("store i64 {lo}, ptr {dst_ptr}, align 8"));
                self.emit_line(format!("{dst_hi} = getelementptr inbounds i64, ptr {dst_ptr}, i64 1"));
                self.emit_line(format!("store i64 {hi}, ptr {dst_hi}, align 8"));
                Ok(Some(None))
            }

            "hw_aes_enc_round" => {
                if args.len() != 2 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_aes_enc_round expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let Some((st_ptr, st_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(8), true)?
                else {
                    return Ok(Some(None));
                };
                let Some((rk_ptr, rk_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &st_len,
                    16,
                    "hw_aes_enc_round state slice length < 16",
                    line,
                );
                self.emit_min_len_guard(
                    &args[1].value,
                    &rk_len,
                    16,
                    "hw_aes_enc_round round_key slice length < 16",
                    line,
                );
                let vst = self.next_reg("hw_aes_st");
                let vrk = self.next_reg("hw_aes_rk");
                let vout = self.next_reg("hw_aes_out");
                self.emit_line(format!("{vst} = load <16 x i8>, ptr {st_ptr}, align 1"));
                self.emit_line(format!("{vrk} = load <16 x i8>, ptr {rk_ptr}, align 1"));
                if self.mod_emit.is_arm64() {
                    self.mod_emit.uses_arm64_aes = true;
                    self.mod_emit.declare_extern_raw(
                        "llvm.aarch64.crypto.aese",
                        "declare <16 x i8> @llvm.aarch64.crypto.aese(<16 x i8>, <16 x i8>)"
                            .to_string(),
                    );
                    self.mod_emit.declare_extern_raw(
                        "llvm.aarch64.crypto.aesmc",
                        "declare <16 x i8> @llvm.aarch64.crypto.aesmc(<16 x i8>)".to_string(),
                    );
                    let aese = self.next_reg("hw_aes_e");
                    let mc = self.next_reg("hw_aes_mc");
                    self.emit_line(format!(
                        "{aese} = call <16 x i8> @llvm.aarch64.crypto.aese(<16 x i8> {vst}, <16 x i8> zeroinitializer)"
                    ));
                    self.emit_line(format!(
                        "{mc} = call <16 x i8> @llvm.aarch64.crypto.aesmc(<16 x i8> {aese})"
                    ));
                    self.emit_line(format!("{vout} = xor <16 x i8> {mc}, {vrk}"));
                } else {
                    let sw_fn = self.mod_emit.ensure_aes_enc_round_sw();
                    self.emit_line(format!(
                        "{vout} = call <16 x i8> @{sw_fn}(<16 x i8> {vst}, <16 x i8> {vrk})"
                    ));
                }
                self.emit_line(format!("store <16 x i8> {vout}, ptr {st_ptr}, align 1"));
                Ok(Some(None))
            }

            "hw_aes_dec_round" => {
                if args.len() != 2 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_aes_dec_round expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let Some((st_ptr, st_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(8), true)?
                else {
                    return Ok(Some(None));
                };
                let Some((rk_ptr, rk_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &st_len,
                    16,
                    "hw_aes_dec_round state slice length < 16",
                    line,
                );
                self.emit_min_len_guard(
                    &args[1].value,
                    &rk_len,
                    16,
                    "hw_aes_dec_round inv_round_key slice length < 16",
                    line,
                );
                let vst = self.next_reg("hw_aes_st");
                let vrk = self.next_reg("hw_aes_irk");
                let vout = self.next_reg("hw_aes_out");
                self.emit_line(format!("{vst} = load <16 x i8>, ptr {st_ptr}, align 1"));
                self.emit_line(format!("{vrk} = load <16 x i8>, ptr {rk_ptr}, align 1"));
                if self.mod_emit.is_arm64() {
                    self.mod_emit.uses_arm64_aes = true;
                    self.mod_emit.declare_extern_raw(
                        "llvm.aarch64.crypto.aesd",
                        "declare <16 x i8> @llvm.aarch64.crypto.aesd(<16 x i8>, <16 x i8>)"
                            .to_string(),
                    );
                    self.mod_emit.declare_extern_raw(
                        "llvm.aarch64.crypto.aesimc",
                        "declare <16 x i8> @llvm.aarch64.crypto.aesimc(<16 x i8>)".to_string(),
                    );
                    let aesd = self.next_reg("hw_aes_d");
                    let imc = self.next_reg("hw_aes_imc");
                    self.emit_line(format!(
                        "{aesd} = call <16 x i8> @llvm.aarch64.crypto.aesd(<16 x i8> {vst}, <16 x i8> zeroinitializer)"
                    ));
                    self.emit_line(format!(
                        "{imc} = call <16 x i8> @llvm.aarch64.crypto.aesimc(<16 x i8> {aesd})"
                    ));
                    self.emit_line(format!("{vout} = xor <16 x i8> {imc}, {vrk}"));
                } else {
                    let sw_fn = self.mod_emit.ensure_aes_dec_round_sw();
                    self.emit_line(format!(
                        "{vout} = call <16 x i8> @{sw_fn}(<16 x i8> {vst}, <16 x i8> {vrk})"
                    ));
                }
                self.emit_line(format!("store <16 x i8> {vout}, ptr {st_ptr}, align 1"));
                Ok(Some(None))
            }

            "hw_movemask_u8x16" => {
                if args.len() != 3 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_movemask_u8x16 expects 3 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let u8_ty = ValType::UInt(8);
                let Some((buf_base, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &buf_len,
                    &args[1].value,
                    16,
                    "hw_movemask_u8x16 offset out of bounds (negative)",
                    "hw_movemask_u8x16 window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some(tgt_raw) = self.emit_expr(&args[2].value, Some(&u8_ty))? else {
                    return Ok(Some(None));
                };
                let tgt = self.coerce(tgt_raw, &u8_ty);
                let ptr = self.next_reg("hw_mm_p");
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{ptr} = getelementptr {gep_flags} i8, ptr {buf_base}, {uty} {}",
                    off_u.reg
                ));
                let vchunk = self.next_reg("hw_mm_v");
                let vins = self.next_reg("hw_mm_ins");
                let vsplat = self.next_reg("hw_mm_splat");
                let vcmp = self.next_reg("hw_mm_cmp");
                self.emit_line(format!("{vchunk} = load <16 x i8>, ptr {ptr}, align 1"));
                self.emit_line(format!(
                    "{vins} = insertelement <16 x i8> poison, i8 {}, i32 0",
                    tgt.reg
                ));
                self.emit_line(format!(
                    "{vsplat} = shufflevector <16 x i8> {vins}, <16 x i8> poison, <16 x i32> zeroinitializer"
                ));
                self.emit_line(format!("{vcmp} = icmp eq <16 x i8> {vchunk}, {vsplat}"));
                let mask = self.next_reg("hw_mm_mask");
                if self.mod_emit.is_arm64() {
                    // Explicit ARM64 NEON lowering: cmeq -> and [1,2,4,8,16,32,64,128]x2 -> addv.8b lo/hi -> u16.
                    self.mod_emit.declare_extern_raw(
                        "llvm.vector.reduce.add.v8i8",
                        "declare i8 @llvm.vector.reduce.add.v8i8(<8 x i8>)".to_string(),
                    );
                    let vmask = self.next_reg("hw_mm_sext");
                    let vbits = self.next_reg("hw_mm_bits");
                    let vlo = self.next_reg("hw_mm_lo8");
                    let vhi = self.next_reg("hw_mm_hi8");
                    let slo = self.next_reg("hw_mm_slo");
                    let shi = self.next_reg("hw_mm_shi");
                    let lo16 = self.next_reg("hw_mm_lo16");
                    let hi16 = self.next_reg("hw_mm_hi16");
                    let hish = self.next_reg("hw_mm_hish");
                    self.emit_line(format!("{vmask} = sext <16 x i1> {vcmp} to <16 x i8>"));
                    self.emit_line(format!(
                        "{vbits} = and <16 x i8> {vmask}, <i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128, i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128>"
                    ));
                    self.emit_line(format!(
                        "{vlo} = shufflevector <16 x i8> {vbits}, <16 x i8> poison, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>"
                    ));
                    self.emit_line(format!(
                        "{vhi} = shufflevector <16 x i8> {vbits}, <16 x i8> poison, <8 x i32> <i32 8, i32 9, i32 10, i32 11, i32 12, i32 13, i32 14, i32 15>"
                    ));
                    self.emit_line(format!("{slo} = call i8 @llvm.vector.reduce.add.v8i8(<8 x i8> {vlo})"));
                    self.emit_line(format!("{shi} = call i8 @llvm.vector.reduce.add.v8i8(<8 x i8> {vhi})"));
                    self.emit_line(format!("{lo16} = zext i8 {slo} to i16"));
                    self.emit_line(format!("{hi16} = zext i8 {shi} to i16"));
                    self.emit_line(format!("{hish} = shl i16 {hi16}, 8"));
                    self.emit_line(format!("{mask} = or i16 {lo16}, {hish}"));
                } else {
                    // On little-endian x86_64/wasm32, bitcast <16 x i1> -> i16 lowers to pcmpeqb+pmovmskb.
                    self.emit_line(format!("{mask} = bitcast <16 x i1> {vcmp} to i16"));
                }
                Ok(Some(Some(IrVal {
                    reg: mask,
                    ty: ValType::UInt(16),
                })))
            }

            "hw_movemask_lt_u8x16" => {
                if args.len() != 3 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_movemask_lt_u8x16 expects 3 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let u8_ty = ValType::UInt(8);
                let Some((buf_base, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &buf_len,
                    &args[1].value,
                    16,
                    "hw_movemask_lt_u8x16 offset out of bounds (negative)",
                    "hw_movemask_lt_u8x16 window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some(bnd_raw) = self.emit_expr(&args[2].value, Some(&u8_ty))? else {
                    return Ok(Some(None));
                };
                let bnd = self.coerce(bnd_raw, &u8_ty);
                let ptr = self.next_reg("hw_mmlt_p");
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{ptr} = getelementptr {gep_flags} i8, ptr {buf_base}, {uty} {}",
                    off_u.reg
                ));
                let vchunk = self.next_reg("hw_mmlt_v");
                let vins = self.next_reg("hw_mmlt_ins");
                let vsplat = self.next_reg("hw_mmlt_splat");
                let vcmp = self.next_reg("hw_mmlt_cmp");
                self.emit_line(format!("{vchunk} = load <16 x i8>, ptr {ptr}, align 1"));
                self.emit_line(format!(
                    "{vins} = insertelement <16 x i8> poison, i8 {}, i32 0",
                    bnd.reg
                ));
                self.emit_line(format!(
                    "{vsplat} = shufflevector <16 x i8> {vins}, <16 x i8> poison, <16 x i32> zeroinitializer"
                ));
                self.emit_line(format!("{vcmp} = icmp ult <16 x i8> {vchunk}, {vsplat}"));
                let mask = self.next_reg("hw_mmlt_mask");
                if self.mod_emit.is_arm64() {
                    self.mod_emit.declare_extern_raw(
                        "llvm.vector.reduce.add.v8i8",
                        "declare i8 @llvm.vector.reduce.add.v8i8(<8 x i8>)".to_string(),
                    );
                    let vmask = self.next_reg("hw_mmlt_sext");
                    let vbits = self.next_reg("hw_mmlt_bits");
                    let vlo = self.next_reg("hw_mmlt_lo8");
                    let vhi = self.next_reg("hw_mmlt_hi8");
                    let slo = self.next_reg("hw_mmlt_slo");
                    let shi = self.next_reg("hw_mmlt_shi");
                    let lo16 = self.next_reg("hw_mmlt_lo16");
                    let hi16 = self.next_reg("hw_mmlt_hi16");
                    let hish = self.next_reg("hw_mmlt_hish");
                    self.emit_line(format!("{vmask} = sext <16 x i1> {vcmp} to <16 x i8>"));
                    self.emit_line(format!(
                        "{vbits} = and <16 x i8> {vmask}, <i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128, i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128>"
                    ));
                    self.emit_line(format!(
                        "{vlo} = shufflevector <16 x i8> {vbits}, <16 x i8> poison, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>"
                    ));
                    self.emit_line(format!(
                        "{vhi} = shufflevector <16 x i8> {vbits}, <16 x i8> poison, <8 x i32> <i32 8, i32 9, i32 10, i32 11, i32 12, i32 13, i32 14, i32 15>"
                    ));
                    self.emit_line(format!("{slo} = call i8 @llvm.vector.reduce.add.v8i8(<8 x i8> {vlo})"));
                    self.emit_line(format!("{shi} = call i8 @llvm.vector.reduce.add.v8i8(<8 x i8> {vhi})"));
                    self.emit_line(format!("{lo16} = zext i8 {slo} to i16"));
                    self.emit_line(format!("{hi16} = zext i8 {shi} to i16"));
                    self.emit_line(format!("{hish} = shl i16 {hi16}, 8"));
                    self.emit_line(format!("{mask} = or i16 {lo16}, {hish}"));
                } else {
                    self.emit_line(format!("{mask} = bitcast <16 x i1> {vcmp} to i16"));
                }
                Ok(Some(Some(IrVal {
                    reg: mask,
                    ty: ValType::UInt(16),
                })))
            }

            "hw_sad_u8x16_at" => {
                if args.len() != 4 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_sad_u8x16_at expects 4 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let u8_ty = ValType::UInt(8);
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &a_len,
                    &args[1].value,
                    16,
                    "hw_sad_u8x16_at lhs offset out of bounds (negative)",
                    "hw_sad_u8x16_at lhs window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &b_len,
                    &args[3].value,
                    16,
                    "hw_sad_u8x16_at rhs offset out of bounds (negative)",
                    "hw_sad_u8x16_at rhs window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let a_ptr = self.next_reg("hw_sad_ap");
                let b_ptr = self.next_reg("hw_sad_bp");
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{a_ptr} = getelementptr {a_flags} i8, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{b_ptr} = getelementptr {b_flags} i8, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                let va = self.next_reg("hw_sad_va");
                let vb = self.next_reg("hw_sad_vb");
                let vabd = self.next_reg("hw_sad_abd");
                self.emit_line(format!("{va} = load <16 x i8>, ptr {a_ptr}, align 1"));
                self.emit_line(format!("{vb} = load <16 x i8>, ptr {b_ptr}, align 1"));
                if self.mod_emit.is_arm64() {
                    self.mod_emit.declare_extern_raw(
                        "llvm.aarch64.neon.uabd.v16i8",
                        "declare <16 x i8> @llvm.aarch64.neon.uabd.v16i8(<16 x i8>, <16 x i8>)"
                            .to_string(),
                    );
                    self.emit_line(format!(
                        "{vabd} = call <16 x i8> @llvm.aarch64.neon.uabd.v16i8(<16 x i8> {va}, <16 x i8> {vb})"
                    ));
                } else {
                    let vgt = self.next_reg("hw_sad_gt");
                    let vhi = self.next_reg("hw_sad_hi");
                    let vlo = self.next_reg("hw_sad_lo");
                    self.emit_line(format!("{vgt} = icmp ugt <16 x i8> {va}, {vb}"));
                    self.emit_line(format!("{vhi} = select <16 x i1> {vgt}, <16 x i8> {va}, <16 x i8> {vb}"));
                    self.emit_line(format!("{vlo} = select <16 x i1> {vgt}, <16 x i8> {vb}, <16 x i8> {va}"));
                    self.emit_line(format!("{vabd} = sub <16 x i8> {vhi}, {vlo}"));
                }
                self.mod_emit.declare_extern_raw(
                    "llvm.vector.reduce.add.v16i32",
                    "declare i32 @llvm.vector.reduce.add.v16i32(<16 x i32>)".to_string(),
                );
                let vw = self.next_reg("hw_sad_w");
                let sum = self.next_reg("hw_sad_sum");
                self.emit_line(format!("{vw} = zext <16 x i8> {vabd} to <16 x i32>"));
                self.emit_line(format!("{sum} = call i32 @llvm.vector.reduce.add.v16i32(<16 x i32> {vw})"));
                Ok(Some(Some(IrVal {
                    reg: sum,
                    ty: ValType::UInt(32),
                })))
            }

            "hw_sdot_i8x16" => {
                if args.len() != 2 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_sdot_i8x16 expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let Some((a_ptr, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::Int(8), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_ptr, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::Int(8), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &a_len,
                    16,
                    "hw_sdot_i8x16 lhs slice length < 16",
                    line,
                );
                self.emit_min_len_guard(
                    &args[1].value,
                    &b_len,
                    16,
                    "hw_sdot_i8x16 rhs slice length < 16",
                    line,
                );
                let op_fn = self.mod_emit.ensure_sdot_i8x16_op();
                let va = self.next_reg("hw_sdot_va");
                let vb = self.next_reg("hw_sdot_vb");
                let vres = self.next_reg("hw_sdot_v");
                let l0 = self.next_reg("hw_sdot_l0");
                let l1 = self.next_reg("hw_sdot_l1");
                let l2 = self.next_reg("hw_sdot_l2");
                let l3 = self.next_reg("hw_sdot_l3");
                let s01 = self.next_reg("hw_sdot_01");
                let s23 = self.next_reg("hw_sdot_23");
                let sum = self.next_reg("hw_sdot_sum");
                self.emit_line(format!("{va} = load <16 x i8>, ptr {a_ptr}, align 1"));
                self.emit_line(format!("{vb} = load <16 x i8>, ptr {b_ptr}, align 1"));
                self.emit_line(format!(
                    "{vres} = call <4 x i32> @{op_fn}(<4 x i32> zeroinitializer, <16 x i8> {va}, <16 x i8> {vb})"
                ));
                self.emit_line(format!("{l0} = extractelement <4 x i32> {vres}, i32 0"));
                self.emit_line(format!("{l1} = extractelement <4 x i32> {vres}, i32 1"));
                self.emit_line(format!("{l2} = extractelement <4 x i32> {vres}, i32 2"));
                self.emit_line(format!("{l3} = extractelement <4 x i32> {vres}, i32 3"));
                self.emit_line(format!("{s01} = add i32 {l0}, {l1}"));
                self.emit_line(format!("{s23} = add i32 {l2}, {l3}"));
                self.emit_line(format!("{sum} = add i32 {s01}, {s23}"));
                Ok(Some(Some(IrVal {
                    reg: sum,
                    ty: ValType::Int(32),
                })))
            }
            "hw_sdot_i8x16_at" => {
                if args.len() != 4 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_sdot_i8x16_at expects 4 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::Int(8), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &a_len,
                    &args[1].value,
                    16,
                    "hw_sdot_i8x16_at lhs offset out of bounds (negative)",
                    "hw_sdot_i8x16_at lhs window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &ValType::Int(8), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &b_len,
                    &args[3].value,
                    16,
                    "hw_sdot_i8x16_at rhs offset out of bounds (negative)",
                    "hw_sdot_i8x16_at rhs window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let a_ptr = self.next_reg("hw_sdot_ap");
                let b_ptr = self.next_reg("hw_sdot_bp");
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{a_ptr} = getelementptr {a_flags} i8, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{b_ptr} = getelementptr {b_flags} i8, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                let op_fn = self.mod_emit.ensure_sdot_i8x16_op();
                let va = self.next_reg("hw_sdot_va");
                let vb = self.next_reg("hw_sdot_vb");
                let vres = self.next_reg("hw_sdot_v");
                let l0 = self.next_reg("hw_sdot_l0");
                let l1 = self.next_reg("hw_sdot_l1");
                let l2 = self.next_reg("hw_sdot_l2");
                let l3 = self.next_reg("hw_sdot_l3");
                let s01 = self.next_reg("hw_sdot_01");
                let s23 = self.next_reg("hw_sdot_23");
                let sum = self.next_reg("hw_sdot_sum");
                self.emit_line(format!("{va} = load <16 x i8>, ptr {a_ptr}, align 1"));
                self.emit_line(format!("{vb} = load <16 x i8>, ptr {b_ptr}, align 1"));
                self.emit_line(format!(
                    "{vres} = call <4 x i32> @{op_fn}(<4 x i32> zeroinitializer, <16 x i8> {va}, <16 x i8> {vb})"
                ));
                self.emit_line(format!("{l0} = extractelement <4 x i32> {vres}, i32 0"));
                self.emit_line(format!("{l1} = extractelement <4 x i32> {vres}, i32 1"));
                self.emit_line(format!("{l2} = extractelement <4 x i32> {vres}, i32 2"));
                self.emit_line(format!("{l3} = extractelement <4 x i32> {vres}, i32 3"));
                self.emit_line(format!("{s01} = add i32 {l0}, {l1}"));
                self.emit_line(format!("{s23} = add i32 {l2}, {l3}"));
                self.emit_line(format!("{sum} = add i32 {s01}, {s23}"));
                Ok(Some(Some(IrVal {
                    reg: sum,
                    ty: ValType::Int(32),
                })))
            }

            // --- Exact IEEE-754 fused multiply-add (ARM64 `fmadd` / `fmla`, single rounding) ---
            "hw_fma_f64" | "hw_fma_f32" => {
                if args.len() != 3 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 3 arguments, got {}",
                        args.len()
                    )));
                }
                let is_f32 = name == "hw_fma_f32";
                let flt_ty = if is_f32 {
                    ValType::Float(32)
                } else {
                    ValType::Float(64)
                };
                let (ir_ty, intr) = if is_f32 {
                    ("float", "llvm.fma.f32")
                } else {
                    ("double", "llvm.fma.f64")
                };
                let Some(a_raw) = self.emit_expr(&args[0].value, Some(&flt_ty))? else {
                    return Ok(Some(None));
                };
                let Some(b_raw) = self.emit_expr(&args[1].value, Some(&flt_ty))? else {
                    return Ok(Some(None));
                };
                let Some(c_raw) = self.emit_expr(&args[2].value, Some(&flt_ty))? else {
                    return Ok(Some(None));
                };
                let a = self.coerce(a_raw, &flt_ty);
                let b = self.coerce(b_raw, &flt_ty);
                let c = self.coerce(c_raw, &flt_ty);
                self.mod_emit.declare_extern_raw(
                    intr,
                    format!("declare {ir_ty} @{intr}({ir_ty}, {ir_ty}, {ir_ty})"),
                );
                let out = self.next_reg("hw_fma");
                self.emit_line(format!(
                    "{out} = call {ir_ty} @{intr}({ir_ty} {}, {ir_ty} {}, {ir_ty} {})",
                    a.reg, b.reg, c.reg
                ));
                Ok(Some(Some(IrVal {
                    reg: out,
                    ty: flt_ty,
                })))
            }

            // --- NEON 8-wide widening signed i16x8 -> i32x8 multiply-add (`smull` / `smlal`) ---
            "hw_madd_i16x8" => {
                if args.len() != 3 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_madd_i16x8 expects 3 arguments, got {}",
                        args.len()
                    )));
                }
                let Some((dst_ptr, dst_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::Int(32), true)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_ptr, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[1].value, &ValType::Int(16), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_ptr, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &ValType::Int(16), false)?
                else {
                    return Ok(Some(None));
                };
                self.emit_min_len_guard(
                    &args[0].value,
                    &dst_len,
                    8,
                    "hw_madd_i16x8 dst slice length < 8",
                    line,
                );
                self.emit_min_len_guard(
                    &args[1].value,
                    &a_len,
                    8,
                    "hw_madd_i16x8 lhs slice length < 8",
                    line,
                );
                self.emit_min_len_guard(
                    &args[2].value,
                    &b_len,
                    8,
                    "hw_madd_i16x8 rhs slice length < 8",
                    line,
                );
                let va = self.next_reg("hw_madd16_va");
                let vb = self.next_reg("hw_madd16_vb");
                let vacc = self.next_reg("hw_madd16_acc");
                let wa = self.next_reg("hw_madd16_wa");
                let wb = self.next_reg("hw_madd16_wb");
                let prod = self.next_reg("hw_madd16_prod");
                let res = self.next_reg("hw_madd16_res");
                self.emit_line(format!("{va} = load <8 x i16>, ptr {a_ptr}, align 2"));
                self.emit_line(format!("{vb} = load <8 x i16>, ptr {b_ptr}, align 2"));
                self.emit_line(format!("{vacc} = load <8 x i32>, ptr {dst_ptr}, align 4"));
                self.emit_line(format!("{wa} = sext <8 x i16> {va} to <8 x i32>"));
                self.emit_line(format!("{wb} = sext <8 x i16> {vb} to <8 x i32>"));
                self.emit_line(format!("{prod} = mul <8 x i32> {wa}, {wb}"));
                self.emit_line(format!("{res} = add <8 x i32> {vacc}, {prod}"));
                self.emit_line(format!("store <8 x i32> {res}, ptr {dst_ptr}, align 4"));
                Ok(Some(None))
            }

            // --- SIMD 16-byte bit population count (`hw_popcnt_u8x16_at(buf, off) -> u32`) ---
            // Max sum = 16 * 8 = 128 (zero overflow in u32).
            "hw_popcnt_u8x16_at" => {
                if args.len() != 2 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_popcnt_u8x16_at expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let u8_ty = ValType::UInt(8);
                let Some((buf_base, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &buf_len,
                    &args[1].value,
                    16,
                    "hw_popcnt_u8x16_at offset out of bounds (negative)",
                    "hw_popcnt_u8x16_at window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let ptr = self.next_reg("hw_pop16_p");
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{ptr} = getelementptr {gep_flags} i8, ptr {buf_base}, {uty} {}",
                    off_u.reg
                ));
                self.mod_emit.declare_extern_raw(
                    "llvm.ctpop.v16i8",
                    "declare <16 x i8> @llvm.ctpop.v16i8(<16 x i8>)".to_string(),
                );
                self.mod_emit.declare_extern_raw(
                    "llvm.vector.reduce.add.v16i32",
                    "declare i32 @llvm.vector.reduce.add.v16i32(<16 x i32>)".to_string(),
                );
                let v = self.next_reg("hw_pop16_v");
                let c = self.next_reg("hw_pop16_c");
                let w = self.next_reg("hw_pop16_w");
                let sum = self.next_reg("hw_pop16_sum");
                self.emit_line(format!("{v} = load <16 x i8>, ptr {ptr}, align 1"));
                self.emit_line(format!("{c} = call <16 x i8> @llvm.ctpop.v16i8(<16 x i8> {v})"));
                self.emit_line(format!("{w} = zext <16 x i8> {c} to <16 x i32>"));
                self.emit_line(format!("{sum} = call i32 @llvm.vector.reduce.add.v16i32(<16 x i32> {w})"));
                Ok(Some(Some(IrVal {
                    reg: sum,
                    ty: ValType::UInt(32),
                })))
            }

            // --- SIMD 16-byte Hamming distance (`hw_hamming_u8x16_at(a, a_off, b, b_off) -> u32`) ---
            // popcount(a ^ b) across 16 bytes; max sum = 16 * 8 = 128 (zero overflow in u32).
            "hw_hamming_u8x16_at" => {
                if args.len() != 4 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_hamming_u8x16_at expects 4 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let u8_ty = ValType::UInt(8);
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &a_len,
                    &args[1].value,
                    16,
                    "hw_hamming_u8x16_at lhs offset out of bounds (negative)",
                    "hw_hamming_u8x16_at lhs window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &b_len,
                    &args[3].value,
                    16,
                    "hw_hamming_u8x16_at rhs offset out of bounds (negative)",
                    "hw_hamming_u8x16_at rhs window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let a_ptr = self.next_reg("hw_ham16_ap");
                let b_ptr = self.next_reg("hw_ham16_bp");
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{a_ptr} = getelementptr {a_flags} i8, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{b_ptr} = getelementptr {b_flags} i8, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                self.mod_emit.declare_extern_raw(
                    "llvm.ctpop.v16i8",
                    "declare <16 x i8> @llvm.ctpop.v16i8(<16 x i8>)".to_string(),
                );
                self.mod_emit.declare_extern_raw(
                    "llvm.vector.reduce.add.v16i32",
                    "declare i32 @llvm.vector.reduce.add.v16i32(<16 x i32>)".to_string(),
                );
                let va = self.next_reg("hw_ham16_va");
                let vb = self.next_reg("hw_ham16_vb");
                let vx = self.next_reg("hw_ham16_x");
                let vc = self.next_reg("hw_ham16_c");
                let vw = self.next_reg("hw_ham16_w");
                let sum = self.next_reg("hw_ham16_sum");
                self.emit_line(format!("{va} = load <16 x i8>, ptr {a_ptr}, align 1"));
                self.emit_line(format!("{vb} = load <16 x i8>, ptr {b_ptr}, align 1"));
                self.emit_line(format!("{vx} = xor <16 x i8> {va}, {vb}"));
                self.emit_line(format!("{vc} = call <16 x i8> @llvm.ctpop.v16i8(<16 x i8> {vx})"));
                self.emit_line(format!("{vw} = zext <16 x i8> {vc} to <16 x i32>"));
                self.emit_line(format!("{sum} = call i32 @llvm.vector.reduce.add.v16i32(<16 x i32> {vw})"));
                Ok(Some(Some(IrVal {
                    reg: sum,
                    ty: ValType::UInt(32),
                })))
            }

            // --- Safe 16-bit unaligned byte loads (`load_le16`/`load_be16`) ---
            "load_le16" | "load_be16" => {
                if args.len() != 2 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let is_be = name == "load_be16";
                let Some((buf_ptr, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(8), false)?
                else {
                    return Ok(Some(None));
                };
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &buf_len,
                    &args[1].value,
                    2,
                    "load_16 offset out of bounds (negative)",
                    "load_16 window out of bounds (requires 2 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let ep = self.next_reg("hw_ld16_ep");
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{ep} = getelementptr {gep_flags} i8, ptr {buf_ptr}, {uty} {}",
                    off_u.reg
                ));
                let raw = self.next_reg("hw_ld16");
                self.emit_line(format!("{raw} = load i16, ptr {ep}, align 1"));
                let out_reg = if is_be {
                    self.mod_emit.declare_extern_raw(
                        "llvm.bswap.i16",
                        "declare i16 @llvm.bswap.i16(i16)".to_string(),
                    );
                    let sw = self.next_reg("hw_ld16_be");
                    self.emit_line(format!("{sw} = call i16 @llvm.bswap.i16(i16 {raw})"));
                    sw
                } else {
                    raw
                };
                Ok(Some(Some(IrVal {
                    reg: out_reg,
                    ty: ValType::UInt(16),
                })))
            }

            // --- Safe 16-bit and 64-bit unaligned byte stores (`store_{le,be}{16,64}`) ---
            "store_le16" | "store_be16" | "store_le64" | "store_be64" => {
                if args.len() != 3 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 3 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let is_64 = name.ends_with("64");
                let is_be = name.contains("_be");
                let width_bytes: u64 = if is_64 { 8 } else { 2 };
                let bits: u16 = if is_64 { 64 } else { 16 };
                let ir_ty = if is_64 { "i64" } else { "i16" };
                let val_ty = ValType::UInt(bits);
                let Some((buf_ptr, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &ValType::UInt(8), true)?
                else {
                    return Ok(Some(None));
                };
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &buf_len,
                    &args[1].value,
                    width_bytes,
                    "store_bytes offset out of bounds (negative)",
                    if is_64 {
                        "store_64 window out of bounds (requires 8 bytes)"
                    } else {
                        "store_16 window out of bounds (requires 2 bytes)"
                    },
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some(val_raw) = self.emit_expr(&args[2].value, Some(&val_ty))? else {
                    return Ok(Some(None));
                };
                let val = self.coerce(val_raw, &val_ty);
                let ep = self.next_reg(if is_64 { "hw_st64_ep" } else { "hw_st16_ep" });
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{ep} = getelementptr {gep_flags} i8, ptr {buf_ptr}, {uty} {}",
                    off_u.reg
                ));
                let store_reg = if is_be {
                    let intr = if is_64 { "llvm.bswap.i64" } else { "llvm.bswap.i16" };
                    self.mod_emit.declare_extern_raw(
                        intr,
                        format!("declare {ir_ty} @{intr}({ir_ty})"),
                    );
                    let sw = self.next_reg(if is_64 { "hw_st64_be" } else { "hw_st16_be" });
                    self.emit_line(format!("{sw} = call {ir_ty} @{intr}({ir_ty} {})", val.reg));
                    sw
                } else {
                    val.reg
                };
                self.emit_line(format!("store {ir_ty} {store_reg}, ptr {ep}, align 1"));
                Ok(Some(None))
            }

            // --- SIMD 4-lane f32 dot product (`hw_vdot_f32x4_at(a, a_off, b, b_off) -> f32`) ---
            "hw_vdot_f32x4_at" => {
                if args.len() != 4 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_vdot_f32x4_at expects 4 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let f32_ty = ValType::Float(32);
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &f32_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &a_len,
                    &args[1].value,
                    4,
                    "hw_vdot_f32x4_at lhs offset out of bounds (negative)",
                    "hw_vdot_f32x4_at lhs window out of bounds (requires 4 f32 elements)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &f32_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &b_len,
                    &args[3].value,
                    4,
                    "hw_vdot_f32x4_at rhs offset out of bounds (negative)",
                    "hw_vdot_f32x4_at rhs window out of bounds (requires 4 f32 elements)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let a_ptr = self.next_reg("hw_vd4_ap");
                let b_ptr = self.next_reg("hw_vd4_bp");
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{a_ptr} = getelementptr {a_flags} float, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{b_ptr} = getelementptr {b_flags} float, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                self.mod_emit.declare_extern_raw(
                    "llvm.vector.reduce.fadd.v4f32",
                    "declare float @llvm.vector.reduce.fadd.v4f32(float, <4 x float>)".to_string(),
                );
                let va = self.next_reg("hw_vd4_va");
                let vb = self.next_reg("hw_vd4_vb");
                let vp = self.next_reg("hw_vd4_p");
                let sum = self.next_reg("hw_vd4_sum");
                self.emit_line(format!("{va} = load <4 x float>, ptr {a_ptr}, align 1"));
                self.emit_line(format!("{vb} = load <4 x float>, ptr {b_ptr}, align 1"));
                self.emit_line(format!("{vp} = fmul <4 x float> {va}, {vb}"));
                self.emit_line(format!(
                    "{sum} = call float @llvm.vector.reduce.fadd.v4f32(float -0.0, <4 x float> {vp})"
                ));
                Ok(Some(Some(IrVal {
                    reg: sum,
                    ty: f32_ty,
                })))
            }

            // --- SIMD 16-byte first-match byte search (`hw_find_byte_u8x16_at(buf, off, needle) -> u32`) ---
            // Returns lane index 0..15 of first byte equal to needle, or 16 if absent.
            "hw_find_byte_u8x16_at" => {
                if args.len() != 3 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_find_byte_u8x16_at expects 3 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let u8_ty = ValType::UInt(8);
                let Some((buf_base, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &buf_len,
                    &args[1].value,
                    16,
                    "hw_find_byte_u8x16_at offset out of bounds (negative)",
                    "hw_find_byte_u8x16_at window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some(ndl_raw) = self.emit_expr(&args[2].value, Some(&u8_ty))? else {
                    return Ok(Some(None));
                };
                let ndl = self.coerce(ndl_raw, &u8_ty);
                let ptr = self.next_reg("hw_fb16_p");
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{ptr} = getelementptr {gep_flags} i8, ptr {buf_base}, {uty} {}",
                    off_u.reg
                ));
                let vchunk = self.next_reg("hw_fb16_v");
                let vins = self.next_reg("hw_fb16_ins");
                let vsplat = self.next_reg("hw_fb16_splat");
                let vcmp = self.next_reg("hw_fb16_cmp");
                self.emit_line(format!("{vchunk} = load <16 x i8>, ptr {ptr}, align 1"));
                self.emit_line(format!(
                    "{vins} = insertelement <16 x i8> poison, i8 {}, i32 0",
                    ndl.reg
                ));
                self.emit_line(format!(
                    "{vsplat} = shufflevector <16 x i8> {vins}, <16 x i8> poison, <16 x i32> zeroinitializer"
                ));
                self.emit_line(format!("{vcmp} = icmp eq <16 x i8> {vchunk}, {vsplat}"));
                let mask = self.next_reg("hw_fb16_mask");
                if self.mod_emit.is_arm64() {
                    self.mod_emit.declare_extern_raw(
                        "llvm.vector.reduce.add.v8i8",
                        "declare i8 @llvm.vector.reduce.add.v8i8(<8 x i8>)".to_string(),
                    );
                    let vsx = self.next_reg("hw_fb16_sext");
                    let vb = self.next_reg("hw_fb16_bits");
                    let vlo = self.next_reg("hw_fb16_lo8");
                    let vhi = self.next_reg("hw_fb16_hi8");
                    let slo = self.next_reg("hw_fb16_slo");
                    let shi = self.next_reg("hw_fb16_shi");
                    let lo16 = self.next_reg("hw_fb16_lo16");
                    let hi16 = self.next_reg("hw_fb16_hi16");
                    let hish = self.next_reg("hw_fb16_hish");
                    self.emit_line(format!("{vsx} = sext <16 x i1> {vcmp} to <16 x i8>"));
                    self.emit_line(format!(
                        "{vb} = and <16 x i8> {vsx}, <i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128, i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128>"
                    ));
                    self.emit_line(format!(
                        "{vlo} = shufflevector <16 x i8> {vb}, <16 x i8> poison, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>"
                    ));
                    self.emit_line(format!(
                        "{vhi} = shufflevector <16 x i8> {vb}, <16 x i8> poison, <8 x i32> <i32 8, i32 9, i32 10, i32 11, i32 12, i32 13, i32 14, i32 15>"
                    ));
                    self.emit_line(format!("{slo} = call i8 @llvm.vector.reduce.add.v8i8(<8 x i8> {vlo})"));
                    self.emit_line(format!("{shi} = call i8 @llvm.vector.reduce.add.v8i8(<8 x i8> {vhi})"));
                    self.emit_line(format!("{lo16} = zext i8 {slo} to i16"));
                    self.emit_line(format!("{hi16} = zext i8 {shi} to i16"));
                    self.emit_line(format!("{hish} = shl i16 {hi16}, 8"));
                    self.emit_line(format!("{mask} = or i16 {lo16}, {hish}"));
                } else {
                    self.emit_line(format!("{mask} = bitcast <16 x i1> {vcmp} to i16"));
                }
                self.mod_emit.declare_extern_raw(
                    "llvm.cttz.i16",
                    "declare i16 @llvm.cttz.i16(i16, i1 immarg)".to_string(),
                );
                let tz = self.next_reg("hw_fb16_tz");
                let is0 = self.next_reg("hw_fb16_is0");
                let pos = self.next_reg("hw_fb16_pos");
                let out = self.next_reg("hw_fb16_out");
                self.emit_line(format!("{tz} = call i16 @llvm.cttz.i16(i16 {mask}, i1 false)"));
                self.emit_line(format!("{is0} = icmp eq i16 {mask}, 0"));
                self.emit_line(format!("{pos} = select i1 {is0}, i16 16, i16 {tz}"));
                self.emit_line(format!("{out} = zext i16 {pos} to i32"));
                Ok(Some(Some(IrVal {
                    reg: out,
                    ty: ValType::UInt(32),
                })))
            }

            // --- SIMD 16-byte equality (`hw_memeq_u8x16_at(a, a_off, b, b_off) -> bool`) ---
            "hw_memeq_u8x16_at" => {
                if args.len() != 4 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_memeq_u8x16_at expects 4 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let u8_ty = ValType::UInt(8);
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &a_len,
                    &args[1].value,
                    16,
                    "hw_memeq_u8x16_at a_off out of bounds (negative)",
                    "hw_memeq_u8x16_at a window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &b_len,
                    &args[3].value,
                    16,
                    "hw_memeq_u8x16_at b_off out of bounds (negative)",
                    "hw_memeq_u8x16_at b window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let pa = self.next_reg("hw_meq16_pa");
                let pb = self.next_reg("hw_meq16_pb");
                let a_gep_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_gep_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{pa} = getelementptr {a_gep_flags} i8, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{pb} = getelementptr {b_gep_flags} i8, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                let va = self.next_reg("hw_meq16_va");
                let vb = self.next_reg("hw_meq16_vb");
                let vx = self.next_reg("hw_meq16_vx");
                let r = self.next_reg("hw_meq16_or");
                let eq = self.next_reg("hw_meq16_eq");
                self.mod_emit.declare_extern_raw(
                    "llvm.vector.reduce.or.v16i8",
                    "declare i8 @llvm.vector.reduce.or.v16i8(<16 x i8>)".to_string(),
                );
                self.emit_line(format!("{va} = load <16 x i8>, ptr {pa}, align 1"));
                self.emit_line(format!("{vb} = load <16 x i8>, ptr {pb}, align 1"));
                self.emit_line(format!("{vx} = xor <16 x i8> {va}, {vb}"));
                self.emit_line(format!(
                    "{r} = call i8 @llvm.vector.reduce.or.v16i8(<16 x i8> {vx})"
                ));
                self.emit_line(format!("{eq} = icmp eq i8 {r}, 0"));
                Ok(Some(Some(IrVal {
                    reg: eq,
                    ty: ValType::Bool,
                })))
            }

            // --- SIMD 16-byte unsigned min/max (`hw_min_u8x16_at` / `hw_max_u8x16_at`) ---
            "hw_min_u8x16_at" | "hw_max_u8x16_at" => {
                if args.len() != 2 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let is_min = name == "hw_min_u8x16_at";
                let uty = self.usize_ir();
                let u8_ty = ValType::UInt(8);
                let Some((buf_base, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let (neg_msg, oob_msg) = if is_min {
                    (
                        "hw_min_u8x16_at offset out of bounds (negative)",
                        "hw_min_u8x16_at window out of bounds (requires 16 bytes)",
                    )
                } else {
                    (
                        "hw_max_u8x16_at offset out of bounds (negative)",
                        "hw_max_u8x16_at window out of bounds (requires 16 bytes)",
                    )
                };
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &buf_len,
                    &args[1].value,
                    16,
                    neg_msg,
                    oob_msg,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let ptr = self.next_reg(if is_min { "hw_min16_p" } else { "hw_max16_p" });
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{ptr} = getelementptr {gep_flags} i8, ptr {buf_base}, {uty} {}",
                    off_u.reg
                ));
                let v = self.next_reg(if is_min { "hw_min16_v" } else { "hw_max16_v" });
                let out = self.next_reg(if is_min { "hw_min16_out" } else { "hw_max16_out" });
                let (sym, decl) = if is_min {
                    (
                        "llvm.vector.reduce.umin.v16i8",
                        "declare i8 @llvm.vector.reduce.umin.v16i8(<16 x i8>)",
                    )
                } else {
                    (
                        "llvm.vector.reduce.umax.v16i8",
                        "declare i8 @llvm.vector.reduce.umax.v16i8(<16 x i8>)",
                    )
                };
                self.mod_emit.declare_extern_raw(sym, decl.to_string());
                self.emit_line(format!("{v} = load <16 x i8>, ptr {ptr}, align 1"));
                self.emit_line(format!("{out} = call i8 @{sym}(<16 x i8> {v})"));
                Ok(Some(Some(IrVal {
                    reg: out,
                    ty: ValType::UInt(8),
                })))
            }

            // --- SIMD min/max reductions (`hw_{min,max}_f32x4_at`, `hw_{min,max}_f64x2_at`, `hw_{min,max}_i32x4_at`, `hw_{min,max}_u32x4_at`, `hw_{min,max}_u16x8_at`, `hw_{min,max}_i16x8_at`, `hw_{min,max}_i64x2_at`, `hw_{min,max}_u64x2_at`) ---
            "hw_min_f32x4_at"
            | "hw_max_f32x4_at"
            | "hw_min_f64x2_at"
            | "hw_max_f64x2_at"
            | "hw_min_i32x4_at"
            | "hw_max_i32x4_at"
            | "hw_min_u32x4_at"
            | "hw_max_u32x4_at"
            | "hw_min_u16x8_at"
            | "hw_max_u16x8_at"
            | "hw_min_i16x8_at"
            | "hw_max_i16x8_at"
            | "hw_min_i64x2_at"
            | "hw_max_i64x2_at"
            | "hw_min_u64x2_at"
            | "hw_max_u64x2_at" => {
                if args.len() != 2 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let (elem_ty, win_elems, gep_ty, vec_ty, ret_ty, sym, decl, pfx, unit_desc) =
                    match name {
                        "hw_min_f32x4_at" => (
                            ValType::Float(32),
                            4u64,
                            "float",
                            "<4 x float>",
                            "float",
                            "llvm.vector.reduce.fmin.v4f32",
                            "declare float @llvm.vector.reduce.fmin.v4f32(<4 x float>)",
                            "hw_fmin4",
                            "4 f32 elements",
                        ),
                        "hw_max_f32x4_at" => (
                            ValType::Float(32),
                            4u64,
                            "float",
                            "<4 x float>",
                            "float",
                            "llvm.vector.reduce.fmax.v4f32",
                            "declare float @llvm.vector.reduce.fmax.v4f32(<4 x float>)",
                            "hw_fmax4",
                            "4 f32 elements",
                        ),
                        "hw_min_f64x2_at" => (
                            ValType::Float(64),
                            2u64,
                            "double",
                            "<2 x double>",
                            "double",
                            "llvm.vector.reduce.fmin.v2f64",
                            "declare double @llvm.vector.reduce.fmin.v2f64(<2 x double>)",
                            "hw_fmin2",
                            "2 f64 elements",
                        ),
                        "hw_max_f64x2_at" => (
                            ValType::Float(64),
                            2u64,
                            "double",
                            "<2 x double>",
                            "double",
                            "llvm.vector.reduce.fmax.v2f64",
                            "declare double @llvm.vector.reduce.fmax.v2f64(<2 x double>)",
                            "hw_fmax2",
                            "2 f64 elements",
                        ),
                        "hw_min_i32x4_at" => (
                            ValType::Int(32),
                            4u64,
                            "i32",
                            "<4 x i32>",
                            "i32",
                            "llvm.vector.reduce.smin.v4i32",
                            "declare i32 @llvm.vector.reduce.smin.v4i32(<4 x i32>)",
                            "hw_smin4",
                            "4 i32 elements",
                        ),
                        "hw_max_i32x4_at" => (
                            ValType::Int(32),
                            4u64,
                            "i32",
                            "<4 x i32>",
                            "i32",
                            "llvm.vector.reduce.smax.v4i32",
                            "declare i32 @llvm.vector.reduce.smax.v4i32(<4 x i32>)",
                            "hw_smax4",
                            "4 i32 elements",
                        ),
                        "hw_min_u32x4_at" => (
                            ValType::UInt(32),
                            4u64,
                            "i32",
                            "<4 x i32>",
                            "i32",
                            "llvm.vector.reduce.umin.v4i32",
                            "declare i32 @llvm.vector.reduce.umin.v4i32(<4 x i32>)",
                            "hw_umin4",
                            "4 u32 elements",
                        ),
                        "hw_max_u32x4_at" => (
                            ValType::UInt(32),
                            4u64,
                            "i32",
                            "<4 x i32>",
                            "i32",
                            "llvm.vector.reduce.umax.v4i32",
                            "declare i32 @llvm.vector.reduce.umax.v4i32(<4 x i32>)",
                            "hw_umax4",
                            "4 u32 elements",
                        ),
                        "hw_min_u16x8_at" => (
                            ValType::UInt(16),
                            8u64,
                            "i16",
                            "<8 x i16>",
                            "i16",
                            "llvm.vector.reduce.umin.v8i16",
                            "declare i16 @llvm.vector.reduce.umin.v8i16(<8 x i16>)",
                            "hw_umin8",
                            "8 u16 elements",
                        ),
                        "hw_max_u16x8_at" => (
                            ValType::UInt(16),
                            8u64,
                            "i16",
                            "<8 x i16>",
                            "i16",
                            "llvm.vector.reduce.umax.v8i16",
                            "declare i16 @llvm.vector.reduce.umax.v8i16(<8 x i16>)",
                            "hw_umax8",
                            "8 u16 elements",
                        ),
                        "hw_min_i16x8_at" => (
                            ValType::Int(16),
                            8u64,
                            "i16",
                            "<8 x i16>",
                            "i16",
                            "llvm.vector.reduce.smin.v8i16",
                            "declare i16 @llvm.vector.reduce.smin.v8i16(<8 x i16>)",
                            "hw_smin8",
                            "8 i16 elements",
                        ),
                        "hw_max_i16x8_at" => (
                            ValType::Int(16),
                            8u64,
                            "i16",
                            "<8 x i16>",
                            "i16",
                            "llvm.vector.reduce.smax.v8i16",
                            "declare i16 @llvm.vector.reduce.smax.v8i16(<8 x i16>)",
                            "hw_smax8",
                            "8 i16 elements",
                        ),
                        "hw_min_i64x2_at" => (
                            ValType::Int(64),
                            2u64,
                            "i64",
                            "<2 x i64>",
                            "i64",
                            "llvm.vector.reduce.smin.v2i64",
                            "declare i64 @llvm.vector.reduce.smin.v2i64(<2 x i64>)",
                            "hw_smin2",
                            "2 i64 elements",
                        ),
                        "hw_max_i64x2_at" => (
                            ValType::Int(64),
                            2u64,
                            "i64",
                            "<2 x i64>",
                            "i64",
                            "llvm.vector.reduce.smax.v2i64",
                            "declare i64 @llvm.vector.reduce.smax.v2i64(<2 x i64>)",
                            "hw_smax2",
                            "2 i64 elements",
                        ),
                        "hw_min_u64x2_at" => (
                            ValType::UInt(64),
                            2u64,
                            "i64",
                            "<2 x i64>",
                            "i64",
                            "llvm.vector.reduce.umin.v2i64",
                            "declare i64 @llvm.vector.reduce.umin.v2i64(<2 x i64>)",
                            "hw_umin2",
                            "2 u64 elements",
                        ),
                        _ => (
                            ValType::UInt(64),
                            2u64,
                            "i64",
                            "<2 x i64>",
                            "i64",
                            "llvm.vector.reduce.umax.v2i64",
                            "declare i64 @llvm.vector.reduce.umax.v2i64(<2 x i64>)",
                            "hw_umax2",
                            "2 u64 elements",
                        ),
                    };
                let uty = self.usize_ir();
                let Some((buf_base, buf_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let neg_msg = format!("{name} offset out of bounds (negative)");
                let oob_msg = format!("{name} window out of bounds (requires {unit_desc})");
                let Some((off_u, wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &buf_len,
                    &args[1].value,
                    win_elems,
                    &neg_msg,
                    &oob_msg,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let ptr = self.next_reg(&format!("{pfx}_p"));
                let gep_flags = if wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{ptr} = getelementptr {gep_flags} {gep_ty}, ptr {buf_base}, {uty} {}",
                    off_u.reg
                ));
                let v = self.next_reg(&format!("{pfx}_v"));
                let out = self.next_reg(&format!("{pfx}_out"));
                self.mod_emit.declare_extern_raw(sym, decl.to_string());
                self.emit_line(format!("{v} = load {vec_ty}, ptr {ptr}, align 1"));
                self.emit_line(format!("{out} = call {ret_ty} @{sym}({vec_ty} {v})"));
                Ok(Some(Some(IrVal {
                    reg: out,
                    ty: elem_ty,
                })))
            }

            // --- SIMD 16-byte unsigned saturating add (`hw_uadd_sat_u8x16_at(dst, dst_off, a, a_off, b, b_off) -> ()`) ---
            "hw_uadd_sat_u8x16_at" => {
                if args.len() != 6 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_uadd_sat_u8x16_at expects 6 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let u8_ty = ValType::UInt(8);
                let Some((d_base, d_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &u8_ty, true)?
                else {
                    return Ok(Some(None));
                };
                let Some((d_off_u, d_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &d_len,
                    &args[1].value,
                    16,
                    "hw_uadd_sat_u8x16_at dst_off out of bounds (negative)",
                    "hw_uadd_sat_u8x16_at dst window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &a_len,
                    &args[3].value,
                    16,
                    "hw_uadd_sat_u8x16_at a_off out of bounds (negative)",
                    "hw_uadd_sat_u8x16_at a window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[4].value, &u8_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[4].value,
                    &b_len,
                    &args[5].value,
                    16,
                    "hw_uadd_sat_u8x16_at b_off out of bounds (negative)",
                    "hw_uadd_sat_u8x16_at b window out of bounds (requires 16 bytes)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let pd = self.next_reg("hw_uas16_pd");
                let pa = self.next_reg("hw_uas16_pa");
                let pb = self.next_reg("hw_uas16_pb");
                let d_flags = if d_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{pd} = getelementptr {d_flags} i8, ptr {d_base}, {uty} {}",
                    d_off_u.reg
                ));
                self.emit_line(format!(
                    "{pa} = getelementptr {a_flags} i8, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{pb} = getelementptr {b_flags} i8, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                self.mod_emit.declare_extern_raw(
                    "llvm.uadd.sat.v16i8",
                    "declare <16 x i8> @llvm.uadd.sat.v16i8(<16 x i8>, <16 x i8>)".to_string(),
                );
                let va = self.next_reg("hw_uas16_va");
                let vb = self.next_reg("hw_uas16_vb");
                let vs = self.next_reg("hw_uas16_vs");
                self.emit_line(format!("{va} = load <16 x i8>, ptr {pa}, align 1"));
                self.emit_line(format!("{vb} = load <16 x i8>, ptr {pb}, align 1"));
                self.emit_line(format!(
                    "{vs} = call <16 x i8> @llvm.uadd.sat.v16i8(<16 x i8> {va}, <16 x i8> {vb})"
                ));
                self.emit_line(format!("store <16 x i8> {vs}, ptr {pd}, align 1"));
                Ok(Some(None))
            }

            // --- SIMD 16-byte saturating sub/add (`hw_usub_sat_u8x16_at` / `hw_sadd_sat_i8x16_at`) ---
            "hw_usub_sat_u8x16_at" | "hw_sadd_sat_i8x16_at" => {
                if args.len() != 6 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 6 arguments, got {}",
                        args.len()
                    )));
                }
                let is_usub = name == "hw_usub_sat_u8x16_at";
                let uty = self.usize_ir();
                let elem_ty = if is_usub { ValType::UInt(8) } else { ValType::Int(8) };
                let Some((d_base, d_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &elem_ty, true)?
                else {
                    return Ok(Some(None));
                };
                let Some((d_off_u, d_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &d_len,
                    &args[1].value,
                    16,
                    if is_usub {
                        "hw_usub_sat_u8x16_at dst_off out of bounds (negative)"
                    } else {
                        "hw_sadd_sat_i8x16_at dst_off out of bounds (negative)"
                    },
                    if is_usub {
                        "hw_usub_sat_u8x16_at dst window out of bounds (requires 16 bytes)"
                    } else {
                        "hw_sadd_sat_i8x16_at dst window out of bounds (requires 16 bytes)"
                    },
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &a_len,
                    &args[3].value,
                    16,
                    if is_usub {
                        "hw_usub_sat_u8x16_at a_off out of bounds (negative)"
                    } else {
                        "hw_sadd_sat_i8x16_at a_off out of bounds (negative)"
                    },
                    if is_usub {
                        "hw_usub_sat_u8x16_at a window out of bounds (requires 16 bytes)"
                    } else {
                        "hw_sadd_sat_i8x16_at a window out of bounds (requires 16 bytes)"
                    },
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[4].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[4].value,
                    &b_len,
                    &args[5].value,
                    16,
                    if is_usub {
                        "hw_usub_sat_u8x16_at b_off out of bounds (negative)"
                    } else {
                        "hw_sadd_sat_i8x16_at b_off out of bounds (negative)"
                    },
                    if is_usub {
                        "hw_usub_sat_u8x16_at b window out of bounds (requires 16 bytes)"
                    } else {
                        "hw_sadd_sat_i8x16_at b window out of bounds (requires 16 bytes)"
                    },
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let pd = self.next_reg(if is_usub { "hw_uss16_pd" } else { "hw_sas16_pd" });
                let pa = self.next_reg(if is_usub { "hw_uss16_pa" } else { "hw_sas16_pa" });
                let pb = self.next_reg(if is_usub { "hw_uss16_pb" } else { "hw_sas16_pb" });
                let d_flags = if d_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{pd} = getelementptr {d_flags} i8, ptr {d_base}, {uty} {}",
                    d_off_u.reg
                ));
                self.emit_line(format!(
                    "{pa} = getelementptr {a_flags} i8, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{pb} = getelementptr {b_flags} i8, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                let (sym, decl) = if is_usub {
                    (
                        "llvm.usub.sat.v16i8",
                        "declare <16 x i8> @llvm.usub.sat.v16i8(<16 x i8>, <16 x i8>)",
                    )
                } else {
                    (
                        "llvm.sadd.sat.v16i8",
                        "declare <16 x i8> @llvm.sadd.sat.v16i8(<16 x i8>, <16 x i8>)",
                    )
                };
                self.mod_emit.declare_extern_raw(sym, decl.to_string());
                let va = self.next_reg(if is_usub { "hw_uss16_va" } else { "hw_sas16_va" });
                let vb = self.next_reg(if is_usub { "hw_uss16_vb" } else { "hw_sas16_vb" });
                let vs = self.next_reg(if is_usub { "hw_uss16_vs" } else { "hw_sas16_vs" });
                self.emit_line(format!("{va} = load <16 x i8>, ptr {pa}, align 1"));
                self.emit_line(format!("{vb} = load <16 x i8>, ptr {pb}, align 1"));
                self.emit_line(format!(
                    "{vs} = call <16 x i8> @{sym}(<16 x i8> {va}, <16 x i8> {vb})"
                ));
                self.emit_line(format!("store <16 x i8> {vs}, ptr {pd}, align 1"));
                Ok(Some(None))
            }

            // --- SIMD 2-lane f64 dot product (`hw_vdot_f64x2_at(a, a_off, b, b_off) -> f64`) ---
            "hw_vdot_f64x2_at" => {
                if args.len() != 4 {
                    return Err(CodegenError::Unsupported(format!(
                        "hw_vdot_f64x2_at expects 4 arguments, got {}",
                        args.len()
                    )));
                }
                let uty = self.usize_ir();
                let f64_ty = ValType::Float(64);
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &f64_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &a_len,
                    &args[1].value,
                    2,
                    "hw_vdot_f64x2_at lhs offset out of bounds (negative)",
                    "hw_vdot_f64x2_at lhs window out of bounds (requires 2 f64 elements)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &f64_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &b_len,
                    &args[3].value,
                    2,
                    "hw_vdot_f64x2_at rhs offset out of bounds (negative)",
                    "hw_vdot_f64x2_at rhs window out of bounds (requires 2 f64 elements)",
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let a_ptr = self.next_reg("hw_vd2_ap");
                let b_ptr = self.next_reg("hw_vd2_bp");
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{a_ptr} = getelementptr {a_flags} double, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{b_ptr} = getelementptr {b_flags} double, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                self.mod_emit.declare_extern_raw(
                    "llvm.vector.reduce.fadd.v2f64",
                    "declare double @llvm.vector.reduce.fadd.v2f64(double, <2 x double>)".to_string(),
                );
                let va = self.next_reg("hw_vd2_va");
                let vb = self.next_reg("hw_vd2_vb");
                let vp = self.next_reg("hw_vd2_p");
                let sum = self.next_reg("hw_vd2_sum");
                self.emit_line(format!("{va} = load <2 x double>, ptr {a_ptr}, align 1"));
                self.emit_line(format!("{vb} = load <2 x double>, ptr {b_ptr}, align 1"));
                self.emit_line(format!("{vp} = fmul <2 x double> {va}, {vb}"));
                self.emit_line(format!(
                    "{sum} = call double @llvm.vector.reduce.fadd.v2f64(double -0.0, <2 x double> {vp})"
                ));
                Ok(Some(Some(IrVal {
                    reg: sum,
                    ty: f64_ty,
                })))
            }

            // --- SIMD 128-bit saturating add/sub (`hw_ssub_sat_i8x16_at`, `hw_{uadd,usub}_sat_u16x8_at`, `hw_{sadd,ssub}_sat_i16x8_at`) ---
            "hw_ssub_sat_i8x16_at"
            | "hw_uadd_sat_u16x8_at"
            | "hw_usub_sat_u16x8_at"
            | "hw_sadd_sat_i16x8_at"
            | "hw_ssub_sat_i16x8_at" => {
                if args.len() != 6 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 6 arguments, got {}",
                        args.len()
                    )));
                }
                let (elem_ty, win_elems, gep_ty, vec_ty, sym, decl, pfx, unit_desc) = match name {
                    "hw_ssub_sat_i8x16_at" => (
                        ValType::Int(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "llvm.ssub.sat.v16i8",
                        "declare <16 x i8> @llvm.ssub.sat.v16i8(<16 x i8>, <16 x i8>)",
                        "hw_sss16",
                        "16 bytes",
                    ),
                    "hw_uadd_sat_u16x8_at" => (
                        ValType::UInt(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "llvm.uadd.sat.v8i16",
                        "declare <8 x i16> @llvm.uadd.sat.v8i16(<8 x i16>, <8 x i16>)",
                        "hw_ua16x8",
                        "8 u16 elements",
                    ),
                    "hw_usub_sat_u16x8_at" => (
                        ValType::UInt(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "llvm.usub.sat.v8i16",
                        "declare <8 x i16> @llvm.usub.sat.v8i16(<8 x i16>, <8 x i16>)",
                        "hw_us16x8",
                        "8 u16 elements",
                    ),
                    "hw_sadd_sat_i16x8_at" => (
                        ValType::Int(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "llvm.sadd.sat.v8i16",
                        "declare <8 x i16> @llvm.sadd.sat.v8i16(<8 x i16>, <8 x i16>)",
                        "hw_sa16x8",
                        "8 i16 elements",
                    ),
                    _ => (
                        ValType::Int(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "llvm.ssub.sat.v8i16",
                        "declare <8 x i16> @llvm.ssub.sat.v8i16(<8 x i16>, <8 x i16>)",
                        "hw_ss16x8",
                        "8 i16 elements",
                    ),
                };
                let uty = self.usize_ir();
                let Some((d_base, d_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &elem_ty, true)?
                else {
                    return Ok(Some(None));
                };
                let d_neg = format!("{name} dst_off out of bounds (negative)");
                let d_oob = format!("{name} dst window out of bounds (requires {unit_desc})");
                let Some((d_off_u, d_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &d_len,
                    &args[1].value,
                    win_elems,
                    &d_neg,
                    &d_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let a_neg = format!("{name} a_off out of bounds (negative)");
                let a_oob = format!("{name} a window out of bounds (requires {unit_desc})");
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &a_len,
                    &args[3].value,
                    win_elems,
                    &a_neg,
                    &a_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[4].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let b_neg = format!("{name} b_off out of bounds (negative)");
                let b_oob = format!("{name} b window out of bounds (requires {unit_desc})");
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[4].value,
                    &b_len,
                    &args[5].value,
                    win_elems,
                    &b_neg,
                    &b_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let pd = self.next_reg(&format!("{pfx}_pd"));
                let pa = self.next_reg(&format!("{pfx}_pa"));
                let pb = self.next_reg(&format!("{pfx}_pb"));
                let d_flags = if d_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{pd} = getelementptr {d_flags} {gep_ty}, ptr {d_base}, {uty} {}",
                    d_off_u.reg
                ));
                self.emit_line(format!(
                    "{pa} = getelementptr {a_flags} {gep_ty}, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{pb} = getelementptr {b_flags} {gep_ty}, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                self.mod_emit.declare_extern_raw(sym, decl.to_string());
                let va = self.next_reg(&format!("{pfx}_va"));
                let vb = self.next_reg(&format!("{pfx}_vb"));
                let vs = self.next_reg(&format!("{pfx}_vs"));
                self.emit_line(format!("{va} = load {vec_ty}, ptr {pa}, align 1"));
                self.emit_line(format!("{vb} = load {vec_ty}, ptr {pb}, align 1"));
                self.emit_line(format!(
                    "{vs} = call {vec_ty} @{sym}({vec_ty} {va}, {vec_ty} {vb})"
                ));
                self.emit_line(format!("store {vec_ty} {vs}, ptr {pd}, align 1"));
                Ok(Some(None))
            }

            // --- SIMD 128-bit elementwise binary ops (`hw_{add,sub,mul}_f32x4_at`, `hw_{add,sub,mul}_f64x2_at`, `hw_{and,or,xor,add,sub}_u8x16_at`, `hw_{add,sub}_u16x8_at`, `hw_{xor,add,sub,and,or}_u64x2_at`, `hw_{add,sub,mul,and,or,xor}_i32x4_at`, `hw_{add,sub}_u32x4_at`) ---
            "hw_add_f32x4_at"
            | "hw_sub_f32x4_at"
            | "hw_mul_f32x4_at"
            | "hw_add_f64x2_at"
            | "hw_sub_f64x2_at"
            | "hw_mul_f64x2_at"
            | "hw_and_u8x16_at"
            | "hw_or_u8x16_at"
            | "hw_xor_u8x16_at"
            | "hw_and_i8x16_at"
            | "hw_or_i8x16_at"
            | "hw_xor_i8x16_at"
            | "hw_add_u8x16_at"
            | "hw_sub_u8x16_at"
            | "hw_add_u16x8_at"
            | "hw_sub_u16x8_at"
            | "hw_mul_u16x8_at"
            | "hw_and_u16x8_at"
            | "hw_or_u16x8_at"
            | "hw_xor_u16x8_at"
            | "hw_add_i16x8_at"
            | "hw_sub_i16x8_at"
            | "hw_mul_i16x8_at"
            | "hw_and_i16x8_at"
            | "hw_or_i16x8_at"
            | "hw_xor_i16x8_at"
            | "hw_xor_u64x2_at"
            | "hw_add_u64x2_at"
            | "hw_sub_u64x2_at"
            | "hw_add_i64x2_at"
            | "hw_sub_i64x2_at"
            | "hw_and_i64x2_at"
            | "hw_or_i64x2_at"
            | "hw_xor_i64x2_at"
            | "hw_and_u64x2_at"
            | "hw_or_u64x2_at"
            | "hw_add_i32x4_at"
            | "hw_sub_i32x4_at"
            | "hw_mul_i32x4_at"
            | "hw_and_i32x4_at"
            | "hw_or_i32x4_at"
            | "hw_xor_i32x4_at"
            | "hw_add_u32x4_at"
            | "hw_sub_u32x4_at"
            | "hw_mul_u32x4_at"
            | "hw_and_u32x4_at"
            | "hw_or_u32x4_at"
            | "hw_xor_u32x4_at" => {
                if args.len() != 6 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 6 arguments, got {}",
                        args.len()
                    )));
                }
                let (elem_ty, win_elems, gep_ty, vec_ty, op, pfx, unit_desc) = match name {
                    "hw_add_f32x4_at" => (
                        ValType::Float(32),
                        4u64,
                        "float",
                        "<4 x float>",
                        "fadd",
                        "hw_af4",
                        "4 f32 elements",
                    ),
                    "hw_sub_f32x4_at" => (
                        ValType::Float(32),
                        4u64,
                        "float",
                        "<4 x float>",
                        "fsub",
                        "hw_sf4",
                        "4 f32 elements",
                    ),
                    "hw_mul_f32x4_at" => (
                        ValType::Float(32),
                        4u64,
                        "float",
                        "<4 x float>",
                        "fmul",
                        "hw_mf4",
                        "4 f32 elements",
                    ),
                    "hw_add_f64x2_at" => (
                        ValType::Float(64),
                        2u64,
                        "double",
                        "<2 x double>",
                        "fadd",
                        "hw_ad2",
                        "2 f64 elements",
                    ),
                    "hw_sub_f64x2_at" => (
                        ValType::Float(64),
                        2u64,
                        "double",
                        "<2 x double>",
                        "fsub",
                        "hw_sd2",
                        "2 f64 elements",
                    ),
                    "hw_mul_f64x2_at" => (
                        ValType::Float(64),
                        2u64,
                        "double",
                        "<2 x double>",
                        "fmul",
                        "hw_md2",
                        "2 f64 elements",
                    ),
                    "hw_and_u8x16_at" => (
                        ValType::UInt(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "and",
                        "hw_and16",
                        "16 bytes",
                    ),
                    "hw_or_u8x16_at" => (
                        ValType::UInt(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "or",
                        "hw_or16",
                        "16 bytes",
                    ),
                    "hw_xor_u8x16_at" => (
                        ValType::UInt(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "xor",
                        "hw_xor16",
                        "16 bytes",
                    ),
                    "hw_and_i8x16_at" => (
                        ValType::Int(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "and",
                        "hw_andi8x16",
                        "16 i8 elements",
                    ),
                    "hw_or_i8x16_at" => (
                        ValType::Int(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "or",
                        "hw_ori8x16",
                        "16 i8 elements",
                    ),
                    "hw_xor_i8x16_at" => (
                        ValType::Int(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "xor",
                        "hw_xori8x16",
                        "16 i8 elements",
                    ),
                    "hw_add_u8x16_at" => (
                        ValType::UInt(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "add",
                        "hw_add16",
                        "16 bytes",
                    ),
                    "hw_sub_u8x16_at" => (
                        ValType::UInt(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "sub",
                        "hw_sub16",
                        "16 bytes",
                    ),
                    "hw_add_u16x8_at" => (
                        ValType::UInt(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "add",
                        "hw_add16x8",
                        "8 u16 elements",
                    ),
                    "hw_sub_u16x8_at" => (
                        ValType::UInt(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "sub",
                        "hw_sub16x8",
                        "8 u16 elements",
                    ),
                    "hw_mul_u16x8_at" => (
                        ValType::UInt(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "mul",
                        "hw_mul16x8",
                        "8 u16 elements",
                    ),
                    "hw_and_u16x8_at" => (
                        ValType::UInt(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "and",
                        "hw_and16x8",
                        "8 u16 elements",
                    ),
                    "hw_or_u16x8_at" => (
                        ValType::UInt(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "or",
                        "hw_or16x8",
                        "8 u16 elements",
                    ),
                    "hw_xor_u16x8_at" => (
                        ValType::UInt(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "xor",
                        "hw_xor16x8",
                        "8 u16 elements",
                    ),
                    "hw_add_i16x8_at" => (
                        ValType::Int(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "add",
                        "hw_addi16x8",
                        "8 i16 elements",
                    ),
                    "hw_sub_i16x8_at" => (
                        ValType::Int(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "sub",
                        "hw_subi16x8",
                        "8 i16 elements",
                    ),
                    "hw_mul_i16x8_at" => (
                        ValType::Int(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "mul",
                        "hw_muli16x8",
                        "8 i16 elements",
                    ),
                    "hw_and_i16x8_at" => (
                        ValType::Int(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "and",
                        "hw_andi16x8",
                        "8 i16 elements",
                    ),
                    "hw_or_i16x8_at" => (
                        ValType::Int(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "or",
                        "hw_ori16x8",
                        "8 i16 elements",
                    ),
                    "hw_xor_i16x8_at" => (
                        ValType::Int(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "xor",
                        "hw_xori16x8",
                        "8 i16 elements",
                    ),
                    "hw_xor_u64x2_at" => (
                        ValType::UInt(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "xor",
                        "hw_xor64x2",
                        "2 u64 elements",
                    ),
                    "hw_add_u64x2_at" => (
                        ValType::UInt(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "add",
                        "hw_add64x2",
                        "2 u64 elements",
                    ),
                    "hw_sub_u64x2_at" => (
                        ValType::UInt(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "sub",
                        "hw_sub64x2",
                        "2 u64 elements",
                    ),
                    "hw_add_i64x2_at" => (
                        ValType::Int(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "add",
                        "hw_addi64x2",
                        "2 i64 elements",
                    ),
                    "hw_sub_i64x2_at" => (
                        ValType::Int(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "sub",
                        "hw_subi64x2",
                        "2 i64 elements",
                    ),
                    "hw_and_i64x2_at" => (
                        ValType::Int(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "and",
                        "hw_andi64x2",
                        "2 i64 elements",
                    ),
                    "hw_or_i64x2_at" => (
                        ValType::Int(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "or",
                        "hw_ori64x2",
                        "2 i64 elements",
                    ),
                    "hw_xor_i64x2_at" => (
                        ValType::Int(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "xor",
                        "hw_xori64x2",
                        "2 i64 elements",
                    ),
                    "hw_and_u64x2_at" => (
                        ValType::UInt(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "and",
                        "hw_and64x2",
                        "2 u64 elements",
                    ),
                    "hw_or_u64x2_at" => (
                        ValType::UInt(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "or",
                        "hw_or64x2",
                        "2 u64 elements",
                    ),
                    "hw_add_i32x4_at" => (
                        ValType::Int(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "add",
                        "hw_add32x4",
                        "4 i32 elements",
                    ),
                    "hw_sub_i32x4_at" => (
                        ValType::Int(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "sub",
                        "hw_sub32x4",
                        "4 i32 elements",
                    ),
                    "hw_mul_i32x4_at" => (
                        ValType::Int(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "mul",
                        "hw_mul32x4",
                        "4 i32 elements",
                    ),
                    "hw_and_i32x4_at" => (
                        ValType::Int(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "and",
                        "hw_and32x4",
                        "4 i32 elements",
                    ),
                    "hw_or_i32x4_at" => (
                        ValType::Int(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "or",
                        "hw_or32x4",
                        "4 i32 elements",
                    ),
                    "hw_xor_i32x4_at" => (
                        ValType::Int(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "xor",
                        "hw_xor32x4",
                        "4 i32 elements",
                    ),
                    "hw_add_u32x4_at" => (
                        ValType::UInt(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "add",
                        "hw_addu32x4",
                        "4 u32 elements",
                    ),
                    "hw_sub_u32x4_at" => (
                        ValType::UInt(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "sub",
                        "hw_subu32x4",
                        "4 u32 elements",
                    ),
                    "hw_mul_u32x4_at" => (
                        ValType::UInt(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "mul",
                        "hw_mulu32x4",
                        "4 u32 elements",
                    ),
                    "hw_and_u32x4_at" => (
                        ValType::UInt(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "and",
                        "hw_andu32x4",
                        "4 u32 elements",
                    ),
                    "hw_or_u32x4_at" => (
                        ValType::UInt(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "or",
                        "hw_oru32x4",
                        "4 u32 elements",
                    ),
                    _ => (
                        ValType::UInt(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "xor",
                        "hw_xoru32x4",
                        "4 u32 elements",
                    ),
                };
                let uty = self.usize_ir();
                let Some((d_base, d_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &elem_ty, true)?
                else {
                    return Ok(Some(None));
                };
                let d_neg = format!("{name} dst_off out of bounds (negative)");
                let d_oob = format!("{name} dst window out of bounds (requires {unit_desc})");
                let Some((d_off_u, d_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &d_len,
                    &args[1].value,
                    win_elems,
                    &d_neg,
                    &d_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let a_neg = format!("{name} a_off out of bounds (negative)");
                let a_oob = format!("{name} a window out of bounds (requires {unit_desc})");
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &a_len,
                    &args[3].value,
                    win_elems,
                    &a_neg,
                    &a_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[4].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let b_neg = format!("{name} b_off out of bounds (negative)");
                let b_oob = format!("{name} b window out of bounds (requires {unit_desc})");
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[4].value,
                    &b_len,
                    &args[5].value,
                    win_elems,
                    &b_neg,
                    &b_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let pd = self.next_reg(&format!("{pfx}_pd"));
                let pa = self.next_reg(&format!("{pfx}_pa"));
                let pb = self.next_reg(&format!("{pfx}_pb"));
                let d_flags = if d_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{pd} = getelementptr {d_flags} {gep_ty}, ptr {d_base}, {uty} {}",
                    d_off_u.reg
                ));
                self.emit_line(format!(
                    "{pa} = getelementptr {a_flags} {gep_ty}, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{pb} = getelementptr {b_flags} {gep_ty}, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                let va = self.next_reg(&format!("{pfx}_va"));
                let vb = self.next_reg(&format!("{pfx}_vb"));
                let vs = self.next_reg(&format!("{pfx}_vs"));
                self.emit_line(format!("{va} = load {vec_ty}, ptr {pa}, align 1"));
                self.emit_line(format!("{vb} = load {vec_ty}, ptr {pb}, align 1"));
                self.emit_line(format!("{vs} = {op} {vec_ty} {va}, {vb}"));
                self.emit_line(format!("store {vec_ty} {vs}, ptr {pd}, align 1"));
                Ok(Some(None))
            }

            // --- SIMD 128-bit bitwise NOT (`hw_not_u8x16_at`, `hw_not_i8x16_at`, `hw_not_i32x4_at`, `hw_not_u16x8_at`, `hw_not_i16x8_at`, `hw_not_u32x4_at`, `hw_not_u64x2_at`, `hw_not_i64x2_at`) ---
            "hw_not_u8x16_at"
            | "hw_not_i8x16_at"
            | "hw_not_i32x4_at"
            | "hw_not_u16x8_at"
            | "hw_not_i16x8_at"
            | "hw_not_u32x4_at"
            | "hw_not_u64x2_at"
            | "hw_not_i64x2_at" => {
                if args.len() != 4 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 4 arguments, got {}",
                        args.len()
                    )));
                }
                let (elem_ty, win_elems, gep_ty, vec_ty, mask_lit, pfx, unit_desc) = match name {
                    "hw_not_u8x16_at" => (
                        ValType::UInt(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "<i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1>",
                        "hw_not16",
                        "16 bytes",
                    ),
                    "hw_not_u16x8_at" => (
                        ValType::UInt(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "<i16 -1, i16 -1, i16 -1, i16 -1, i16 -1, i16 -1, i16 -1, i16 -1>",
                        "hw_not16x8",
                        "8 u16 elements",
                    ),
                    "hw_not_i16x8_at" => (
                        ValType::Int(16),
                        8u64,
                        "i16",
                        "<8 x i16>",
                        "<i16 -1, i16 -1, i16 -1, i16 -1, i16 -1, i16 -1, i16 -1, i16 -1>",
                        "hw_noti16x8",
                        "8 i16 elements",
                    ),
                    "hw_not_u32x4_at" => (
                        ValType::UInt(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "<i32 -1, i32 -1, i32 -1, i32 -1>",
                        "hw_notu32x4",
                        "4 u32 elements",
                    ),
                    "hw_not_u64x2_at" => (
                        ValType::UInt(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "<i64 -1, i64 -1>",
                        "hw_notu64x2",
                        "2 u64 elements",
                    ),
                    "hw_not_i64x2_at" => (
                        ValType::Int(64),
                        2u64,
                        "i64",
                        "<2 x i64>",
                        "<i64 -1, i64 -1>",
                        "hw_noti64x2",
                        "2 i64 elements",
                    ),
                    "hw_not_i8x16_at" => (
                        ValType::Int(8),
                        16u64,
                        "i8",
                        "<16 x i8>",
                        "<i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1>",
                        "hw_noti8x16",
                        "16 i8 elements",
                    ),
                    _ => (
                        ValType::Int(32),
                        4u64,
                        "i32",
                        "<4 x i32>",
                        "<i32 -1, i32 -1, i32 -1, i32 -1>",
                        "hw_not32x4",
                        "4 i32 elements",
                    ),
                };
                let uty = self.usize_ir();
                let Some((d_base, d_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &elem_ty, true)?
                else {
                    return Ok(Some(None));
                };
                let d_neg = format!("{name} dst_off out of bounds (negative)");
                let d_oob = format!("{name} dst window out of bounds (requires {unit_desc})");
                let Some((d_off_u, d_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &d_len,
                    &args[1].value,
                    win_elems,
                    &d_neg,
                    &d_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((s_base, s_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let s_neg = format!("{name} src_off out of bounds (negative)");
                let s_oob = format!("{name} src window out of bounds (requires {unit_desc})");
                let Some((s_off_u, s_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &s_len,
                    &args[3].value,
                    win_elems,
                    &s_neg,
                    &s_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let pd = self.next_reg(&format!("{pfx}_pd"));
                let ps = self.next_reg(&format!("{pfx}_ps"));
                let d_flags = if d_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let s_flags = if s_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{pd} = getelementptr {d_flags} {gep_ty}, ptr {d_base}, {uty} {}",
                    d_off_u.reg
                ));
                self.emit_line(format!(
                    "{ps} = getelementptr {s_flags} {gep_ty}, ptr {s_base}, {uty} {}",
                    s_off_u.reg
                ));
                let vs = self.next_reg(&format!("{pfx}_v"));
                let vr = self.next_reg(&format!("{pfx}_r"));
                self.emit_line(format!("{vs} = load {vec_ty}, ptr {ps}, align 1"));
                self.emit_line(format!("{vr} = xor {vec_ty} {vs}, {mask_lit}"));
                self.emit_line(format!("store {vec_ty} {vr}, ptr {pd}, align 1"));
                Ok(Some(None))
            }

            // --- SIMD float fused multiply-add (`hw_fma_f32x4_at`, `hw_fma_f64x2_at`) ---
            "hw_fma_f32x4_at" | "hw_fma_f64x2_at" => {
                if args.len() != 8 {
                    return Err(CodegenError::Unsupported(format!(
                        "{name} expects 8 arguments, got {}",
                        args.len()
                    )));
                }
                let (elem_ty, win_elems, gep_ty, vec_ty, sym, decl, pfx, unit_desc) =
                    if name == "hw_fma_f32x4_at" {
                        (
                            ValType::Float(32),
                            4u64,
                            "float",
                            "<4 x float>",
                            "llvm.fma.v4f32",
                            "declare <4 x float> @llvm.fma.v4f32(<4 x float>, <4 x float>, <4 x float>)",
                            "hw_fma4",
                            "4 f32 elements",
                        )
                    } else {
                        (
                            ValType::Float(64),
                            2u64,
                            "double",
                            "<2 x double>",
                            "llvm.fma.v2f64",
                            "declare <2 x double> @llvm.fma.v2f64(<2 x double>, <2 x double>, <2 x double>)",
                            "hw_fma2",
                            "2 f64 elements",
                        )
                    };
                let uty = self.usize_ir();
                let Some((d_base, d_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[0].value, &elem_ty, true)?
                else {
                    return Ok(Some(None));
                };
                let d_neg = format!("{name} dst_off out of bounds (negative)");
                let d_oob = format!("{name} dst window out of bounds (requires {unit_desc})");
                let Some((d_off_u, d_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[0].value,
                    &d_len,
                    &args[1].value,
                    win_elems,
                    &d_neg,
                    &d_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((a_base, a_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[2].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let a_neg = format!("{name} a_off out of bounds (negative)");
                let a_oob = format!("{name} a window out of bounds (requires {unit_desc})");
                let Some((a_off_u, a_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[2].value,
                    &a_len,
                    &args[3].value,
                    win_elems,
                    &a_neg,
                    &a_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((b_base, b_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[4].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let b_neg = format!("{name} b_off out of bounds (negative)");
                let b_oob = format!("{name} b window out of bounds (requires {unit_desc})");
                let Some((b_off_u, b_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[4].value,
                    &b_len,
                    &args[5].value,
                    win_elems,
                    &b_neg,
                    &b_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let Some((c_base, c_len)) =
                    self.emit_typed_buf_ptr_len_arg(&args[6].value, &elem_ty, false)?
                else {
                    return Ok(Some(None));
                };
                let c_neg = format!("{name} c_off out of bounds (negative)");
                let c_oob = format!("{name} c window out of bounds (requires {unit_desc})");
                let Some((c_off_u, c_wuffs_ok)) = self.emit_window_offset_guard(
                    &args[6].value,
                    &c_len,
                    &args[7].value,
                    win_elems,
                    &c_neg,
                    &c_oob,
                    line,
                )?
                else {
                    return Ok(Some(None));
                };
                let pd = self.next_reg(&format!("{pfx}_pd"));
                let pa = self.next_reg(&format!("{pfx}_pa"));
                let pb = self.next_reg(&format!("{pfx}_pb"));
                let pc = self.next_reg(&format!("{pfx}_pc"));
                let d_flags = if d_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let a_flags = if a_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let b_flags = if b_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                let c_flags = if c_wuffs_ok { "inbounds nuw" } else { "inbounds" };
                self.emit_line(format!(
                    "{pd} = getelementptr {d_flags} {gep_ty}, ptr {d_base}, {uty} {}",
                    d_off_u.reg
                ));
                self.emit_line(format!(
                    "{pa} = getelementptr {a_flags} {gep_ty}, ptr {a_base}, {uty} {}",
                    a_off_u.reg
                ));
                self.emit_line(format!(
                    "{pb} = getelementptr {b_flags} {gep_ty}, ptr {b_base}, {uty} {}",
                    b_off_u.reg
                ));
                self.emit_line(format!(
                    "{pc} = getelementptr {c_flags} {gep_ty}, ptr {c_base}, {uty} {}",
                    c_off_u.reg
                ));
                self.mod_emit.declare_extern_raw(sym, decl.to_string());
                let va = self.next_reg(&format!("{pfx}_va"));
                let vb = self.next_reg(&format!("{pfx}_vb"));
                let vc = self.next_reg(&format!("{pfx}_vc"));
                let vr = self.next_reg(&format!("{pfx}_vr"));
                self.emit_line(format!("{va} = load {vec_ty}, ptr {pa}, align 1"));
                self.emit_line(format!("{vb} = load {vec_ty}, ptr {pb}, align 1"));
                self.emit_line(format!("{vc} = load {vec_ty}, ptr {pc}, align 1"));
                self.emit_line(format!(
                    "{vr} = call {vec_ty} @{sym}({vec_ty} {va}, {vec_ty} {vb}, {vec_ty} {vc})"
                ));
                self.emit_line(format!("store {vec_ty} {vr}, ptr {pd}, align 1"));
                Ok(Some(None))
            }

            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{emit_llvm_ir, Target};

    fn emit_for(src: &str, target: Target) -> String {
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");
        emit_llvm_ir(&prog, &hir, target, "hw_intrinsics_test.ph").expect("emit_llvm_ir")
    }

    const ALL_INTRINSICS_SRC: &str = r#"
fn test_crc(c: u32, b: u8, h: u16, w: u32, x: u64) -> u32 {
  let c1: u32 = hw_crc32_u8(c, b)
  let c2: u32 = hw_crc32_u16(c1, h)
  let c3: u32 = hw_crc32_u32(c2, w)
  let c4: u32 = hw_crc32_u64(c3, x)
  let c5: u32 = hw_crc32c_u8(c4, b)
  let c6: u32 = hw_crc32c_u16(c5, h)
  let c7: u32 = hw_crc32c_u32(c6, w)
  let c8: u32 = hw_crc32c_u64(c7, x)
  let c9: u32 = crc32c_u8(c8, b)
  let c10: u32 = crc32c_u32(c9, w)
  return crc32c_u64(c10, x)
}

fn test_bits(x: u64, y: u32, a: i64, b: i64) -> u64 {
  let r0: u64 = clz_u64(x) ^ ctz_u64(x) ^ popcnt_u64(x) ^ bswap_u64(x) ^ rbit_u64(x)
  let r1: u32 = clz_u32(y) ^ ctz_u32(y) ^ popcnt_u32(y) ^ bswap_u32(y) ^ rbit_u32(y)
  let r2: u64 = umulh_u64(x, r0)
  let r3: i64 = smulh_i64(a, b)
  return r2 ^ (r1 as u64) ^ (r3 as u64)
}

fn test_sha(state: &mut [u32], block: &[u8], off: usize) -> () {
  hw_sha256_compress(state, block)
  hw_sha256_compress_at(state, block, off)
}

fn test_sha_low(abcd: &mut [u32], efgh: &mut [u32], wk: &[u32], w0: &mut [u32], w1: &[u32], w2: &[u32], w3: &[u32]) -> () {
  hw_sha256_h(abcd, efgh, wk)
  hw_sha256_h2(efgh, abcd, wk)
  hw_sha256_su0(w0, w1)
  hw_sha256_su1(w0, w2, w3)
}

fn test_load64(buf: &[u8], off: usize) -> u64 {
  return load_le64(buf, off) ^ load_be64(buf, off)
}

fn main() -> i32 {
  return 0i32
}
"#;

    #[test]
    fn arm64_emits_hw_intrinsics_and_target_features() {
        let ir = emit_for(ALL_INTRINSICS_SRC, Target::NativeArm64);
        for needle in [
            "@llvm.aarch64.crc32b",
            "@llvm.aarch64.crc32h",
            "@llvm.aarch64.crc32w",
            "@llvm.aarch64.crc32x",
            "@llvm.aarch64.crc32cb",
            "@llvm.aarch64.crc32ch",
            "@llvm.aarch64.crc32cw",
            "@llvm.aarch64.crc32cx",
            "@llvm.aarch64.crypto.sha256h(",
            "@llvm.aarch64.crypto.sha256h2(",
            "@llvm.aarch64.crypto.sha256su0(",
            "@llvm.aarch64.crypto.sha256su1(",
            "@llvm.ctlz.i64",
            "@llvm.cttz.i64",
            "@llvm.ctpop.i64",
            "@llvm.bswap.i64",
            "@llvm.bitreverse.i64",
            "@llvm.bitreverse.i32",
            "zext i64",
            "mul nuw i128",
            "lshr i128",
            "ashr i128",
            "\"target-features\"=\"+crc,+sha2\"",
        ] {
            assert!(ir.contains(needle), "missing `{needle}` in ARM64 IR");
        }
        assert!(
            !ir.contains("__phase_hw_crc32_sw_"),
            "ARM64 must not emit software CRC32 fallback"
        );
        assert!(
            !ir.contains("__phase_hw_sha256_h_sw"),
            "ARM64 must not emit software SHA-256 fallback"
        );
    }

    #[test]
    fn non_arm64_targets_emit_portable_fallbacks() {
        for target in [Target::X86_64, Target::LinuxX86_64, Target::Wasm32] {
            let ir = emit_for(ALL_INTRINSICS_SRC, target);
            assert!(
                !ir.contains("@llvm.aarch64."),
                "target {target:?} must not emit ARM64 intrinsics"
            );
            assert!(
                !ir.contains("\"target-features\"=\"+crc"),
                "target {target:?} must not emit ARM64 target-features"
            );
            for needle in [
                "@__phase_hw_crc32_sw_u8",
                "@__phase_hw_crc32_sw_u64",
                "@__phase_hw_crc32c_sw_u8",
                "@__phase_hw_crc32c_sw_u64",
                "@__phase_hw_sha256_compress",
                "@__phase_hw_sha256_h_sw",
                "@__phase_hw_sha256_h2_sw",
                "@__phase_hw_sha256_su0_sw",
                "@__phase_hw_sha256_su1_sw",
            ] {
                assert!(
                    ir.contains(needle),
                    "target {target:?} missing portable fallback `{needle}`"
                );
            }
        }
    }

    #[test]
    fn x86_64_crc32c_cpuid_dispatch_and_ieee_isolation() {
        for target in [Target::X86_64, Target::LinuxX86_64] {
            let ir = emit_for(ALL_INTRINSICS_SRC, target);
            for needle in [
                "@llvm.x86.sse42.crc32.32.8",
                "@llvm.x86.sse42.crc32.32.16",
                "@llvm.x86.sse42.crc32.32.32",
                "@llvm.x86.sse42.crc32.64.64",
                "\"target-features\"=\"+sse4.2,+crc32\"",
                "asm \"cpuid\"",
                "@__phase_hw_crc32c_sw_u8",
                "@__phase_hw_crc32c_sw_u16",
                "@__phase_hw_crc32c_sw_u32",
                "@__phase_hw_crc32c_sw_u64",
                "@__phase_hw_crc32_sw_u8",
                "@__phase_hw_crc32_sw_u16",
                "@__phase_hw_crc32_sw_u32",
                "@__phase_hw_crc32_sw_u64",
            ] {
                assert!(
                    ir.contains(needle),
                    "target {target:?} missing `{needle}` in x86_64 CRC32C IR"
                );
            }
            assert!(
                !ir.contains("@llvm.aarch64."),
                "target {target:?} must not emit ARM64 intrinsics"
            );
        }

        // IEEE CRC-32 (0xedb88320) must NEVER route to SSE4.2 Castagnoli crc32.
        let ieee_only = r#"
fn ieee_only(c: u32, b: u8, h: u16, w: u32, x: u64) -> u32 {
  let c1: u32 = hw_crc32_u8(c, b)
  let c2: u32 = hw_crc32_u16(c1, h)
  let c3: u32 = hw_crc32_u32(c2, w)
  return hw_crc32_u64(c3, x)
}
fn main() -> i32 { return 0i32 }
"#;
        let ieee_ir = emit_for(ieee_only, Target::LinuxX86_64);
        assert!(
            ieee_ir.contains("@__phase_hw_crc32_sw_u8")
                && ieee_ir.contains("@__phase_hw_crc32_sw_u64")
                && !ieee_ir.contains("llvm.x86.sse42.crc32")
                && !ieee_ir.contains("cpuid"),
            "IEEE CRC-32 must never dispatch to SSE4.2 Castagnoli crc32:\n{ieee_ir}"
        );

        // WASM stays pure SW with zero x86 intrinsics or cpuid.
        let wasm_ir = emit_for(ALL_INTRINSICS_SRC, Target::Wasm32);
        assert!(
            !wasm_ir.contains("llvm.x86.sse42.crc32") && !wasm_ir.contains("cpuid"),
            "wasm32 must not emit x86 SSE4.2 crc32 or cpuid"
        );
    }

    #[test]
    fn par_for_no_dead_select_16_fallback() {
        let src = r#"
fn nested_par(out: &mut [u64], n: usize) -> ()
  requires out.len() >= n
{
  par for i in 0usize..n {
    let mut s: u64 = 0u64
    let mut j: usize = 0usize
    while j < 8usize {
      s = s + (j as u64)
      j = j + 1usize
    }
    out[i] = s
  }
}

fn nested_par_red(xs: &[u64], n: usize) -> u64
  requires xs.len() >= n
{
  let total: u64 = par reduce(+, 0u64) for i in 0usize..n {
    let mut s: u64 = xs[i]
    let mut j: usize = 0usize
    while j < 4usize {
      s = s + (j as u64)
      j = j + 1usize
    }
    s
  }
  return total
}

fn main() -> i32 {
  return 0i32
}
"#;
        let ir = emit_for(src, Target::NativeArm64);
        assert!(
            !ir.contains(", i64 16"),
            "dead select ..., 16 fallback must not appear in par_for / par_reduce IR:\n{ir}"
        );
    }

    #[test]
    fn sha256_and_load64_fail_closed_and_wuffs_elision() {
        let unchecked_src = r#"
fn sha_unchecked(st: &mut [u32], blk: &[u8], off: usize) -> u64 {
  hw_sha256_compress(st, blk)
  hw_sha256_compress_at(st, blk, off)
  return load_le64(blk, off)
}
fn main() -> i32 { return 0i32 }
"#;
        let ir_u = emit_for(unchecked_src, Target::NativeArm64);
        assert!(
            ir_u.contains("hw_len_oob") && ir_u.contains("hw_win_oob"),
            "unproven slices must retain fail-closed trap blocks"
        );

        let proven_src = r#"
fn sha_proven(st: &mut [u32], blk: &[u8]) -> u64
  requires st.len() >= 8usize
  requires blk.len() >= 64usize
{
  hw_sha256_compress(st, blk)
  let mut off: usize = 0usize
  let mut acc: u64 = 0u64
  while off + 64usize <= blk.len() {
    hw_sha256_compress_at(st, blk, off)
    acc = acc ^ load_le64(blk, off)
    off = off + 64usize
  }
  return acc
}
fn main() -> i32 { return 0i32 }
"#;
        let ir_p = emit_for(proven_src, Target::NativeArm64);
        assert!(
            !ir_p.contains("hw_len_oob") && !ir_p.contains("hw_win_oob"),
            "requires + Wuffs proven windows should elide bounds checks:\n{ir_p}"
        );
    }

    #[test]
    fn arm64_and_portable_sdot_i8x16_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        // ARM64: must emit @llvm.aarch64.neon.sdot.v4i32.v16i8 and enable +dotprod.
        let mut me_arm = crate::emit::ModuleEmitter::new(
            Target::NativeArm64,
            "sdot_arm64.ph",
            false,
            0,
            None,
            None,
            false,
            false,
        );
        let arm_op = me_arm.ensure_sdot_i8x16_op();
        assert_eq!(arm_op, "llvm.aarch64.neon.sdot.v4i32.v16i8");
        assert!(
            me_arm
                .extern_decls
                .iter()
                .any(|d| d.contains("declare <4 x i32> @llvm.aarch64.neon.sdot.v4i32.v16i8(<4 x i32>, <16 x i8>, <16 x i8>)")),
            "missing ARM64 sdot intrinsic declaration"
        );
        assert_eq!(me_arm.arm64_hw_target_features().as_deref(), Some("+dotprod"));
        assert!(
            !me_arm.fn_defs.iter().any(|f| f.contains("__phase_hw_sdot_i8x16_sw")),
            "ARM64 must not emit software sdot fallback"
        );

        // Non-ARM64: must emit bit-identical pure-LLVM IR fallback and NO +dotprod.
        for target in [Target::X86_64, Target::LinuxX86_64, Target::Wasm32] {
            let mut me_sw = crate::emit::ModuleEmitter::new(
                target,
                "sdot_sw.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            let sw_op = me_sw.ensure_sdot_i8x16_op();
            assert_eq!(sw_op, "__phase_hw_sdot_i8x16_sw");
            assert_eq!(me_sw.arm64_hw_target_features(), None);
            let defs = me_sw.fn_defs.join("\n");
            assert!(
                defs.contains("define internal <4 x i32> @__phase_hw_sdot_i8x16_sw(<4 x i32> %acc, <16 x i8> %a, <16 x i8> %b)")
                    && defs.contains("sext i8 %a8_0 to i32")
                    && defs.contains("sext i8 %b8_15 to i32")
                    && defs.contains("mul i32")
                    && !defs.contains("llvm.aarch64.neon.sdot"),
                "target {target:?} missing pure-LLVM sdot fallback:\n{defs}"
            );
        }

        // Verify try_emit_hw_intrinsic dispatch + fail-closed bounds guards directly.
        let _ = (&prog, &hir);
        let mut me = crate::emit::ModuleEmitter::new(
            Target::NativeArm64,
            "sdot_dispatch.ph",
            false,
            0,
            None,
            None,
            false,
            false,
        );
        me.emit_runtime_decls();
        let mut fe = crate::emit::FnEmitter {
            mod_emit: &mut me,
            hir: &hir,
            fn_name: "sdot_test".to_string(),
            fn_ret_ty: crate::types::ValType::Int(32),
            type_subst: std::collections::HashMap::new(),
            entry_allocas: Vec::new(),
            body_lines: Vec::new(),
            cur_bb: "entry".to_string(),
            bb_terminated: false,
            reg_counter: 0,
            bb_counter: 0,
            vars: std::collections::HashMap::new(),
            scopes: Vec::new(),
            expr_vals: std::collections::HashMap::new(),
            temp_drop_trees: std::collections::HashMap::new(),
            in_contract: false, promises: Vec::new(),
            is_user_main: false,
            in_fast_math: false,
            in_par_thunk: false,
            hoisted_region_ptrs: std::collections::HashMap::new(),
            fn_reassigned_vars: std::collections::HashSet::new(),
            fn_header_reassigned_vars: std::collections::HashSet::new(),
            proven_upper_bounds: std::collections::HashMap::new(),
            proven_min_slice_lens: std::collections::HashMap::new(),
            proven_const_u64: std::collections::HashMap::new(),
            proven_var_const_lt: std::collections::HashMap::new(),
            proven_sub_const: std::collections::HashMap::new(),
            proven_var_window: std::collections::HashMap::new(),
            proven_len_sum_ge: std::collections::HashSet::new(),
            proven_inbounds_slices: std::collections::HashMap::new(),
            proven_plus1_slices: std::collections::HashMap::new(),
            proven_var_lt: std::collections::HashMap::new(),
            proven_var_interior: std::collections::HashMap::new(),
            proven_mul_vars: std::collections::HashMap::new(),
            proven_mul3_vars: std::collections::HashMap::new(),
            proven_3d_idx: std::collections::HashMap::new(),
            tensor_static_dims: std::collections::HashMap::new(),
            closure_ast_bindings: std::collections::HashMap::new(),
            ad_region_override: None,
            fn_loop_hints: crate::emit::LoopOptHints::default(),
            active_qregime: crate::emit::QuantumRegime::DefaultDense,
            clifford_rng_alloca: None,
            hoisted_wv_calls: std::collections::HashMap::new(),
            wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
            const_eval_depth: 0,
            slice_ptr_roots: std::collections::HashMap::new(),
            slot_slice_roots: std::collections::HashMap::new(),
            struct_param_roots: std::collections::HashMap::new(),
            slot_struct_param_roots: std::collections::HashMap::new(),
            next_alloc_root: 0,
    };
        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i8_slice = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(8)),
        };
        fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: i8_slice.clone(), drop_tree: None }]);
        fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: i8_slice, drop_tree: None }]);

        let r1 = fe
            .emit_hw_intrinsic_call("hw_sdot_i8x16", &[path_arg(1, "a"), path_arg(2, "b")], 1)
            .expect("hw_sdot_i8x16 ok");
        assert!(matches!(r1, Some(Some(_))));
        let r2 = fe
            .emit_hw_intrinsic_call("hw_sdot_i8x16_at", &[path_arg(3, "a"), usize_arg(4, 0), path_arg(5, "b"), usize_arg(6, 16)], 2)
            .expect("hw_sdot_i8x16_at ok");
        assert!(matches!(r2, Some(Some(_))));
        assert!(
            fe.emit_hw_intrinsic_call("hw_sdot_i8x16", &[path_arg(7, "a")], 3).is_err(),
            "wrong arity must fail closed"
        );
        let body = fe.body_lines.join("\n");
        assert!(
            body.contains("@llvm.aarch64.neon.sdot.v4i32.v16i8(<4 x i32> zeroinitializer, <16 x i8>")
                && body.contains("hw_len_oob")
                && body.contains("hw_win_oob")
                && me.arm64_hw_target_features().as_deref() == Some("+dotprod"),
            "expected ARM64 sdot call, fail-closed guards, and +dotprod:\n{body}"
        );
    }

    #[test]
    fn arm64_and_portable_f16_and_tbl_i8x16_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        // Non-ARM64 tbl fallback emits branchless select-with-zero exact ARM TBL semantics.
        for target in [Target::X86_64, Target::LinuxX86_64, Target::Wasm32] {
            let mut me_sw = crate::emit::ModuleEmitter::new(
                target,
                "tbl_sw.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            let sw_op = me_sw.ensure_tbl_i8x16_op();
            assert_eq!(sw_op, "__phase_hw_tbl_i8x16_sw");
            let defs = me_sw.fn_defs.join("\n");
            assert!(
                defs.contains("define internal <16 x i8> @__phase_hw_tbl_i8x16_sw(<16 x i8> %lut, <16 x i8> %idx)")
                    && defs.contains("icmp ult i8 %i_0, 16")
                    && defs.contains("select i1 %ok_15, i8 %v_15, i8 0")
                    && !defs.contains("llvm.aarch64.neon.tbl1"),
                "target {target:?} missing pure-LLVM tbl fallback:\n{defs}"
            );
        }

        // ARM64 dispatch: hw_f16_to_f32 (bitcast i16 -> half, fpext half -> float) + hw_tbl_i8x16 (tbl1.v16i8).
        let mut me = crate::emit::ModuleEmitter::new(
            Target::NativeArm64,
            "f16_tbl_arm64.ph",
            false,
            0,
            None,
            None,
            false,
            false,
        );
        me.emit_runtime_decls();
        let mut fe = crate::emit::FnEmitter {
            mod_emit: &mut me,
            hir: &hir,
            fn_name: "f16_tbl_test".to_string(),
            fn_ret_ty: crate::types::ValType::Float(32),
            type_subst: std::collections::HashMap::new(),
            entry_allocas: Vec::new(),
            body_lines: Vec::new(),
            cur_bb: "entry".to_string(),
            bb_terminated: false,
            reg_counter: 0,
            bb_counter: 0,
            vars: std::collections::HashMap::new(),
            scopes: Vec::new(),
            expr_vals: std::collections::HashMap::new(),
            temp_drop_trees: std::collections::HashMap::new(),
            in_contract: false, promises: Vec::new(),
            is_user_main: false,
            in_fast_math: false,
            in_par_thunk: false,
            hoisted_region_ptrs: std::collections::HashMap::new(),
            fn_reassigned_vars: std::collections::HashSet::new(),
            fn_header_reassigned_vars: std::collections::HashSet::new(),
            proven_upper_bounds: std::collections::HashMap::new(),
            proven_min_slice_lens: std::collections::HashMap::new(),
            proven_const_u64: std::collections::HashMap::new(),
            proven_var_const_lt: std::collections::HashMap::new(),
            proven_sub_const: std::collections::HashMap::new(),
            proven_var_window: std::collections::HashMap::new(),
            proven_len_sum_ge: std::collections::HashSet::new(),
            proven_inbounds_slices: std::collections::HashMap::new(),
            proven_plus1_slices: std::collections::HashMap::new(),
            proven_var_lt: std::collections::HashMap::new(),
            proven_var_interior: std::collections::HashMap::new(),
            proven_mul_vars: std::collections::HashMap::new(),
            proven_mul3_vars: std::collections::HashMap::new(),
            proven_3d_idx: std::collections::HashMap::new(),
            tensor_static_dims: std::collections::HashMap::new(),
            closure_ast_bindings: std::collections::HashMap::new(),
            ad_region_override: None,
            fn_loop_hints: crate::emit::LoopOptHints::default(),
            active_qregime: crate::emit::QuantumRegime::DefaultDense,
            clifford_rng_alloca: None,
            hoisted_wv_calls: std::collections::HashMap::new(),
            wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
            const_eval_depth: 0,
            slice_ptr_roots: std::collections::HashMap::new(),
            slot_slice_roots: std::collections::HashMap::new(),
            struct_param_roots: std::collections::HashMap::new(),
            slot_struct_param_roots: std::collections::HashMap::new(),
            next_alloc_root: 0,
        };
        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let u16_arg = phase_ast::Arg {
            id: phase_ast::NodeId(10),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(110),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: 0x3c00,
                    suffix: Some("u16".into()),
                    raw: "0x3c00u16".into(),
                }),
                span: sp,
            },
            span: sp,
        };
        let i8_mut = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Int(8)),
        };
        let i8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(8)),
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        fe.vars.insert("dst".into(), vec![crate::emit::LocalVar { ptr_reg: "%dst_slot".into(), ty: i8_mut, drop_tree: None }]);
        fe.vars.insert("lut".into(), vec![crate::emit::LocalVar { ptr_reg: "%lut_slot".into(), ty: i8_ro, drop_tree: None }]);
        fe.vars.insert("idx".into(), vec![crate::emit::LocalVar { ptr_reg: "%idx_slot".into(), ty: u8_ro, drop_tree: None }]);

        let f_res = fe
            .emit_hw_intrinsic_call("hw_f16_to_f32", &[u16_arg], 1)
            .expect("hw_f16_to_f32 ok");
        assert!(matches!(f_res, Some(Some(_))));
        assert!(
            fe.emit_hw_intrinsic_call("hw_f16_to_f32", &[], 1).is_err(),
            "hw_f16_to_f32 wrong arity must fail closed"
        );
        let t_res = fe
            .emit_hw_intrinsic_call("hw_tbl_i8x16", &[path_arg(1, "dst"), path_arg(2, "lut"), path_arg(3, "idx")], 2)
            .expect("hw_tbl_i8x16 ok");
        assert!(matches!(t_res, Some(None)));
        assert!(
            fe.emit_hw_intrinsic_call("hw_tbl_i8x16", &[path_arg(4, "dst")], 2).is_err(),
            "hw_tbl_i8x16 wrong arity must fail closed"
        );

        let body = fe.body_lines.join("\n");
        let decls = me.extern_decls.join("\n");
        assert!(
            body.contains("bitcast i16 15360 to half")
                && body.contains("fpext half")
                && body.contains("to float")
                && body.contains("@llvm.aarch64.neon.tbl1.v16i8(<16 x i8>")
                && body.contains("hw_len_oob")
                && decls.contains("declare <16 x i8> @llvm.aarch64.neon.tbl1.v16i8(<16 x i8>, <16 x i8>)"),
            "expected f16 fpext, ARM64 tbl1, and fail-closed guards:\n{body}\n{decls}"
        );
    }

    #[test]
    fn arm64_and_portable_f32_to_f16_and_udot_u8x16_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        // Non-ARM64 udot fallback must use zext (unsigned) and NOT set +dotprod.
        for target in [Target::X86_64, Target::LinuxX86_64, Target::Wasm32] {
            let mut me_sw = crate::emit::ModuleEmitter::new(
                target,
                "udot_sw.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            let sw_op = me_sw.ensure_udot_u8x16_op();
            assert_eq!(sw_op, "__phase_hw_udot_u8x16_sw");
            assert_eq!(me_sw.arm64_hw_target_features(), None);
            let defs = me_sw.fn_defs.join("\n");
            assert!(
                defs.contains("define internal <4 x i32> @__phase_hw_udot_u8x16_sw(<4 x i32> %acc, <16 x i8> %a, <16 x i8> %b)")
                    && defs.contains("zext i8 %a8_0 to i32")
                    && defs.contains("zext i8 %b8_15 to i32")
                    && !defs.contains("sext i8")
                    && !defs.contains("llvm.aarch64.neon.udot"),
                "target {target:?} missing pure-LLVM udot fallback:\n{defs}"
            );
        }

        let mut me = crate::emit::ModuleEmitter::new(
            Target::NativeArm64,
            "f32_udot_arm64.ph",
            false,
            0,
            None,
            None,
            false,
            false,
        );
        me.emit_runtime_decls();
        let mut fe = crate::emit::FnEmitter {
            mod_emit: &mut me,
            hir: &hir,
            fn_name: "f32_udot_test".to_string(),
            fn_ret_ty: crate::types::ValType::UInt(32),
            type_subst: std::collections::HashMap::new(),
            entry_allocas: Vec::new(),
            body_lines: Vec::new(),
            cur_bb: "entry".to_string(),
            bb_terminated: false,
            reg_counter: 0,
            bb_counter: 0,
            vars: std::collections::HashMap::new(),
            scopes: Vec::new(),
            expr_vals: std::collections::HashMap::new(),
            temp_drop_trees: std::collections::HashMap::new(),
            in_contract: false, promises: Vec::new(),
            is_user_main: false,
            in_fast_math: false,
            in_par_thunk: false,
            hoisted_region_ptrs: std::collections::HashMap::new(),
            fn_reassigned_vars: std::collections::HashSet::new(),
            fn_header_reassigned_vars: std::collections::HashSet::new(),
            proven_upper_bounds: std::collections::HashMap::new(),
            proven_min_slice_lens: std::collections::HashMap::new(),
            proven_const_u64: std::collections::HashMap::new(),
            proven_var_const_lt: std::collections::HashMap::new(),
            proven_sub_const: std::collections::HashMap::new(),
            proven_var_window: std::collections::HashMap::new(),
            proven_len_sum_ge: std::collections::HashSet::new(),
            proven_inbounds_slices: std::collections::HashMap::new(),
            proven_plus1_slices: std::collections::HashMap::new(),
            proven_var_lt: std::collections::HashMap::new(),
            proven_var_interior: std::collections::HashMap::new(),
            proven_mul_vars: std::collections::HashMap::new(),
            proven_mul3_vars: std::collections::HashMap::new(),
            proven_3d_idx: std::collections::HashMap::new(),
            tensor_static_dims: std::collections::HashMap::new(),
            closure_ast_bindings: std::collections::HashMap::new(),
            ad_region_override: None,
            fn_loop_hints: crate::emit::LoopOptHints::default(),
            active_qregime: crate::emit::QuantumRegime::DefaultDense,
            clifford_rng_alloca: None,
            hoisted_wv_calls: std::collections::HashMap::new(),
            wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
            const_eval_depth: 0,
            slice_ptr_roots: std::collections::HashMap::new(),
            slot_slice_roots: std::collections::HashMap::new(),
            struct_param_roots: std::collections::HashMap::new(),
            slot_struct_param_roots: std::collections::HashMap::new(),
            next_alloc_root: 0,
        };
        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let f32_arg = phase_ast::Arg {
            id: phase_ast::NodeId(10),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(110),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Float {
                    value: 1.0,
                    suffix: Some("f32".into()),
                    raw: "1.0f32".into(),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_slice = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: u8_slice.clone(), drop_tree: None }]);
        fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: u8_slice, drop_tree: None }]);

        let f_res = fe
            .emit_hw_intrinsic_call("hw_f32_to_f16", &[f32_arg], 1)
            .expect("hw_f32_to_f16 ok");
        assert!(matches!(f_res, Some(Some(_))));
        assert!(fe.emit_hw_intrinsic_call("hw_f32_to_f16", &[], 1).is_err());

        let u1 = fe
            .emit_hw_intrinsic_call("hw_udot_u8x16", &[path_arg(1, "a"), path_arg(2, "b")], 2)
            .expect("hw_udot_u8x16 ok");
        assert!(matches!(u1, Some(Some(_))));
        let u2 = fe
            .emit_hw_intrinsic_call("hw_udot_u8x16_at", &[path_arg(3, "a"), usize_arg(4, 0), path_arg(5, "b"), usize_arg(6, 16)], 3)
            .expect("hw_udot_u8x16_at ok");
        assert!(matches!(u2, Some(Some(_))));
        assert!(fe.emit_hw_intrinsic_call("hw_udot_u8x16", &[path_arg(7, "a")], 4).is_err());

        let body = fe.body_lines.join("\n");
        let decls = me.extern_decls.join("\n");
        assert!(
            body.contains("fptrunc float")
                && body.contains("to half")
                && body.contains("bitcast half")
                && body.contains("to i16")
                && body.contains("@llvm.aarch64.neon.udot.v4i32.v16i8(<4 x i32> zeroinitializer, <16 x i8>")
                && body.contains("hw_len_oob")
                && body.contains("hw_win_oob")
                && decls.contains("declare <4 x i32> @llvm.aarch64.neon.udot.v4i32.v16i8(<4 x i32>, <16 x i8>, <16 x i8>)")
                && me.arm64_hw_target_features().as_deref() == Some("+dotprod"),
            "expected f32->f16 fptrunc, ARM64 udot, fail-closed guards, and +dotprod:\n{body}\n{decls}"
        );
    }


    #[test]
    fn arm64_and_portable_fma_and_madd_i16x8_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        for target in [Target::NativeArm64, Target::X86_64, Target::LinuxX86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "fma_madd16.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "fma_madd16_test".to_string(),
                fn_ret_ty: crate::types::ValType::Float(64),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
            let path_arg = |id: u32, name: &str| phase_ast::Arg {
                id: phase_ast::NodeId(id),
                name: None,
                value: phase_ast::Expr {
                    id: phase_ast::NodeId(id + 100),
                    kind: phase_ast::ExprKind::Path(phase_ast::Path {
                        segments: vec![name.to_string()],
                        span: sp,
                    }),
                    span: sp,
                },
                span: sp,
            };
            let f64_arg = |id: u32, v: f64| phase_ast::Arg {
                id: phase_ast::NodeId(id),
                name: None,
                value: phase_ast::Expr {
                    id: phase_ast::NodeId(id + 100),
                    kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Float {
                        value: v,
                        suffix: Some("f64".into()),
                        raw: format!("{v}f64"),
                    }),
                    span: sp,
                },
                span: sp,
            };
            let f32_arg = |id: u32, v: f64| phase_ast::Arg {
                id: phase_ast::NodeId(id),
                name: None,
                value: phase_ast::Expr {
                    id: phase_ast::NodeId(id + 100),
                    kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Float {
                        value: v,
                        suffix: Some("f32".into()),
                        raw: format!("{v}f32"),
                    }),
                    span: sp,
                },
                span: sp,
            };
            let i32_mut = crate::types::ValType::Slice {
                is_mut: true,
                elem: Box::new(crate::types::ValType::Int(32)),
            };
            let i16_ro = crate::types::ValType::Slice {
                is_mut: false,
                elem: Box::new(crate::types::ValType::Int(16)),
            };
            fe.vars.insert("dst".into(), vec![crate::emit::LocalVar { ptr_reg: "%dst_slot".into(), ty: i32_mut, drop_tree: None }]);
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: i16_ro, drop_tree: None }]);

            let r64 = fe
                .emit_hw_intrinsic_call("hw_fma_f64", &[f64_arg(1, 1.5), f64_arg(2, 2.5), f64_arg(3, 3.5)], 1)
                .expect("hw_fma_f64 ok");
            assert!(matches!(r64, Some(Some(_))));
            assert!(fe.emit_hw_intrinsic_call("hw_fma_f64", &[f64_arg(4, 1.0)], 1).is_err());

            let r32 = fe
                .emit_hw_intrinsic_call("hw_fma_f32", &[f32_arg(5, 1.5), f32_arg(6, 2.5), f32_arg(7, 3.5)], 2)
                .expect("hw_fma_f32 ok");
            assert!(matches!(r32, Some(Some(_))));
            assert!(fe.emit_hw_intrinsic_call("hw_fma_f32", &[], 2).is_err());

            let rm = fe
                .emit_hw_intrinsic_call("hw_madd_i16x8", &[path_arg(8, "dst"), path_arg(9, "a"), path_arg(10, "b")], 3)
                .expect("hw_madd_i16x8 ok");
            assert!(matches!(rm, Some(None)));
            assert!(fe.emit_hw_intrinsic_call("hw_madd_i16x8", &[path_arg(11, "dst")], 3).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert!(
                body.contains("call double @llvm.fma.f64(")
                    && body.contains("call float @llvm.fma.f32(")
                    && decls.contains("declare double @llvm.fma.f64(double, double, double)")
                    && decls.contains("declare float @llvm.fma.f32(float, float, float)")
                    && body.contains("load <8 x i16>, ptr")
                    && body.contains("sext <8 x i16>")
                    && body.contains("to <8 x i32>")
                    && body.contains("mul <8 x i32>")
                    && body.contains("add <8 x i32>")
                    && body.contains("hw_len_oob")
                    && me.arm64_hw_target_features().is_none(),
                "target {target:?} missing fma / madd_i16x8 IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_pmull64_codegen_and_vectors() {
        let src = r#"
pub fn run_pmull(dst: &mut [u64], a: u64, b: u64) {
  hw_pmull64(dst, a, b)
}
fn main() -> i32 {
  let mut out = [0u64, 0u64]
  hw_pmull64(&mut out, 0x8000000000000000u64, 2u64)
  if out[0] != 0u64 || out[1] != 1u64 { return 1 }
  hw_pmull64(&mut out, 0x0102030405060708u64, 0x0100000000000001u64)
  if out[0] != 0x0902030405060708u64 || out[1] != 0x0001020304050607u64 { return 2 }
  0
}
"#;
        let toks = phase_lexer::tokenize(0, src).expect("lex pmull64");
        let prog = phase_parser::parse_program(&toks).expect("parse pmull64");
        let hir = phase_hir::check_program(&prog).expect("hir pmull64");

        // ARM64: must emit +aes and @llvm.aarch64.neon.pmull64
        let arm_ir = crate::emit_llvm_ir_with_options(
            &prog,
            &hir,
            Target::NativeArm64,
            "pmull_arm.ph",
            false,
            0,
        )
        .expect("emit arm64 pmull64");
        assert!(
            arm_ir.contains("+aes")
                && arm_ir.contains("<16 x i8> @llvm.aarch64.neon.pmull64(i64")
                && arm_ir.contains("bitcast <16 x i8>")
                && arm_ir.contains("trunc i128")
                && arm_ir.contains("lshr i128"),
            "expected +aes and ARM64 pmull64 IR:\n{arm_ir}"
        );

        // Non-ARM64: must emit pure-LLVM @__phase_hw_pmull64_sw fallback
        // (and CPUID-guarded pclmulqdq dispatch on x86_64).
        for target in [Target::X86_64, Target::LinuxX86_64] {
            let x86_ir = crate::emit_llvm_ir_with_options(
                &prog,
                &hir,
                target,
                "pmull_x86.ph",
                false,
                0,
            )
            .expect("emit x86 pmull64");
            assert!(
                x86_ir.contains("define internal i128 @__phase_hw_pmull64_sw")
                    && x86_ir.contains("call i128 @__phase_hw_pmull64_sw(i64")
                    && x86_ir.contains("@llvm.x86.pclmulqdq")
                    && x86_ir.contains("+pclmul,+sse2")
                    && x86_ir.contains("cpuid")
                    && !x86_ir.contains("llvm.aarch64.neon.pmull64"),
                "expected CPUID-guarded pclmulqdq with SW fallback on {target:?}:\n{x86_ir}"
            );
        }

        // WASM: must stay pure SW with zero x86 intrinsics or cpuid.
        let wasm_ir = crate::emit_llvm_ir_with_options(
            &prog,
            &hir,
            Target::Wasm32,
            "pmull_wasm.ph",
            false,
            0,
        )
        .expect("emit wasm pmull64");
        assert!(
            wasm_ir.contains("define internal i128 @__phase_hw_pmull64_sw")
                && !wasm_ir.contains("pclmulqdq")
                && !wasm_ir.contains("cpuid"),
            "expected pure SW pmull64 fallback on wasm32:\n{wasm_ir}"
        );

        // Check arity error in codegen
        let bad_src = "fn bad(dst: &mut [u64]) { hw_pmull64(dst, 1u64) }";
        let bt = phase_lexer::tokenize(0, bad_src).expect("lex bad");
        let bp = phase_parser::parse_program(&bt).expect("parse bad");
        assert!(phase_hir::check_program(&bp).is_err());
    }

    #[test]
    fn arm64_and_portable_aes_enc_round_codegen_and_fips197() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        // Verify exact FIPS-197 Appendix B Round-1 vector against our SW algorithm.
        const SBOX: [u8; 256] = [
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
            0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
            0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
            0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
            0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
            0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
            0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
            0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
            0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
            0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
            0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
            0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
            0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
            0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
        ];
        let sr = [0usize, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
        let xtime = |x: u8| -> u8 { (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 } };
        let state_after_rk0: [u8; 16] = [
            0x19, 0x3d, 0xe3, 0xbe, 0xa0, 0xf4, 0xe2, 0x2b,
            0x9a, 0xc6, 0x8d, 0x2a, 0xe9, 0xf8, 0x48, 0x08,
        ];
        let rk1: [u8; 16] = [
            0xa0, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1,
            0x23, 0xa3, 0x39, 0x39, 0x2a, 0x6c, 0x76, 0x05,
        ];
        let expected_after_r1: [u8; 16] = [
            0xa4, 0x9c, 0x7f, 0xf2, 0x68, 0x9f, 0x35, 0x2b,
            0x6b, 0x5b, 0xea, 0x43, 0x02, 0x6a, 0x50, 0x49,
        ];
        let mut sb = [0u8; 16];
        for i in 0..16 {
            sb[i] = SBOX[state_after_rk0[sr[i]] as usize];
        }
        let mut out = [0u8; 16];
        for c in 0..4 {
            let b = c * 4;
            let t = sb[b] ^ sb[b + 1] ^ sb[b + 2] ^ sb[b + 3];
            out[b] = (sb[b] ^ xtime(sb[b] ^ sb[b + 1]) ^ t) ^ rk1[b];
            out[b + 1] = (sb[b + 1] ^ xtime(sb[b + 1] ^ sb[b + 2]) ^ t) ^ rk1[b + 1];
            out[b + 2] = (sb[b + 2] ^ xtime(sb[b + 2] ^ sb[b + 3]) ^ t) ^ rk1[b + 2];
            out[b + 3] = (sb[b + 3] ^ xtime(sb[b + 3] ^ sb[b]) ^ t) ^ rk1[b + 3];
        }
        assert_eq!(out, expected_after_r1);

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_mut = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "aes_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "aes_test".to_string(),
                fn_ret_ty: crate::types::ValType::Void,
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("st".into(), vec![crate::emit::LocalVar { ptr_reg: "%st_slot".into(), ty: u8_mut.clone(), drop_tree: None }]);
            fe.vars.insert("rk".into(), vec![crate::emit::LocalVar { ptr_reg: "%rk_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let res = fe
                .emit_hw_intrinsic_call("hw_aes_enc_round", &[path_arg(1, "st"), path_arg(2, "rk")], 1)
                .expect("hw_aes_enc_round ok");
            assert!(matches!(res, Some(None)));
            assert!(fe.emit_hw_intrinsic_call("hw_aes_enc_round", &[path_arg(3, "st")], 1).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            let defs = me.fn_defs.join("\n");
            let globals = me.globals.join("\n");
            assert!(body.contains("hw_len_oob"), "target {target:?} missing length guard");
            if matches!(target, Target::NativeArm64) {
                assert!(
                    body.contains("@llvm.aarch64.crypto.aese(<16 x i8>")
                        && body.contains("zeroinitializer)")
                        && body.contains("@llvm.aarch64.crypto.aesmc(<16 x i8>")
                        && body.contains("xor <16 x i8>")
                        && decls.contains("declare <16 x i8> @llvm.aarch64.crypto.aese(")
                        && decls.contains("declare <16 x i8> @llvm.aarch64.crypto.aesmc(")
                        && me.arm64_hw_target_features().as_deref() == Some("+aes"),
                    "ARM64 missing aese/aesmc/+aes IR:\n{body}\n{decls}"
                );
            } else {
                assert!(
                    body.contains("@__phase_hw_aes_enc_round_sw(")
                        && defs.contains("define internal <16 x i8> @__phase_hw_aes_enc_round_sw(")
                        && globals.contains("@__phase_hw_aes_sbox = private unnamed_addr constant [256 x i8]")
                        && !body.contains("llvm.aarch64.crypto.aes")
                        && me.arm64_hw_target_features().is_none(),
                    "target {target:?} missing portable AES SW fallback:\n{body}\n{defs}"
                );
            }
        }
    }

    #[test]
    fn arm64_and_portable_aes_dec_round_codegen_and_fips197_inverse() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        // Verify exact FIPS-197 Appendix B Round-1 inverse round-trip:
        // hw_aes_dec_round(after_r1, InvMixColumns(rk1)) == state_after_rk0.
        const INV_SBOX: [u8; 256] = [
            0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
            0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
            0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
            0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
            0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
            0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
            0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
            0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
            0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
            0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
            0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
            0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
            0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
            0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
            0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
            0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
        ];
        let isr = [0usize, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];
        let xtime = |x: u8| -> u8 { (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 } };
        let inv_mix = |s: &[u8; 16]| -> [u8; 16] {
            let mut o = [0u8; 16];
            for c in 0..4 {
                let i = c * 4;
                let t = s[i] ^ s[i + 1] ^ s[i + 2] ^ s[i + 3];
                let u = xtime(xtime(s[i] ^ s[i + 2]));
                let v = xtime(xtime(s[i + 1] ^ s[i + 3]));
                let b0 = s[i] ^ u;
                let b1 = s[i + 1] ^ v;
                let b2 = s[i + 2] ^ u;
                let b3 = s[i + 3] ^ v;
                o[i] = b0 ^ xtime(b0 ^ b1) ^ t;
                o[i + 1] = b1 ^ xtime(b1 ^ b2) ^ t;
                o[i + 2] = b2 ^ xtime(b2 ^ b3) ^ t;
                o[i + 3] = b3 ^ xtime(b3 ^ b0) ^ t;
            }
            o
        };
        let state_after_rk0: [u8; 16] = [
            0x19, 0x3d, 0xe3, 0xbe, 0xa0, 0xf4, 0xe2, 0x2b,
            0x9a, 0xc6, 0x8d, 0x2a, 0xe9, 0xf8, 0x48, 0x08,
        ];
        // FIPS-197 Appendix B: state after SubBytes + ShiftRows (before MixColumns) in Round 1.
        let sr_sb_r1: [u8; 16] = [
            0xd4, 0xbf, 0x5d, 0x30, 0xe0, 0xb4, 0x52, 0xae,
            0xb8, 0x41, 0x11, 0xf1, 0x1e, 0x27, 0x98, 0xe5,
        ];
        let rk1: [u8; 16] = [
            0xa0, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1,
            0x23, 0xa3, 0x39, 0x39, 0x2a, 0x6c, 0x76, 0x05,
        ];
        let after_r1: [u8; 16] = [
            0xa4, 0x9c, 0x7f, 0xf2, 0x68, 0x9f, 0x35, 0x2b,
            0x6b, 0x5b, 0xea, 0x43, 0x02, 0x6a, 0x50, 0x49,
        ];
        // Equivalent inverse identity:
        // InvMix(after_r1 ^ rk1) == sr_sb_r1, and InvSR(InvSB(sr_sb_r1)) == state_after_rk0.
        let mut unmixed = [0u8; 16];
        for i in 0..16 {
            unmixed[i] = after_r1[i] ^ rk1[i];
        }
        let inv_m = inv_mix(&unmixed);
        assert_eq!(inv_m, sr_sb_r1);
        let mut sb = [0u8; 16];
        for i in 0..16 {
            sb[i] = INV_SBOX[inv_m[isr[i]] as usize];
        }
        assert_eq!(sb, state_after_rk0);
        // hw_aes_dec_round(sr_sb_r1, InvMix(rk0)) == InvMix(plaintext)
        let plaintext: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
            0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34,
        ];
        let rk0: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];
        let mc = inv_mix(&sb);
        let irk0 = inv_mix(&rk0);
        let mut recovered = [0u8; 16];
        for i in 0..16 {
            recovered[i] = mc[i] ^ irk0[i];
        }
        assert_eq!(recovered, inv_mix(&plaintext));

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_mut = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "aes_dec_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "aes_dec_test".to_string(),
                fn_ret_ty: crate::types::ValType::Void,
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("st".into(), vec![crate::emit::LocalVar { ptr_reg: "%st_slot".into(), ty: u8_mut.clone(), drop_tree: None }]);
            fe.vars.insert("irk".into(), vec![crate::emit::LocalVar { ptr_reg: "%irk_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let res = fe
                .emit_hw_intrinsic_call("hw_aes_dec_round", &[path_arg(1, "st"), path_arg(2, "irk")], 1)
                .expect("hw_aes_dec_round ok");
            assert!(matches!(res, Some(None)));
            assert!(fe.emit_hw_intrinsic_call("hw_aes_dec_round", &[path_arg(3, "st")], 1).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            let defs = me.fn_defs.join("\n");
            let globals = me.globals.join("\n");
            assert!(body.contains("hw_len_oob"), "target {target:?} missing length guard");
            if matches!(target, Target::NativeArm64) {
                assert!(
                    body.contains("@llvm.aarch64.crypto.aesd(<16 x i8>")
                        && body.contains("zeroinitializer)")
                        && body.contains("@llvm.aarch64.crypto.aesimc(<16 x i8>")
                        && body.contains("xor <16 x i8>")
                        && decls.contains("declare <16 x i8> @llvm.aarch64.crypto.aesd(")
                        && decls.contains("declare <16 x i8> @llvm.aarch64.crypto.aesimc(")
                        && me.arm64_hw_target_features().as_deref() == Some("+aes"),
                    "ARM64 missing aesd/aesimc/+aes IR:\n{body}\n{decls}"
                );
            } else {
                assert!(
                    body.contains("@__phase_hw_aes_dec_round_sw(")
                        && defs.contains("define internal <16 x i8> @__phase_hw_aes_dec_round_sw(")
                        && globals.contains("@__phase_hw_aes_inv_sbox = private unnamed_addr constant [256 x i8]")
                        && !body.contains("llvm.aarch64.crypto.aes")
                        && me.arm64_hw_target_features().is_none(),
                    "target {target:?} missing portable AES dec SW fallback:\n{body}\n{defs}"
                );
            }
        }
    }

    #[test]
    fn arm64_and_portable_movemask_u8x16_codegen_and_semantics() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        // Verify exact bitmask semantics matching the emitted ARM64 bit-mask+addv algorithm.
        let weights: [u8; 8] = [1, 2, 4, 8, 16, 32, 64, 128];
        let movemask_ref = |bytes: &[u8; 16], target: u8| -> u16 {
            let mut lo: u8 = 0;
            let mut hi: u8 = 0;
            for i in 0..8 {
                if bytes[i] == target {
                    lo = lo.wrapping_add(weights[i]);
                }
                if bytes[i + 8] == target {
                    hi = hi.wrapping_add(weights[i]);
                }
            }
            (lo as u16) | ((hi as u16) << 8)
        };
        assert_eq!(movemask_ref(&[b'x'; 16], b'x'), 0xFFFF);
        assert_eq!(movemask_ref(&[b'a'; 16], b'x'), 0x0000);
        for lane in [0usize, 7, 8, 15] {
            let mut buf = [0u8; 16];
            buf[lane] = 0x5Au8;
            assert_eq!(movemask_ref(&buf, 0x5Au8), 1u16 << lane);
        }

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("u8".into()),
                    raw: format!("{v}u8"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "movemask_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "mm_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(16),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("buf".into(), vec![crate::emit::LocalVar { ptr_reg: "%buf_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let res = fe
                .emit_hw_intrinsic_call("hw_movemask_u8x16", &[path_arg(1, "buf"), usize_arg(2, 0), u8_arg(3, b'\n' as u64)], 1)
                .expect("hw_movemask_u8x16 ok");
            assert!(matches!(res, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(16)));
            assert!(fe.emit_hw_intrinsic_call("hw_movemask_u8x16", &[path_arg(4, "buf")], 1).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert!(body.contains("hw_win_oob"), "target {target:?} missing window guard");
            assert!(body.contains("icmp eq <16 x i8>"), "target {target:?} missing eq compare");
            if matches!(target, Target::NativeArm64) {
                assert!(
                    body.contains("sext <16 x i1>")
                        && body.contains("and <16 x i8>")
                        && body.contains("call i8 @llvm.vector.reduce.add.v8i8(")
                        && body.contains("shl i16")
                        && body.contains("or i16")
                        && decls.contains("declare i8 @llvm.vector.reduce.add.v8i8(<8 x i8>)"),
                    "ARM64 missing NEON movemask lowering:\n{body}\n{decls}"
                );
            } else {
                assert!(
                    body.contains("bitcast <16 x i1>")
                        && body.contains("to i16")
                        && !body.contains("llvm.vector.reduce.add.v8i8"),
                    "target {target:?} missing portable bitcast movemask:\n{body}"
                );
            }
        }
    }

    #[test]
    fn arm64_and_portable_movemask_lt_u8x16_codegen_and_semantics() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let weights: [u8; 8] = [1, 2, 4, 8, 16, 32, 64, 128];
        let movemask_lt_ref = |bytes: &[u8; 16], bound: u8| -> u16 {
            let mut lo: u8 = 0;
            let mut hi: u8 = 0;
            for i in 0..8 {
                if bytes[i] < bound {
                    lo = lo.wrapping_add(weights[i]);
                }
                if bytes[i + 8] < bound {
                    hi = hi.wrapping_add(weights[i]);
                }
            }
            (lo as u16) | ((hi as u16) << 8)
        };
        assert_eq!(movemask_lt_ref(&[0u8; 16], 0u8), 0x0000);
        assert_eq!(movemask_lt_ref(&[0x1Fu8; 16], 0x20u8), 0xFFFF);
        assert_eq!(movemask_lt_ref(&[0x20u8; 16], 0x20u8), 0x0000);
        assert_eq!(movemask_lt_ref(&[0x7Fu8; 16], 0x80u8), 0xFFFF);
        assert_eq!(movemask_lt_ref(&[0x80u8; 16], 0x80u8), 0x0000);
        assert_eq!(movemask_lt_ref(&[0xFEu8; 16], 0xFFu8), 0xFFFF);
        assert_eq!(movemask_lt_ref(&[0xFFu8; 16], 0xFFu8), 0x0000);
        for lane in [0usize, 7, 8, 15] {
            let mut buf = [0x80u8; 16];
            buf[lane] = 0x1Fu8;
            assert_eq!(movemask_lt_ref(&buf, 0x20u8), 1u16 << lane);
            assert_eq!(movemask_lt_ref(&buf, 0x80u8), 1u16 << lane);
        }

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("u8".into()),
                    raw: format!("{v}u8"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "movemask_lt_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "mmlt_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(16),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("buf".into(), vec![crate::emit::LocalVar { ptr_reg: "%buf_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let res = fe
                .emit_hw_intrinsic_call("hw_movemask_lt_u8x16", &[path_arg(1, "buf"), usize_arg(2, 0), u8_arg(3, 0x20)], 1)
                .expect("hw_movemask_lt_u8x16 ok");
            assert!(matches!(res, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(16)));
            assert!(fe.emit_hw_intrinsic_call("hw_movemask_lt_u8x16", &[path_arg(4, "buf")], 1).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert!(body.contains("hw_win_oob"), "target {target:?} missing window guard");
            assert!(body.contains("icmp ult <16 x i8>"), "target {target:?} missing unsigned ult compare");
            if matches!(target, Target::NativeArm64) {
                assert!(
                    body.contains("sext <16 x i1>")
                        && body.contains("and <16 x i8>")
                        && body.contains("call i8 @llvm.vector.reduce.add.v8i8(")
                        && body.contains("shl i16")
                        && body.contains("or i16")
                        && decls.contains("declare i8 @llvm.vector.reduce.add.v8i8(<8 x i8>)"),
                    "ARM64 missing NEON movemask_lt lowering:\n{body}\n{decls}"
                );
            } else {
                assert!(
                    body.contains("bitcast <16 x i1>")
                        && body.contains("to i16")
                        && !body.contains("llvm.vector.reduce.add.v8i8"),
                    "target {target:?} missing portable bitcast movemask_lt:\n{body}"
                );
            }
        }
    }

    #[test]
    fn arm64_and_portable_sad_u8x16_at_codegen_and_semantics() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sad_ref = |a: &[u8; 16], b: &[u8; 16]| -> u32 {
            a.iter().zip(b.iter()).map(|(&x, &y)| x.abs_diff(y) as u32).sum()
        };
        assert_eq!(sad_ref(&[42u8; 16], &[42u8; 16]), 0);
        assert_eq!(sad_ref(&[0x00u8; 16], &[0xFFu8; 16]), 4080);
        assert_eq!(sad_ref(&[0xFFu8; 16], &[0x00u8; 16]), 4080);
        let mut a_asym = [0u8; 16];
        let mut b_asym = [0u8; 16];
        for i in 0..8 {
            a_asym[i] = 200;
            b_asym[i] = 100;
            a_asym[i + 8] = 10;
            b_asym[i + 8] = 250;
        }
        assert_eq!(sad_ref(&a_asym, &b_asym), 8 * 100 + 8 * 240);

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "sad_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "sad_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let res = fe
                .emit_hw_intrinsic_call("hw_sad_u8x16_at", &[path_arg(1, "a"), usize_arg(2, 4), path_arg(3, "b"), usize_arg(4, 16)], 1)
                .expect("hw_sad_u8x16_at ok");
            assert!(matches!(res, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(32)));
            assert!(fe.emit_hw_intrinsic_call("hw_sad_u8x16_at", &[path_arg(5, "a")], 1).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 4, "target {target:?} must guard both 16-byte windows");
            assert!(body.contains("zext <16 x i8>") && body.contains("to <16 x i32>"));
            assert!(body.contains("call i32 @llvm.vector.reduce.add.v16i32("));
            assert!(decls.contains("declare i32 @llvm.vector.reduce.add.v16i32(<16 x i32>)"));
            if matches!(target, Target::NativeArm64) {
                assert!(
                    body.contains("@llvm.aarch64.neon.uabd.v16i8(")
                        && decls.contains("declare <16 x i8> @llvm.aarch64.neon.uabd.v16i8(<16 x i8>, <16 x i8>)"),
                    "ARM64 missing uabd.v16i8:\n{body}\n{decls}"
                );
            } else {
                assert!(
                    body.contains("icmp ugt <16 x i8>")
                        && body.contains("select <16 x i1>")
                        && body.contains("sub <16 x i8>")
                        && !body.contains("llvm.aarch64.neon.uabd"),
                    "target {target:?} missing portable unsigned abs_diff:\n{body}"
                );
            }
        }
    }

    #[test]
    fn arm64_and_portable_popcnt_u8x16_at_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "popcnt16_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "pop16_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("buf".into(), vec![crate::emit::LocalVar { ptr_reg: "%buf_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let res = fe
                .emit_hw_intrinsic_call("hw_popcnt_u8x16_at", &[path_arg(1, "buf"), usize_arg(2, 8)], 1)
                .expect("hw_popcnt_u8x16_at ok");
            assert!(matches!(res, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(32)));
            assert!(fe.emit_hw_intrinsic_call("hw_popcnt_u8x16_at", &[path_arg(3, "buf")], 1).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert!(
                body.contains("hw_win_oob")
                    && body.contains("call <16 x i8> @llvm.ctpop.v16i8(<16 x i8>")
                    && body.contains("zext <16 x i8>")
                    && body.contains("to <16 x i32>")
                    && body.contains("call i32 @llvm.vector.reduce.add.v16i32(<16 x i32>")
                    && decls.contains("declare <16 x i8> @llvm.ctpop.v16i8(<16 x i8>)")
                    && decls.contains("declare i32 @llvm.vector.reduce.add.v16i32(<16 x i32>)"),
                "target {target:?} missing popcnt_u8x16_at IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_hamming_u8x16_at_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "hamming16_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "ham16_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let res = fe
                .emit_hw_intrinsic_call("hw_hamming_u8x16_at", &[path_arg(1, "a"), usize_arg(2, 4), path_arg(3, "b"), usize_arg(4, 16)], 1)
                .expect("hw_hamming_u8x16_at ok");
            assert!(matches!(res, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(32)));
            assert!(fe.emit_hw_intrinsic_call("hw_hamming_u8x16_at", &[path_arg(5, "a")], 1).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 4, "target {target:?} must guard both 16-byte windows");
            assert!(
                body.contains("xor <16 x i8>")
                    && body.contains("call <16 x i8> @llvm.ctpop.v16i8(<16 x i8>")
                    && body.contains("zext <16 x i8>")
                    && body.contains("to <16 x i32>")
                    && body.contains("call i32 @llvm.vector.reduce.add.v16i32(<16 x i32>")
                    && decls.contains("declare <16 x i8> @llvm.ctpop.v16i8(<16 x i8>)")
                    && decls.contains("declare i32 @llvm.vector.reduce.add.v16i32(<16 x i32>)"),
                "target {target:?} missing hamming_u8x16_at IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_endian_16_64_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u16_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("u16".into()),
                    raw: format!("{v}u16"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u64_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("u64".into()),
                    raw: format!("{v}u64"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        let u8_mut = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "endian_16_64.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "endian_test".to_string(),
                fn_ret_ty: crate::types::ValType::Void,
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("ro".into(), vec![crate::emit::LocalVar { ptr_reg: "%ro_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("rw".into(), vec![crate::emit::LocalVar { ptr_reg: "%rw_slot".into(), ty: u8_mut.clone(), drop_tree: None }]);

            let r1 = fe.emit_hw_intrinsic_call("load_le16", &[path_arg(1, "ro"), usize_arg(2, 0)], 1).expect("load_le16");
            assert!(matches!(r1, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(16)));
            let r2 = fe.emit_hw_intrinsic_call("load_be16", &[path_arg(3, "ro"), usize_arg(4, 2)], 2).expect("load_be16");
            assert!(matches!(r2, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(16)));
            assert!(matches!(fe.emit_hw_intrinsic_call("store_le16", &[path_arg(5, "rw"), usize_arg(6, 0), u16_arg(7, 0x1234)], 3).expect("store_le16"), Some(None)));
            assert!(matches!(fe.emit_hw_intrinsic_call("store_be16", &[path_arg(8, "rw"), usize_arg(9, 2), u16_arg(10, 0x1234)], 4).expect("store_be16"), Some(None)));
            assert!(matches!(fe.emit_hw_intrinsic_call("store_le64", &[path_arg(11, "rw"), usize_arg(12, 0), u64_arg(13, 0x0102030405060708)], 5).expect("store_le64"), Some(None)));
            assert!(matches!(fe.emit_hw_intrinsic_call("store_be64", &[path_arg(14, "rw"), usize_arg(15, 8), u64_arg(16, 0x0102030405060708)], 6).expect("store_be64"), Some(None)));
            assert!(fe.emit_hw_intrinsic_call("load_le16", &[path_arg(17, "ro")], 7).is_err());
            assert!(fe.emit_hw_intrinsic_call("store_be64", &[path_arg(18, "rw"), usize_arg(19, 0)], 8).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert!(
                body.contains("load i16, ptr")
                    && body.contains("align 1")
                    && body.contains("store i16")
                    && body.contains("store i64")
                    && body.contains("call i16 @llvm.bswap.i16(")
                    && body.contains("call i64 @llvm.bswap.i64(")
                    && decls.contains("declare i16 @llvm.bswap.i16(i16)")
                    && decls.contains("declare i64 @llvm.bswap.i64(i64)")
                    && body.matches("hw_win_oob").count() == 12,
                "target {target:?} missing endian 16/64 IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_vdot_f32x4_and_find_byte_u8x16_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("u8".into()),
                    raw: format!("{v}u8"),
                }),
                span: sp,
            },
            span: sp,
        };
        let f32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Float(32)),
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "vdot_find16.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "vdot_find_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("fa".into(), vec![crate::emit::LocalVar { ptr_reg: "%fa_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("fb".into(), vec![crate::emit::LocalVar { ptr_reg: "%fb_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("buf".into(), vec![crate::emit::LocalVar { ptr_reg: "%buf_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let rv = fe
                .emit_hw_intrinsic_call("hw_vdot_f32x4_at", &[path_arg(1, "fa"), usize_arg(2, 0), path_arg(3, "fb"), usize_arg(4, 4)], 1)
                .expect("hw_vdot_f32x4_at ok");
            assert!(matches!(rv, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Float(32)));
            let rf = fe
                .emit_hw_intrinsic_call("hw_find_byte_u8x16_at", &[path_arg(5, "buf"), usize_arg(6, 0), u8_arg(7, b',' as u64)], 2)
                .expect("hw_find_byte_u8x16_at ok");
            assert!(matches!(rf, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(32)));
            assert!(fe.emit_hw_intrinsic_call("hw_vdot_f32x4_at", &[path_arg(8, "fa")], 3).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_find_byte_u8x16_at", &[path_arg(9, "buf")], 4).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 6, "target {target:?} must guard 2 f32 windows + 1 u8 window");
            assert!(
                body.contains("fmul <4 x float>")
                    && body.contains("call float @llvm.vector.reduce.fadd.v4f32(float -0.0, <4 x float>")
                    && body.contains("call i16 @llvm.cttz.i16(i16")
                    && body.contains("select i1")
                    && body.contains("i16 16")
                    && decls.contains("declare float @llvm.vector.reduce.fadd.v4f32(float, <4 x float>)")
                    && decls.contains("declare i16 @llvm.cttz.i16(i16, i1 immarg)"),
                "target {target:?} missing vdot_f32x4 / find_byte_u8x16 IR:\n{body}\n{decls}"
            );
            if matches!(target, Target::NativeArm64) {
                assert!(body.contains("call i8 @llvm.vector.reduce.add.v8i8("));
            } else {
                assert!(body.contains("bitcast <16 x i1>") && body.contains("to i16"));
            }
        }
    }

    #[test]
    fn arm64_and_portable_memeq_min_max_u8x16_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "memeq_minmax_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "memeq_minmax_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let req = fe
                .emit_hw_intrinsic_call("hw_memeq_u8x16_at", &[path_arg(1, "a"), usize_arg(2, 0), path_arg(3, "b"), usize_arg(4, 16)], 1)
                .expect("hw_memeq_u8x16_at ok");
            assert!(matches!(req, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Bool));
            let rmin = fe
                .emit_hw_intrinsic_call("hw_min_u8x16_at", &[path_arg(5, "a"), usize_arg(6, 0)], 2)
                .expect("hw_min_u8x16_at ok");
            assert!(matches!(rmin, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(8)));
            let rmax = fe
                .emit_hw_intrinsic_call("hw_max_u8x16_at", &[path_arg(7, "b"), usize_arg(8, 0)], 3)
                .expect("hw_max_u8x16_at ok");
            assert!(matches!(rmax, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(8)));
            assert!(fe.emit_hw_intrinsic_call("hw_memeq_u8x16_at", &[path_arg(9, "a")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_min_u8x16_at", &[path_arg(10, "a")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_max_u8x16_at", &[path_arg(11, "b")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 8, "target {target:?} must guard 4 u8 windows (2 branches per guard)");
            assert!(
                body.contains("xor <16 x i8>")
                    && body.contains("call i8 @llvm.vector.reduce.or.v16i8(<16 x i8>")
                    && body.contains("icmp eq i8")
                    && body.contains("call i8 @llvm.vector.reduce.umin.v16i8(<16 x i8>")
                    && body.contains("call i8 @llvm.vector.reduce.umax.v16i8(<16 x i8>")
                    && decls.contains("declare i8 @llvm.vector.reduce.or.v16i8(<16 x i8>)")
                    && decls.contains("declare i8 @llvm.vector.reduce.umin.v16i8(<16 x i8>)")
                    && decls.contains("declare i8 @llvm.vector.reduce.umax.v16i8(<16 x i8>)"),
                "target {target:?} missing memeq/min/max u8x16 IR:\n{body}\n{decls}"
            );
            assert!(
                body.matches("load <16 x i8>, ptr").count() == 4
                    && body.matches(", align 1").count() >= 4,
                "target {target:?} must emit 4 unaligned <16 x i8> loads"
            );
        }
    }

    #[test]
    fn arm64_and_portable_f32_minmax_and_uadd_sat_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: u128::from(v),
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let f32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Float(32)),
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        let u8_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "f32_minmax_sat_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "f32_minmax_sat_test".to_string(),
                fn_ret_ty: crate::types::ValType::Float(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("fa".into(), vec![crate::emit::LocalVar { ptr_reg: "%fa_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("dst".into(), vec![crate::emit::LocalVar { ptr_reg: "%dst_slot".into(), ty: u8_rw.clone(), drop_tree: None }]);
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let rmin = fe
                .emit_hw_intrinsic_call("hw_min_f32x4_at", &[path_arg(1, "fa"), usize_arg(2, 0)], 1)
                .expect("hw_min_f32x4_at ok");
            assert!(matches!(rmin, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Float(32)));
            let rmax = fe
                .emit_hw_intrinsic_call("hw_max_f32x4_at", &[path_arg(3, "fa"), usize_arg(4, 4)], 2)
                .expect("hw_max_f32x4_at ok");
            assert!(matches!(rmax, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Float(32)));
            let rsat = fe
                .emit_hw_intrinsic_call(
                    "hw_uadd_sat_u8x16_at",
                    &[path_arg(5, "dst"), usize_arg(6, 0), path_arg(7, "a"), usize_arg(8, 0), path_arg(9, "b"), usize_arg(10, 16)],
                    3,
                )
                .expect("hw_uadd_sat_u8x16_at ok");
            assert!(matches!(rsat, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_min_f32x4_at", &[path_arg(11, "fa")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_max_f32x4_at", &[path_arg(12, "fa")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_uadd_sat_u8x16_at", &[path_arg(13, "dst"), usize_arg(14, 0)], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 10, "target {target:?} must guard 2 f32 + 3 u8 windows (2 branches per guard)");
            assert!(
                body.matches("load <4 x float>, ptr").count() == 2
                    && body.matches("load <16 x i8>, ptr").count() == 2
                    && body.contains("store <16 x i8>")
                    && body.matches(", align 1").count() >= 5
                    && body.contains("call float @llvm.vector.reduce.fmin.v4f32(<4 x float>")
                    && body.contains("call float @llvm.vector.reduce.fmax.v4f32(<4 x float>")
                    && body.contains("call <16 x i8> @llvm.uadd.sat.v16i8(<16 x i8>")
                    && decls.contains("declare float @llvm.vector.reduce.fmin.v4f32(<4 x float>)")
                    && decls.contains("declare float @llvm.vector.reduce.fmax.v4f32(<4 x float>)")
                    && decls.contains("declare <16 x i8> @llvm.uadd.sat.v16i8(<16 x i8>, <16 x i8>)"),
                "target {target:?} missing f32_minmax/uadd_sat IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_sat_sub_sadd_and_f64_vdot_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        let u8_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        let i8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(8)),
        };
        let i8_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Int(8)),
        };
        let f64_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Float(64)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "sat_sub_f64_vdot_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "sat_sub_f64_vdot_test".to_string(),
                fn_ret_ty: crate::types::ValType::Float(64),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("ud".into(), vec![crate::emit::LocalVar { ptr_reg: "%ud_slot".into(), ty: u8_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ua".into(), vec![crate::emit::LocalVar { ptr_reg: "%ua_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("ub".into(), vec![crate::emit::LocalVar { ptr_reg: "%ub_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("sd".into(), vec![crate::emit::LocalVar { ptr_reg: "%sd_slot".into(), ty: i8_rw.clone(), drop_tree: None }]);
            fe.vars.insert("sa".into(), vec![crate::emit::LocalVar { ptr_reg: "%sa_slot".into(), ty: i8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("sb".into(), vec![crate::emit::LocalVar { ptr_reg: "%sb_slot".into(), ty: i8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("fa".into(), vec![crate::emit::LocalVar { ptr_reg: "%fa_slot".into(), ty: f64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("fb".into(), vec![crate::emit::LocalVar { ptr_reg: "%fb_slot".into(), ty: f64_ro.clone(), drop_tree: None }]);

            let ru = fe
                .emit_hw_intrinsic_call(
                    "hw_usub_sat_u8x16_at",
                    &[path_arg(1, "ud"), usize_arg(2, 0), path_arg(3, "ua"), usize_arg(4, 0), path_arg(5, "ub"), usize_arg(6, 16)],
                    1,
                )
                .expect("hw_usub_sat_u8x16_at ok");
            assert!(matches!(ru, Some(None)));
            let rs = fe
                .emit_hw_intrinsic_call(
                    "hw_sadd_sat_i8x16_at",
                    &[path_arg(7, "sd"), usize_arg(8, 0), path_arg(9, "sa"), usize_arg(10, 0), path_arg(11, "sb"), usize_arg(12, 16)],
                    2,
                )
                .expect("hw_sadd_sat_i8x16_at ok");
            assert!(matches!(rs, Some(None)));
            let rd = fe
                .emit_hw_intrinsic_call(
                    "hw_vdot_f64x2_at",
                    &[path_arg(13, "fa"), usize_arg(14, 0), path_arg(15, "fb"), usize_arg(16, 2)],
                    3,
                )
                .expect("hw_vdot_f64x2_at ok");
            assert!(matches!(rd, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Float(64)));

            assert!(fe.emit_hw_intrinsic_call("hw_usub_sat_u8x16_at", &[path_arg(17, "ud")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_sadd_sat_i8x16_at", &[path_arg(18, "sd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_vdot_f64x2_at", &[path_arg(19, "fa")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 16, "target {target:?} must guard 8 windows (2 branches per guard)");
            assert!(
                body.matches("load <16 x i8>, ptr").count() == 4
                    && body.matches("store <16 x i8>").count() == 2
                    && body.matches("load <2 x double>, ptr").count() == 2
                    && body.matches(", align 1").count() >= 8
                    && body.contains("call <16 x i8> @llvm.usub.sat.v16i8(<16 x i8>")
                    && body.contains("call <16 x i8> @llvm.sadd.sat.v16i8(<16 x i8>")
                    && body.contains("fmul <2 x double>")
                    && body.contains("call double @llvm.vector.reduce.fadd.v2f64(double -0.0, <2 x double>")
                    && decls.contains("declare <16 x i8> @llvm.usub.sat.v16i8(<16 x i8>, <16 x i8>)")
                    && decls.contains("declare <16 x i8> @llvm.sadd.sat.v16i8(<16 x i8>, <16 x i8>)")
                    && decls.contains("declare double @llvm.vector.reduce.fadd.v2f64(double, <2 x double>)"),
                "target {target:?} missing sat_sub/sadd/f64_vdot IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_ssub_i8_and_u16_sat_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(8)),
        };
        let i8_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Int(8)),
        };
        let u16_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };
        let u16_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "ssub_u16_sat_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "ssub_u16_sat_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("sd".into(), vec![crate::emit::LocalVar { ptr_reg: "%sd_slot".into(), ty: i8_rw.clone(), drop_tree: None }]);
            fe.vars.insert("sa".into(), vec![crate::emit::LocalVar { ptr_reg: "%sa_slot".into(), ty: i8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("sb".into(), vec![crate::emit::LocalVar { ptr_reg: "%sb_slot".into(), ty: i8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("hd".into(), vec![crate::emit::LocalVar { ptr_reg: "%hd_slot".into(), ty: u16_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ha".into(), vec![crate::emit::LocalVar { ptr_reg: "%ha_slot".into(), ty: u16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("hb".into(), vec![crate::emit::LocalVar { ptr_reg: "%hb_slot".into(), ty: u16_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_ssub_sat_i8x16_at",
                    &[path_arg(1, "sd"), usize_arg(2, 0), path_arg(3, "sa"), usize_arg(4, 0), path_arg(5, "sb"), usize_arg(6, 16)],
                    1,
                )
                .expect("hw_ssub_sat_i8x16_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_uadd_sat_u16x8_at",
                    &[path_arg(7, "hd"), usize_arg(8, 0), path_arg(9, "ha"), usize_arg(10, 0), path_arg(11, "hb"), usize_arg(12, 8)],
                    2,
                )
                .expect("hw_uadd_sat_u16x8_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_usub_sat_u16x8_at",
                    &[path_arg(13, "hd"), usize_arg(14, 0), path_arg(15, "ha"), usize_arg(16, 0), path_arg(17, "hb"), usize_arg(18, 8)],
                    3,
                )
                .expect("hw_usub_sat_u16x8_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_ssub_sat_i8x16_at", &[path_arg(19, "sd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_uadd_sat_u16x8_at", &[path_arg(20, "hd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_usub_sat_u16x8_at", &[path_arg(21, "hd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <16 x i8>, ptr").count() == 2
                    && body.matches("store <16 x i8>").count() == 1
                    && body.matches("load <8 x i16>, ptr").count() == 4
                    && body.matches("store <8 x i16>").count() == 2
                    && body.matches("getelementptr inbounds i16,").count() == 6
                    && body.matches(", align 1").count() >= 9
                    && body.contains("call <16 x i8> @llvm.ssub.sat.v16i8(<16 x i8>")
                    && body.contains("call <8 x i16> @llvm.uadd.sat.v8i16(<8 x i16>")
                    && body.contains("call <8 x i16> @llvm.usub.sat.v8i16(<8 x i16>")
                    && decls.contains("declare <16 x i8> @llvm.ssub.sat.v16i8(<16 x i8>, <16 x i8>)")
                    && decls.contains("declare <8 x i16> @llvm.uadd.sat.v8i16(<8 x i16>, <8 x i16>)")
                    && decls.contains("declare <8 x i16> @llvm.usub.sat.v8i16(<8 x i16>, <8 x i16>)"),
                "target {target:?} missing ssub_i8/u16_sat IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_i16_sat_and_f32_add_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i16_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(16)),
        };
        let i16_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Int(16)),
        };
        let f32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Float(32)),
        };
        let f32_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Float(32)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "i16_sat_f32_add_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "i16_sat_f32_add_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("hd".into(), vec![crate::emit::LocalVar { ptr_reg: "%hd_slot".into(), ty: i16_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ha".into(), vec![crate::emit::LocalVar { ptr_reg: "%ha_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("hb".into(), vec![crate::emit::LocalVar { ptr_reg: "%hb_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("fd".into(), vec![crate::emit::LocalVar { ptr_reg: "%fd_slot".into(), ty: f32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("fa".into(), vec![crate::emit::LocalVar { ptr_reg: "%fa_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("fb".into(), vec![crate::emit::LocalVar { ptr_reg: "%fb_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_sadd_sat_i16x8_at",
                    &[path_arg(1, "hd"), usize_arg(2, 0), path_arg(3, "ha"), usize_arg(4, 0), path_arg(5, "hb"), usize_arg(6, 8)],
                    1,
                )
                .expect("hw_sadd_sat_i16x8_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_ssub_sat_i16x8_at",
                    &[path_arg(7, "hd"), usize_arg(8, 0), path_arg(9, "ha"), usize_arg(10, 0), path_arg(11, "hb"), usize_arg(12, 8)],
                    2,
                )
                .expect("hw_ssub_sat_i16x8_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_add_f32x4_at",
                    &[path_arg(13, "fd"), usize_arg(14, 0), path_arg(15, "fa"), usize_arg(16, 0), path_arg(17, "fb"), usize_arg(18, 4)],
                    3,
                )
                .expect("hw_add_f32x4_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_sadd_sat_i16x8_at", &[path_arg(19, "hd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_ssub_sat_i16x8_at", &[path_arg(20, "hd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_add_f32x4_at", &[path_arg(21, "fd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <8 x i16>, ptr").count() == 4
                    && body.matches("store <8 x i16>").count() == 2
                    && body.matches("getelementptr inbounds i16,").count() == 6
                    && body.matches("load <4 x float>, ptr").count() == 2
                    && body.matches("store <4 x float>").count() == 1
                    && body.matches("getelementptr inbounds float,").count() == 3
                    && body.matches(", align 1").count() >= 9
                    && body.contains("call <8 x i16> @llvm.sadd.sat.v8i16(<8 x i16>")
                    && body.contains("call <8 x i16> @llvm.ssub.sat.v8i16(<8 x i16>")
                    && body.contains("fadd <4 x float>")
                    && decls.contains("declare <8 x i16> @llvm.sadd.sat.v8i16(<8 x i16>, <8 x i16>)")
                    && decls.contains("declare <8 x i16> @llvm.ssub.sat.v8i16(<8 x i16>, <8 x i16>)"),
                "target {target:?} missing i16_sat/f32_add IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_f32_sub_mul_and_f64_add_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let f32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Float(32)),
        };
        let f32_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Float(32)),
        };
        let f64_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Float(64)),
        };
        let f64_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Float(64)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "f32_sub_mul_f64_add_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "f32_sub_mul_f64_add_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("fd".into(), vec![crate::emit::LocalVar { ptr_reg: "%fd_slot".into(), ty: f32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("fa".into(), vec![crate::emit::LocalVar { ptr_reg: "%fa_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("fb".into(), vec![crate::emit::LocalVar { ptr_reg: "%fb_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("dd".into(), vec![crate::emit::LocalVar { ptr_reg: "%dd_slot".into(), ty: f64_rw.clone(), drop_tree: None }]);
            fe.vars.insert("da".into(), vec![crate::emit::LocalVar { ptr_reg: "%da_slot".into(), ty: f64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("db".into(), vec![crate::emit::LocalVar { ptr_reg: "%db_slot".into(), ty: f64_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_sub_f32x4_at",
                    &[path_arg(1, "fd"), usize_arg(2, 0), path_arg(3, "fa"), usize_arg(4, 0), path_arg(5, "fb"), usize_arg(6, 4)],
                    1,
                )
                .expect("hw_sub_f32x4_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_mul_f32x4_at",
                    &[path_arg(7, "fd"), usize_arg(8, 0), path_arg(9, "fa"), usize_arg(10, 0), path_arg(11, "fb"), usize_arg(12, 4)],
                    2,
                )
                .expect("hw_mul_f32x4_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_add_f64x2_at",
                    &[path_arg(13, "dd"), usize_arg(14, 0), path_arg(15, "da"), usize_arg(16, 0), path_arg(17, "db"), usize_arg(18, 2)],
                    3,
                )
                .expect("hw_add_f64x2_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_sub_f32x4_at", &[path_arg(19, "fd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_mul_f32x4_at", &[path_arg(20, "fd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_add_f64x2_at", &[path_arg(21, "dd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <4 x float>, ptr").count() == 4
                    && body.matches("store <4 x float>").count() == 2
                    && body.matches("getelementptr inbounds float,").count() == 6
                    && body.matches("load <2 x double>, ptr").count() == 2
                    && body.matches("store <2 x double>").count() == 1
                    && body.matches("getelementptr inbounds double,").count() == 3
                    && body.matches(", align 1").count() >= 9
                    && body.contains("fsub <4 x float>")
                    && body.contains("fmul <4 x float>")
                    && body.contains("fadd <2 x double>"),
                "target {target:?} missing f32_sub_mul/f64_add IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_f64_sub_mul_and_f32_fma_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let f64_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Float(64)),
        };
        let f64_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Float(64)),
        };
        let f32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Float(32)),
        };
        let f32_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Float(32)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "f64_sub_mul_f32_fma_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "f64_sub_mul_f32_fma_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("dd".into(), vec![crate::emit::LocalVar { ptr_reg: "%dd_slot".into(), ty: f64_rw.clone(), drop_tree: None }]);
            fe.vars.insert("da".into(), vec![crate::emit::LocalVar { ptr_reg: "%da_slot".into(), ty: f64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("db".into(), vec![crate::emit::LocalVar { ptr_reg: "%db_slot".into(), ty: f64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("fd".into(), vec![crate::emit::LocalVar { ptr_reg: "%fd_slot".into(), ty: f32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("fa".into(), vec![crate::emit::LocalVar { ptr_reg: "%fa_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("fb".into(), vec![crate::emit::LocalVar { ptr_reg: "%fb_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("fc".into(), vec![crate::emit::LocalVar { ptr_reg: "%fc_slot".into(), ty: f32_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_sub_f64x2_at",
                    &[path_arg(1, "dd"), usize_arg(2, 0), path_arg(3, "da"), usize_arg(4, 0), path_arg(5, "db"), usize_arg(6, 2)],
                    1,
                )
                .expect("hw_sub_f64x2_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_mul_f64x2_at",
                    &[path_arg(7, "dd"), usize_arg(8, 0), path_arg(9, "da"), usize_arg(10, 0), path_arg(11, "db"), usize_arg(12, 2)],
                    2,
                )
                .expect("hw_mul_f64x2_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_fma_f32x4_at",
                    &[
                        path_arg(13, "fd"), usize_arg(14, 0),
                        path_arg(15, "fa"), usize_arg(16, 0),
                        path_arg(17, "fb"), usize_arg(18, 4),
                        path_arg(19, "fc"), usize_arg(20, 8),
                    ],
                    3,
                )
                .expect("hw_fma_f32x4_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_sub_f64x2_at", &[path_arg(21, "dd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_mul_f64x2_at", &[path_arg(22, "dd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_fma_f32x4_at", &[path_arg(23, "fd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 20, "target {target:?} must guard 10 windows (2 branches per guard)");
            assert!(
                body.matches("load <2 x double>, ptr").count() == 4
                    && body.matches("store <2 x double>").count() == 2
                    && body.matches("getelementptr inbounds double,").count() == 6
                    && body.matches("load <4 x float>, ptr").count() == 3
                    && body.matches("store <4 x float>").count() == 1
                    && body.matches("getelementptr inbounds float,").count() == 4
                    && body.matches(", align 1").count() >= 10
                    && body.contains("fsub <2 x double>")
                    && body.contains("fmul <2 x double>")
                    && body.contains("call <4 x float> @llvm.fma.v4f32(<4 x float>")
                    && decls.contains("declare <4 x float> @llvm.fma.v4f32(<4 x float>, <4 x float>, <4 x float>)"),
                "target {target:?} missing f64_sub_mul/f32_fma IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_f64_fma_and_minmax_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let f64_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Float(64)),
        };
        let f64_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Float(64)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "f64_fma_minmax_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "f64_fma_minmax_test".to_string(),
                fn_ret_ty: crate::types::ValType::Float(64),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("dd".into(), vec![crate::emit::LocalVar { ptr_reg: "%dd_slot".into(), ty: f64_rw.clone(), drop_tree: None }]);
            fe.vars.insert("da".into(), vec![crate::emit::LocalVar { ptr_reg: "%da_slot".into(), ty: f64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("db".into(), vec![crate::emit::LocalVar { ptr_reg: "%db_slot".into(), ty: f64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("dc".into(), vec![crate::emit::LocalVar { ptr_reg: "%dc_slot".into(), ty: f64_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_fma_f64x2_at",
                    &[
                        path_arg(1, "dd"), usize_arg(2, 0),
                        path_arg(3, "da"), usize_arg(4, 0),
                        path_arg(5, "db"), usize_arg(6, 2),
                        path_arg(7, "dc"), usize_arg(8, 4),
                    ],
                    1,
                )
                .expect("hw_fma_f64x2_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call("hw_min_f64x2_at", &[path_arg(9, "da"), usize_arg(10, 0)], 2)
                .expect("hw_min_f64x2_at ok");
            assert!(matches!(r2, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Float(64)));
            let r3 = fe
                .emit_hw_intrinsic_call("hw_max_f64x2_at", &[path_arg(11, "db"), usize_arg(12, 2)], 3)
                .expect("hw_max_f64x2_at ok");
            assert!(matches!(r3, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Float(64)));

            assert!(fe.emit_hw_intrinsic_call("hw_fma_f64x2_at", &[path_arg(13, "dd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_min_f64x2_at", &[path_arg(14, "da")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_max_f64x2_at", &[path_arg(15, "db")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 12, "target {target:?} must guard 6 windows (2 branches per guard)");
            assert!(
                body.matches("load <2 x double>, ptr").count() == 5
                    && body.matches("store <2 x double>").count() == 1
                    && body.matches("getelementptr inbounds double,").count() == 6
                    && body.matches(", align 1").count() >= 6
                    && body.contains("call <2 x double> @llvm.fma.v2f64(<2 x double>")
                    && body.contains("call double @llvm.vector.reduce.fmin.v2f64(<2 x double>")
                    && body.contains("call double @llvm.vector.reduce.fmax.v2f64(<2 x double>")
                    && decls.contains("declare <2 x double> @llvm.fma.v2f64(<2 x double>, <2 x double>, <2 x double>)")
                    && decls.contains("declare double @llvm.vector.reduce.fmin.v2f64(<2 x double>)")
                    && decls.contains("declare double @llvm.vector.reduce.fmax.v2f64(<2 x double>)"),
                "target {target:?} missing f64_fma/minmax IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u8x16_bitwise_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        let u8_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u8x16_bitwise_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u8x16_bitwise_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("dst".into(), vec![crate::emit::LocalVar { ptr_reg: "%dst_slot".into(), ty: u8_rw.clone(), drop_tree: None }]);
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_and_u8x16_at",
                    &[path_arg(1, "dst"), usize_arg(2, 0), path_arg(3, "a"), usize_arg(4, 0), path_arg(5, "b"), usize_arg(6, 16)],
                    1,
                )
                .expect("hw_and_u8x16_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_or_u8x16_at",
                    &[path_arg(7, "dst"), usize_arg(8, 0), path_arg(9, "a"), usize_arg(10, 0), path_arg(11, "b"), usize_arg(12, 16)],
                    2,
                )
                .expect("hw_or_u8x16_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_xor_u8x16_at",
                    &[path_arg(13, "dst"), usize_arg(14, 0), path_arg(15, "a"), usize_arg(16, 0), path_arg(17, "b"), usize_arg(18, 16)],
                    3,
                )
                .expect("hw_xor_u8x16_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_and_u8x16_at", &[path_arg(19, "dst")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_or_u8x16_at", &[path_arg(20, "dst")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_xor_u8x16_at", &[path_arg(21, "dst")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <16 x i8>, ptr").count() == 6
                    && body.matches("store <16 x i8>").count() == 3
                    && body.matches("getelementptr inbounds i8,").count() == 9
                    && body.matches(", align 1").count() >= 9
                    && body.contains("and <16 x i8>")
                    && body.contains("or <16 x i8>")
                    && body.contains("xor <16 x i8>"),
                "target {target:?} missing u8x16 bitwise IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u8x16_arith_not_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u8_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };
        let u8_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(8)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u8x16_arith_not_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u8x16_arith_not_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("dst".into(), vec![crate::emit::LocalVar { ptr_reg: "%dst_slot".into(), ty: u8_rw.clone(), drop_tree: None }]);
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: u8_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_add_u8x16_at",
                    &[path_arg(1, "dst"), usize_arg(2, 0), path_arg(3, "a"), usize_arg(4, 0), path_arg(5, "b"), usize_arg(6, 16)],
                    1,
                )
                .expect("hw_add_u8x16_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_sub_u8x16_at",
                    &[path_arg(7, "dst"), usize_arg(8, 0), path_arg(9, "a"), usize_arg(10, 0), path_arg(11, "b"), usize_arg(12, 16)],
                    2,
                )
                .expect("hw_sub_u8x16_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_not_u8x16_at",
                    &[path_arg(13, "dst"), usize_arg(14, 0), path_arg(15, "a"), usize_arg(16, 16)],
                    3,
                )
                .expect("hw_not_u8x16_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_add_u8x16_at", &[path_arg(17, "dst")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_sub_u8x16_at", &[path_arg(18, "dst")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_not_u8x16_at", &[path_arg(19, "dst")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 16, "target {target:?} must guard 8 windows (2 branches per guard)");
            assert!(
                body.matches("load <16 x i8>, ptr").count() == 5
                    && body.matches("store <16 x i8>").count() == 3
                    && body.matches("getelementptr inbounds i8,").count() == 8
                    && body.matches(", align 1").count() >= 8
                    && body.contains("add <16 x i8>")
                    && body.contains("sub <16 x i8>")
                    && body.contains("xor <16 x i8>")
                    && body.contains("<i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1, i8 -1>"),
                "target {target:?} missing u8x16 arith/not IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u16x8_u64x2_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u16_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };
        let u16_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };
        let u64_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(64)),
        };
        let u64_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(64)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u16x8_u64x2_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u16x8_u64x2_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("hd".into(), vec![crate::emit::LocalVar { ptr_reg: "%hd_slot".into(), ty: u16_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ha".into(), vec![crate::emit::LocalVar { ptr_reg: "%ha_slot".into(), ty: u16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("hb".into(), vec![crate::emit::LocalVar { ptr_reg: "%hb_slot".into(), ty: u16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("qd".into(), vec![crate::emit::LocalVar { ptr_reg: "%qd_slot".into(), ty: u64_rw.clone(), drop_tree: None }]);
            fe.vars.insert("qa".into(), vec![crate::emit::LocalVar { ptr_reg: "%qa_slot".into(), ty: u64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("qb".into(), vec![crate::emit::LocalVar { ptr_reg: "%qb_slot".into(), ty: u64_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_add_u16x8_at",
                    &[path_arg(1, "hd"), usize_arg(2, 0), path_arg(3, "ha"), usize_arg(4, 0), path_arg(5, "hb"), usize_arg(6, 8)],
                    1,
                )
                .expect("hw_add_u16x8_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_sub_u16x8_at",
                    &[path_arg(7, "hd"), usize_arg(8, 0), path_arg(9, "ha"), usize_arg(10, 0), path_arg(11, "hb"), usize_arg(12, 8)],
                    2,
                )
                .expect("hw_sub_u16x8_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_xor_u64x2_at",
                    &[path_arg(13, "qd"), usize_arg(14, 0), path_arg(15, "qa"), usize_arg(16, 0), path_arg(17, "qb"), usize_arg(18, 2)],
                    3,
                )
                .expect("hw_xor_u64x2_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_add_u16x8_at", &[path_arg(19, "hd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_sub_u16x8_at", &[path_arg(20, "hd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_xor_u64x2_at", &[path_arg(21, "qd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <8 x i16>, ptr").count() == 4
                    && body.matches("store <8 x i16>").count() == 2
                    && body.matches("getelementptr inbounds i16,").count() == 6
                    && body.matches("load <2 x i64>, ptr").count() == 2
                    && body.matches("store <2 x i64>").count() == 1
                    && body.matches("getelementptr inbounds i64,").count() == 3
                    && body.matches(", align 1").count() >= 9
                    && body.contains("add <8 x i16>")
                    && body.contains("sub <8 x i16>")
                    && body.contains("xor <2 x i64>"),
                "target {target:?} missing u16x8/u64x2 IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_i32x4_arith_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(32)),
        };
        let i32_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Int(32)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "i32x4_arith_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "i32x4_arith_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("dst".into(), vec![crate::emit::LocalVar { ptr_reg: "%dst_slot".into(), ty: i32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: i32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: i32_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_add_i32x4_at",
                    &[path_arg(1, "dst"), usize_arg(2, 0), path_arg(3, "a"), usize_arg(4, 0), path_arg(5, "b"), usize_arg(6, 4)],
                    1,
                )
                .expect("hw_add_i32x4_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_sub_i32x4_at",
                    &[path_arg(7, "dst"), usize_arg(8, 0), path_arg(9, "a"), usize_arg(10, 0), path_arg(11, "b"), usize_arg(12, 4)],
                    2,
                )
                .expect("hw_sub_i32x4_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_mul_i32x4_at",
                    &[path_arg(13, "dst"), usize_arg(14, 0), path_arg(15, "a"), usize_arg(16, 0), path_arg(17, "b"), usize_arg(18, 4)],
                    3,
                )
                .expect("hw_mul_i32x4_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_add_i32x4_at", &[path_arg(19, "dst")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_sub_i32x4_at", &[path_arg(20, "dst")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_mul_i32x4_at", &[path_arg(21, "dst")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <4 x i32>, ptr").count() == 6
                    && body.matches("store <4 x i32>").count() == 3
                    && body.matches("getelementptr inbounds i32,").count() == 9
                    && body.matches(", align 1").count() >= 9
                    && body.contains("add <4 x i32>")
                    && body.contains("sub <4 x i32>")
                    && body.contains("mul <4 x i32>"),
                "target {target:?} missing i32x4 arith IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u64x2_arith_and_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u64_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(64)),
        };
        let u64_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(64)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u64x2_arith_and_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u64x2_arith_and_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("dst".into(), vec![crate::emit::LocalVar { ptr_reg: "%dst_slot".into(), ty: u64_rw.clone(), drop_tree: None }]);
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: u64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: u64_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_add_u64x2_at",
                    &[path_arg(1, "dst"), usize_arg(2, 0), path_arg(3, "a"), usize_arg(4, 0), path_arg(5, "b"), usize_arg(6, 2)],
                    1,
                )
                .expect("hw_add_u64x2_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_sub_u64x2_at",
                    &[path_arg(7, "dst"), usize_arg(8, 0), path_arg(9, "a"), usize_arg(10, 0), path_arg(11, "b"), usize_arg(12, 2)],
                    2,
                )
                .expect("hw_sub_u64x2_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_and_u64x2_at",
                    &[path_arg(13, "dst"), usize_arg(14, 0), path_arg(15, "a"), usize_arg(16, 0), path_arg(17, "b"), usize_arg(18, 2)],
                    3,
                )
                .expect("hw_and_u64x2_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_add_u64x2_at", &[path_arg(19, "dst")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_sub_u64x2_at", &[path_arg(20, "dst")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_and_u64x2_at", &[path_arg(21, "dst")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <2 x i64>, ptr").count() == 6
                    && body.matches("store <2 x i64>").count() == 3
                    && body.matches("getelementptr inbounds i64,").count() == 9
                    && body.matches(", align 1").count() >= 9
                    && body.contains("add <2 x i64>")
                    && body.contains("sub <2 x i64>")
                    && body.contains("and <2 x i64>"),
                "target {target:?} missing u64x2 arith/and IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u64_or_and_i32_minmax_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u64_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(64)),
        };
        let u64_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(64)),
        };
        let i32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(32)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u64_or_i32_minmax_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u64_or_i32_minmax_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("qd".into(), vec![crate::emit::LocalVar { ptr_reg: "%qd_slot".into(), ty: u64_rw.clone(), drop_tree: None }]);
            fe.vars.insert("qa".into(), vec![crate::emit::LocalVar { ptr_reg: "%qa_slot".into(), ty: u64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("qb".into(), vec![crate::emit::LocalVar { ptr_reg: "%qb_slot".into(), ty: u64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("ib".into(), vec![crate::emit::LocalVar { ptr_reg: "%ib_slot".into(), ty: i32_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_or_u64x2_at",
                    &[path_arg(1, "qd"), usize_arg(2, 0), path_arg(3, "qa"), usize_arg(4, 0), path_arg(5, "qb"), usize_arg(6, 2)],
                    1,
                )
                .expect("hw_or_u64x2_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call("hw_min_i32x4_at", &[path_arg(7, "ib"), usize_arg(8, 0)], 2)
                .expect("hw_min_i32x4_at ok");
            assert!(matches!(r2, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Int(32)));
            let r3 = fe
                .emit_hw_intrinsic_call("hw_max_i32x4_at", &[path_arg(9, "ib"), usize_arg(10, 4)], 3)
                .expect("hw_max_i32x4_at ok");
            assert!(matches!(r3, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Int(32)));

            assert!(fe.emit_hw_intrinsic_call("hw_or_u64x2_at", &[path_arg(11, "qd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_min_i32x4_at", &[path_arg(12, "ib")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_max_i32x4_at", &[path_arg(13, "ib")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 10, "target {target:?} must guard 5 windows (2 branches per guard)");
            assert!(
                body.matches("load <2 x i64>, ptr").count() == 2
                    && body.matches("store <2 x i64>").count() == 1
                    && body.matches("getelementptr inbounds i64,").count() == 3
                    && body.matches("load <4 x i32>, ptr").count() == 2
                    && body.matches("getelementptr inbounds i32,").count() == 2
                    && body.matches(", align 1").count() >= 5
                    && body.contains("or <2 x i64>")
                    && body.contains("call i32 @llvm.vector.reduce.smin.v4i32(<4 x i32>")
                    && body.contains("call i32 @llvm.vector.reduce.smax.v4i32(<4 x i32>")
                    && decls.contains("declare i32 @llvm.vector.reduce.smin.v4i32(<4 x i32>)")
                    && decls.contains("declare i32 @llvm.vector.reduce.smax.v4i32(<4 x i32>)"),
                "target {target:?} missing u64_or/i32_minmax IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_i32x4_bitwise_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(32)),
        };
        let i32_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Int(32)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "i32x4_bitwise_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "i32x4_bitwise_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("dst".into(), vec![crate::emit::LocalVar { ptr_reg: "%dst_slot".into(), ty: i32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: i32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: i32_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_and_i32x4_at",
                    &[path_arg(1, "dst"), usize_arg(2, 0), path_arg(3, "a"), usize_arg(4, 0), path_arg(5, "b"), usize_arg(6, 4)],
                    1,
                )
                .expect("hw_and_i32x4_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_or_i32x4_at",
                    &[path_arg(7, "dst"), usize_arg(8, 0), path_arg(9, "a"), usize_arg(10, 0), path_arg(11, "b"), usize_arg(12, 4)],
                    2,
                )
                .expect("hw_or_i32x4_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_xor_i32x4_at",
                    &[path_arg(13, "dst"), usize_arg(14, 0), path_arg(15, "a"), usize_arg(16, 0), path_arg(17, "b"), usize_arg(18, 4)],
                    3,
                )
                .expect("hw_xor_i32x4_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_and_i32x4_at", &[path_arg(19, "dst")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_or_i32x4_at", &[path_arg(20, "dst")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_xor_i32x4_at", &[path_arg(21, "dst")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <4 x i32>, ptr").count() == 6
                    && body.matches("store <4 x i32>").count() == 3
                    && body.matches("getelementptr inbounds i32,").count() == 9
                    && body.matches(", align 1").count() >= 9
                    && body.contains("and <4 x i32>")
                    && body.contains("or <4 x i32>")
                    && body.contains("xor <4 x i32>"),
                "target {target:?} missing i32x4 bitwise IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u32x4_arith_and_i32_not_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(32)),
        };
        let u32_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(32)),
        };
        let i32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(32)),
        };
        let i32_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Int(32)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u32x4_arith_i32_not_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u32x4_arith_i32_not_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("ud".into(), vec![crate::emit::LocalVar { ptr_reg: "%ud_slot".into(), ty: u32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ua".into(), vec![crate::emit::LocalVar { ptr_reg: "%ua_slot".into(), ty: u32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("ub".into(), vec![crate::emit::LocalVar { ptr_reg: "%ub_slot".into(), ty: u32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("id".into(), vec![crate::emit::LocalVar { ptr_reg: "%id_slot".into(), ty: i32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ia".into(), vec![crate::emit::LocalVar { ptr_reg: "%ia_slot".into(), ty: i32_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_add_u32x4_at",
                    &[path_arg(1, "ud"), usize_arg(2, 0), path_arg(3, "ua"), usize_arg(4, 0), path_arg(5, "ub"), usize_arg(6, 4)],
                    1,
                )
                .expect("hw_add_u32x4_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_sub_u32x4_at",
                    &[path_arg(7, "ud"), usize_arg(8, 0), path_arg(9, "ua"), usize_arg(10, 0), path_arg(11, "ub"), usize_arg(12, 4)],
                    2,
                )
                .expect("hw_sub_u32x4_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_not_i32x4_at",
                    &[path_arg(13, "id"), usize_arg(14, 0), path_arg(15, "ia"), usize_arg(16, 4)],
                    3,
                )
                .expect("hw_not_i32x4_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_add_u32x4_at", &[path_arg(17, "ud")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_sub_u32x4_at", &[path_arg(18, "ud")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_not_i32x4_at", &[path_arg(19, "id")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 16, "target {target:?} must guard 8 windows (2 branches per guard)");
            assert!(
                body.matches("load <4 x i32>, ptr").count() == 5
                    && body.matches("store <4 x i32>").count() == 3
                    && body.matches("getelementptr inbounds i32,").count() == 8
                    && body.matches(", align 1").count() >= 8
                    && body.contains("add <4 x i32>")
                    && body.contains("sub <4 x i32>")
                    && body.contains("xor <4 x i32>")
                    && body.contains("<i32 -1, i32 -1, i32 -1, i32 -1>"),
                "target {target:?} missing u32x4 arith / i32x4 not IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u32x4_mul_and_minmax_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(32)),
        };
        let u32_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(32)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u32x4_mul_minmax_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u32x4_mul_minmax_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("ud".into(), vec![crate::emit::LocalVar { ptr_reg: "%ud_slot".into(), ty: u32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ua".into(), vec![crate::emit::LocalVar { ptr_reg: "%ua_slot".into(), ty: u32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("ub".into(), vec![crate::emit::LocalVar { ptr_reg: "%ub_slot".into(), ty: u32_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_mul_u32x4_at",
                    &[path_arg(1, "ud"), usize_arg(2, 0), path_arg(3, "ua"), usize_arg(4, 0), path_arg(5, "ub"), usize_arg(6, 4)],
                    1,
                )
                .expect("hw_mul_u32x4_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call("hw_min_u32x4_at", &[path_arg(7, "ua"), usize_arg(8, 0)], 2)
                .expect("hw_min_u32x4_at ok");
            assert!(matches!(r2, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(32)));
            let r3 = fe
                .emit_hw_intrinsic_call("hw_max_u32x4_at", &[path_arg(9, "ub"), usize_arg(10, 4)], 3)
                .expect("hw_max_u32x4_at ok");
            assert!(matches!(r3, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(32)));

            assert!(fe.emit_hw_intrinsic_call("hw_mul_u32x4_at", &[path_arg(11, "ud")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_min_u32x4_at", &[path_arg(12, "ua")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_max_u32x4_at", &[path_arg(13, "ub")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 10, "target {target:?} must guard 5 windows (2 branches per guard)");
            assert!(
                body.matches("load <4 x i32>, ptr").count() == 4
                    && body.matches("store <4 x i32>").count() == 1
                    && body.matches("getelementptr inbounds i32,").count() == 5
                    && body.matches(", align 1").count() >= 5
                    && body.contains("mul <4 x i32>")
                    && body.contains("call i32 @llvm.vector.reduce.umin.v4i32(<4 x i32>")
                    && body.contains("call i32 @llvm.vector.reduce.umax.v4i32(<4 x i32>")
                    && decls.contains("declare i32 @llvm.vector.reduce.umin.v4i32(<4 x i32>)")
                    && decls.contains("declare i32 @llvm.vector.reduce.umax.v4i32(<4 x i32>)"),
                "target {target:?} missing u32x4 mul/minmax IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u32x4_bitwise_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u32_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(32)),
        };
        let u32_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(32)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u32x4_bitwise_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u32x4_bitwise_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("ud".into(), vec![crate::emit::LocalVar { ptr_reg: "%ud_slot".into(), ty: u32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ua".into(), vec![crate::emit::LocalVar { ptr_reg: "%ua_slot".into(), ty: u32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("ub".into(), vec![crate::emit::LocalVar { ptr_reg: "%ub_slot".into(), ty: u32_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_and_u32x4_at",
                    &[path_arg(1, "ud"), usize_arg(2, 0), path_arg(3, "ua"), usize_arg(4, 0), path_arg(5, "ub"), usize_arg(6, 4)],
                    1,
                )
                .expect("hw_and_u32x4_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_or_u32x4_at",
                    &[path_arg(7, "ud"), usize_arg(8, 4), path_arg(9, "ua"), usize_arg(10, 0), path_arg(11, "ub"), usize_arg(12, 0)],
                    2,
                )
                .expect("hw_or_u32x4_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_xor_u32x4_at",
                    &[path_arg(13, "ud"), usize_arg(14, 0), path_arg(15, "ua"), usize_arg(16, 4), path_arg(17, "ub"), usize_arg(18, 4)],
                    3,
                )
                .expect("hw_xor_u32x4_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_and_u32x4_at", &[path_arg(19, "ud")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_or_u32x4_at", &[path_arg(20, "ud")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_xor_u32x4_at", &[path_arg(21, "ud")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <4 x i32>, ptr").count() == 6
                    && body.matches("store <4 x i32>").count() == 3
                    && body.matches("getelementptr inbounds i32,").count() == 9
                    && body.matches(", align 1").count() >= 9
                    && body.contains("and <4 x i32>")
                    && body.contains("or <4 x i32>")
                    && body.contains("xor <4 x i32>"),
                "target {target:?} missing u32x4 bitwise IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u16x8_mul_and_minmax_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u16_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };
        let u16_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u16x8_mul_minmax_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u16x8_mul_minmax_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(16),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("hd".into(), vec![crate::emit::LocalVar { ptr_reg: "%hd_slot".into(), ty: u16_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ha".into(), vec![crate::emit::LocalVar { ptr_reg: "%ha_slot".into(), ty: u16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("hb".into(), vec![crate::emit::LocalVar { ptr_reg: "%hb_slot".into(), ty: u16_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_mul_u16x8_at",
                    &[path_arg(1, "hd"), usize_arg(2, 0), path_arg(3, "ha"), usize_arg(4, 0), path_arg(5, "hb"), usize_arg(6, 8)],
                    1,
                )
                .expect("hw_mul_u16x8_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call("hw_min_u16x8_at", &[path_arg(7, "ha"), usize_arg(8, 0)], 2)
                .expect("hw_min_u16x8_at ok");
            assert!(matches!(r2, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(16)));
            let r3 = fe
                .emit_hw_intrinsic_call("hw_max_u16x8_at", &[path_arg(9, "hb"), usize_arg(10, 8)], 3)
                .expect("hw_max_u16x8_at ok");
            assert!(matches!(r3, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(16)));

            assert!(fe.emit_hw_intrinsic_call("hw_mul_u16x8_at", &[path_arg(11, "hd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_min_u16x8_at", &[path_arg(12, "ha")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_max_u16x8_at", &[path_arg(13, "hb")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 10, "target {target:?} must guard 5 windows (2 branches per guard)");
            assert!(
                body.matches("load <8 x i16>, ptr").count() == 4
                    && body.matches("store <8 x i16>").count() == 1
                    && body.matches("getelementptr inbounds i16,").count() == 5
                    && body.matches(", align 1").count() >= 5
                    && body.contains("mul <8 x i16>")
                    && body.contains("call i16 @llvm.vector.reduce.umin.v8i16(<8 x i16>")
                    && body.contains("call i16 @llvm.vector.reduce.umax.v8i16(<8 x i16>")
                    && decls.contains("declare i16 @llvm.vector.reduce.umin.v8i16(<8 x i16>)")
                    && decls.contains("declare i16 @llvm.vector.reduce.umax.v8i16(<8 x i16>)"),
                "target {target:?} missing u16x8 mul/minmax IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_u16x8_bitwise_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u16_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };
        let u16_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "u16x8_bitwise_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "u16x8_bitwise_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(16),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("hd".into(), vec![crate::emit::LocalVar { ptr_reg: "%hd_slot".into(), ty: u16_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ha".into(), vec![crate::emit::LocalVar { ptr_reg: "%ha_slot".into(), ty: u16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("hb".into(), vec![crate::emit::LocalVar { ptr_reg: "%hb_slot".into(), ty: u16_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_and_u16x8_at",
                    &[path_arg(1, "hd"), usize_arg(2, 0), path_arg(3, "ha"), usize_arg(4, 0), path_arg(5, "hb"), usize_arg(6, 8)],
                    1,
                )
                .expect("hw_and_u16x8_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_or_u16x8_at",
                    &[path_arg(7, "hd"), usize_arg(8, 8), path_arg(9, "ha"), usize_arg(10, 0), path_arg(11, "hb"), usize_arg(12, 0)],
                    2,
                )
                .expect("hw_or_u16x8_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_xor_u16x8_at",
                    &[path_arg(13, "hd"), usize_arg(14, 0), path_arg(15, "ha"), usize_arg(16, 8), path_arg(17, "hb"), usize_arg(18, 8)],
                    3,
                )
                .expect("hw_xor_u16x8_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_and_u16x8_at", &[path_arg(19, "hd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_or_u16x8_at", &[path_arg(20, "hd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_xor_u16x8_at", &[path_arg(21, "hd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <8 x i16>, ptr").count() == 6
                    && body.matches("store <8 x i16>").count() == 3
                    && body.matches("getelementptr inbounds i16,").count() == 9
                    && body.matches(", align 1").count() >= 9
                    && body.contains("and <8 x i16>")
                    && body.contains("or <8 x i16>")
                    && body.contains("xor <8 x i16>"),
                "target {target:?} missing u16x8 bitwise IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_not_u16x8_and_i16x8_minmax_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let u16_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };
        let u16_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::UInt(16)),
        };
        let i16_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(16)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "not_u16x8_i16x8_minmax_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "not_u16x8_i16x8_minmax_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(16),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("hd".into(), vec![crate::emit::LocalVar { ptr_reg: "%hd_slot".into(), ty: u16_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ha".into(), vec![crate::emit::LocalVar { ptr_reg: "%ha_slot".into(), ty: u16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("sa".into(), vec![crate::emit::LocalVar { ptr_reg: "%sa_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("sb".into(), vec![crate::emit::LocalVar { ptr_reg: "%sb_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_not_u16x8_at",
                    &[path_arg(1, "hd"), usize_arg(2, 0), path_arg(3, "ha"), usize_arg(4, 8)],
                    1,
                )
                .expect("hw_not_u16x8_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call("hw_min_i16x8_at", &[path_arg(5, "sa"), usize_arg(6, 0)], 2)
                .expect("hw_min_i16x8_at ok");
            assert!(matches!(r2, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Int(16)));
            let r3 = fe
                .emit_hw_intrinsic_call("hw_max_i16x8_at", &[path_arg(7, "sb"), usize_arg(8, 8)], 3)
                .expect("hw_max_i16x8_at ok");
            assert!(matches!(r3, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Int(16)));

            assert!(fe.emit_hw_intrinsic_call("hw_not_u16x8_at", &[path_arg(9, "hd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_min_i16x8_at", &[path_arg(10, "sa")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_max_i16x8_at", &[path_arg(11, "sb")], 6).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 8, "target {target:?} must guard 4 windows (2 branches per guard)");
            assert!(
                body.matches("load <8 x i16>, ptr").count() == 3
                    && body.matches("store <8 x i16>").count() == 1
                    && body.matches("getelementptr inbounds i16,").count() == 4
                    && body.matches(", align 1").count() >= 4
                    && body.contains("xor <8 x i16>")
                    && body.contains("i16 -1")
                    && body.contains("call i16 @llvm.vector.reduce.smin.v8i16(<8 x i16>")
                    && body.contains("call i16 @llvm.vector.reduce.smax.v8i16(<8 x i16>")
                    && decls.contains("declare i16 @llvm.vector.reduce.smin.v8i16(<8 x i16>)")
                    && decls.contains("declare i16 @llvm.vector.reduce.smax.v8i16(<8 x i16>)"),
                "target {target:?} missing not_u16x8 / i16x8 minmax IR:\n{body}\n{decls}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_i16x8_arith_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i16_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(16)),
        };
        let i16_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Int(16)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "i16x8_arith_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "i16x8_arith_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(16),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("sd".into(), vec![crate::emit::LocalVar { ptr_reg: "%sd_slot".into(), ty: i16_rw.clone(), drop_tree: None }]);
            fe.vars.insert("sa".into(), vec![crate::emit::LocalVar { ptr_reg: "%sa_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("sb".into(), vec![crate::emit::LocalVar { ptr_reg: "%sb_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_add_i16x8_at",
                    &[path_arg(1, "sd"), usize_arg(2, 0), path_arg(3, "sa"), usize_arg(4, 0), path_arg(5, "sb"), usize_arg(6, 8)],
                    1,
                )
                .expect("hw_add_i16x8_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_sub_i16x8_at",
                    &[path_arg(7, "sd"), usize_arg(8, 8), path_arg(9, "sa"), usize_arg(10, 0), path_arg(11, "sb"), usize_arg(12, 0)],
                    2,
                )
                .expect("hw_sub_i16x8_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_mul_i16x8_at",
                    &[path_arg(13, "sd"), usize_arg(14, 0), path_arg(15, "sa"), usize_arg(16, 8), path_arg(17, "sb"), usize_arg(18, 8)],
                    3,
                )
                .expect("hw_mul_i16x8_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_add_i16x8_at", &[path_arg(19, "sd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_sub_i16x8_at", &[path_arg(20, "sd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_mul_i16x8_at", &[path_arg(21, "sd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <8 x i16>, ptr").count() == 6
                    && body.matches("store <8 x i16>").count() == 3
                    && body.matches("getelementptr inbounds i16,").count() == 9
                    && body.matches(", align 1").count() >= 9
                    && body.contains("add <8 x i16>")
                    && body.contains("sub <8 x i16>")
                    && body.contains("mul <8 x i16>"),
                "target {target:?} missing i16x8 arith IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_i16x8_bitwise_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i16_ro = crate::types::ValType::Slice {
            is_mut: false,
            elem: Box::new(crate::types::ValType::Int(16)),
        };
        let i16_rw = crate::types::ValType::Slice {
            is_mut: true,
            elem: Box::new(crate::types::ValType::Int(16)),
        };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "i16x8_bitwise_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "i16x8_bitwise_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(16),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("sd".into(), vec![crate::emit::LocalVar { ptr_reg: "%sd_slot".into(), ty: i16_rw.clone(), drop_tree: None }]);
            fe.vars.insert("sa".into(), vec![crate::emit::LocalVar { ptr_reg: "%sa_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("sb".into(), vec![crate::emit::LocalVar { ptr_reg: "%sb_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_and_i16x8_at",
                    &[path_arg(1, "sd"), usize_arg(2, 0), path_arg(3, "sa"), usize_arg(4, 0), path_arg(5, "sb"), usize_arg(6, 8)],
                    1,
                )
                .expect("hw_and_i16x8_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_or_i16x8_at",
                    &[path_arg(7, "sd"), usize_arg(8, 8), path_arg(9, "sa"), usize_arg(10, 0), path_arg(11, "sb"), usize_arg(12, 0)],
                    2,
                )
                .expect("hw_or_i16x8_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_xor_i16x8_at",
                    &[path_arg(13, "sd"), usize_arg(14, 0), path_arg(15, "sa"), usize_arg(16, 8), path_arg(17, "sb"), usize_arg(18, 8)],
                    3,
                )
                .expect("hw_xor_i16x8_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_and_i16x8_at", &[path_arg(19, "sd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_or_i16x8_at", &[path_arg(20, "sd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_xor_i16x8_at", &[path_arg(21, "sd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <8 x i16>, ptr").count() == 6
                    && body.matches("store <8 x i16>").count() == 3
                    && body.matches("getelementptr inbounds i16,").count() == 9
                    && body.matches(", align 1").count() >= 9
                    && body.contains("and <8 x i16>")
                    && body.contains("or <8 x i16>")
                    && body.contains("xor <8 x i16>"),
                "target {target:?} missing i16x8 bitwise IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_not_i16_u32_u64_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i16_rw = crate::types::ValType::Slice { is_mut: true, elem: Box::new(crate::types::ValType::Int(16)) };
        let i16_ro = crate::types::ValType::Slice { is_mut: false, elem: Box::new(crate::types::ValType::Int(16)) };
        let u32_rw = crate::types::ValType::Slice { is_mut: true, elem: Box::new(crate::types::ValType::UInt(32)) };
        let u32_ro = crate::types::ValType::Slice { is_mut: false, elem: Box::new(crate::types::ValType::UInt(32)) };
        let u64_rw = crate::types::ValType::Slice { is_mut: true, elem: Box::new(crate::types::ValType::UInt(64)) };
        let u64_ro = crate::types::ValType::Slice { is_mut: false, elem: Box::new(crate::types::ValType::UInt(64)) };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "not_i16_u32_u64_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "not_i16_u32_u64_test".to_string(),
                fn_ret_ty: crate::types::ValType::UInt(32),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("sd".into(), vec![crate::emit::LocalVar { ptr_reg: "%sd_slot".into(), ty: i16_rw.clone(), drop_tree: None }]);
            fe.vars.insert("sa".into(), vec![crate::emit::LocalVar { ptr_reg: "%sa_slot".into(), ty: i16_ro.clone(), drop_tree: None }]);
            fe.vars.insert("ud".into(), vec![crate::emit::LocalVar { ptr_reg: "%ud_slot".into(), ty: u32_rw.clone(), drop_tree: None }]);
            fe.vars.insert("ua".into(), vec![crate::emit::LocalVar { ptr_reg: "%ua_slot".into(), ty: u32_ro.clone(), drop_tree: None }]);
            fe.vars.insert("qd".into(), vec![crate::emit::LocalVar { ptr_reg: "%qd_slot".into(), ty: u64_rw.clone(), drop_tree: None }]);
            fe.vars.insert("qa".into(), vec![crate::emit::LocalVar { ptr_reg: "%qa_slot".into(), ty: u64_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call("hw_not_i16x8_at", &[path_arg(1, "sd"), usize_arg(2, 0), path_arg(3, "sa"), usize_arg(4, 8)], 1)
                .expect("hw_not_i16x8_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call("hw_not_u32x4_at", &[path_arg(5, "ud"), usize_arg(6, 4), path_arg(7, "ua"), usize_arg(8, 0)], 2)
                .expect("hw_not_u32x4_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call("hw_not_u64x2_at", &[path_arg(9, "qd"), usize_arg(10, 0), path_arg(11, "qa"), usize_arg(12, 2)], 3)
                .expect("hw_not_u64x2_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_not_i16x8_at", &[path_arg(13, "sd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_not_u32x4_at", &[path_arg(14, "ud")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_not_u64x2_at", &[path_arg(15, "qd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 12, "target {target:?} must guard 6 windows (2 branches per guard)");
            assert!(
                body.contains("xor <8 x i16>")
                    && body.contains("i16 -1")
                    && body.contains("xor <4 x i32>")
                    && body.contains("i32 -1")
                    && body.contains("xor <2 x i64>")
                    && body.contains("i64 -1")
                    && body.matches("getelementptr inbounds i16,").count() == 2
                    && body.matches("getelementptr inbounds i32,").count() == 2
                    && body.matches("getelementptr inbounds i64,").count() == 2
                    && body.matches(", align 1").count() >= 6,
                "target {target:?} missing not_i16/u32/u64 IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_i64x2_arith_not_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i64_rw = crate::types::ValType::Slice { is_mut: true, elem: Box::new(crate::types::ValType::Int(64)) };
        let i64_ro = crate::types::ValType::Slice { is_mut: false, elem: Box::new(crate::types::ValType::Int(64)) };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "i64x2_arith_not_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "i64x2_arith_not_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(64),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("qd".into(), vec![crate::emit::LocalVar { ptr_reg: "%qd_slot".into(), ty: i64_rw.clone(), drop_tree: None }]);
            fe.vars.insert("qa".into(), vec![crate::emit::LocalVar { ptr_reg: "%qa_slot".into(), ty: i64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("qb".into(), vec![crate::emit::LocalVar { ptr_reg: "%qb_slot".into(), ty: i64_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_add_i64x2_at",
                    &[path_arg(1, "qd"), usize_arg(2, 0), path_arg(3, "qa"), usize_arg(4, 0), path_arg(5, "qb"), usize_arg(6, 2)],
                    1,
                )
                .expect("hw_add_i64x2_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_sub_i64x2_at",
                    &[path_arg(7, "qd"), usize_arg(8, 2), path_arg(9, "qa"), usize_arg(10, 0), path_arg(11, "qb"), usize_arg(12, 0)],
                    2,
                )
                .expect("hw_sub_i64x2_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_not_i64x2_at",
                    &[path_arg(13, "qd"), usize_arg(14, 0), path_arg(15, "qa"), usize_arg(16, 2)],
                    3,
                )
                .expect("hw_not_i64x2_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_add_i64x2_at", &[path_arg(17, "qd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_sub_i64x2_at", &[path_arg(18, "qd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_not_i64x2_at", &[path_arg(19, "qd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 16, "target {target:?} must guard 8 windows (2 branches per guard)");
            assert!(
                body.matches("load <2 x i64>, ptr").count() == 5
                    && body.matches("store <2 x i64>").count() == 3
                    && body.matches("getelementptr inbounds i64,").count() == 8
                    && body.matches(", align 1").count() >= 8
                    && body.contains("add <2 x i64>")
                    && body.contains("sub <2 x i64>")
                    && body.contains("xor <2 x i64>")
                    && body.contains("i64 -1"),
                "target {target:?} missing i64x2 arith/not IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_i64x2_bitwise_codegen() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i64_rw = crate::types::ValType::Slice { is_mut: true, elem: Box::new(crate::types::ValType::Int(64)) };
        let i64_ro = crate::types::ValType::Slice { is_mut: false, elem: Box::new(crate::types::ValType::Int(64)) };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "i64x2_bitwise_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "i64x2_bitwise_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(64),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("qd".into(), vec![crate::emit::LocalVar { ptr_reg: "%qd_slot".into(), ty: i64_rw.clone(), drop_tree: None }]);
            fe.vars.insert("qa".into(), vec![crate::emit::LocalVar { ptr_reg: "%qa_slot".into(), ty: i64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("qb".into(), vec![crate::emit::LocalVar { ptr_reg: "%qb_slot".into(), ty: i64_ro.clone(), drop_tree: None }]);

            let r1 = fe
                .emit_hw_intrinsic_call(
                    "hw_and_i64x2_at",
                    &[path_arg(1, "qd"), usize_arg(2, 0), path_arg(3, "qa"), usize_arg(4, 0), path_arg(5, "qb"), usize_arg(6, 2)],
                    1,
                )
                .expect("hw_and_i64x2_at ok");
            assert!(matches!(r1, Some(None)));
            let r2 = fe
                .emit_hw_intrinsic_call(
                    "hw_or_i64x2_at",
                    &[path_arg(7, "qd"), usize_arg(8, 2), path_arg(9, "qa"), usize_arg(10, 0), path_arg(11, "qb"), usize_arg(12, 0)],
                    2,
                )
                .expect("hw_or_i64x2_at ok");
            assert!(matches!(r2, Some(None)));
            let r3 = fe
                .emit_hw_intrinsic_call(
                    "hw_xor_i64x2_at",
                    &[path_arg(13, "qd"), usize_arg(14, 0), path_arg(15, "qa"), usize_arg(16, 2), path_arg(17, "qb"), usize_arg(18, 2)],
                    3,
                )
                .expect("hw_xor_i64x2_at ok");
            assert!(matches!(r3, Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_and_i64x2_at", &[path_arg(19, "qd")], 4).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_or_i64x2_at", &[path_arg(20, "qd")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_xor_i64x2_at", &[path_arg(21, "qd")], 6).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 18, "target {target:?} must guard 9 windows (2 branches per guard)");
            assert!(
                body.matches("load <2 x i64>, ptr").count() == 6
                    && body.matches("store <2 x i64>").count() == 3
                    && body.matches("getelementptr inbounds i64,").count() == 9
                    && body.matches(", align 1").count() >= 9
                    && body.contains("and <2 x i64>")
                    && body.contains("or <2 x i64>")
                    && body.contains("xor <2 x i64>"),
                "target {target:?} missing i64x2 bitwise IR:\n{body}"
            );
        }
    }

    #[test]
    fn arm64_and_portable_i64x2_u64x2_minmax_codegen_and_run() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i64_ro = crate::types::ValType::Slice { is_mut: false, elem: Box::new(crate::types::ValType::Int(64)) };
        let u64_ro = crate::types::ValType::Slice { is_mut: false, elem: Box::new(crate::types::ValType::UInt(64)) };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "i64x2_u64x2_minmax_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "i64x2_u64x2_minmax_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(64),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("sa".into(), vec![crate::emit::LocalVar { ptr_reg: "%sa_slot".into(), ty: i64_ro.clone(), drop_tree: None }]);
            fe.vars.insert("ua".into(), vec![crate::emit::LocalVar { ptr_reg: "%ua_slot".into(), ty: u64_ro.clone(), drop_tree: None }]);

            let r1 = fe.emit_hw_intrinsic_call("hw_min_i64x2_at", &[path_arg(1, "sa"), usize_arg(2, 0)], 1).expect("smin ok");
            assert!(matches!(r1, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Int(64)));
            let r2 = fe.emit_hw_intrinsic_call("hw_max_i64x2_at", &[path_arg(3, "sa"), usize_arg(4, 2)], 2).expect("smax ok");
            assert!(matches!(r2, Some(Some(ref iv)) if iv.ty == crate::types::ValType::Int(64)));
            let r3 = fe.emit_hw_intrinsic_call("hw_min_u64x2_at", &[path_arg(5, "ua"), usize_arg(6, 0)], 3).expect("umin ok");
            assert!(matches!(r3, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(64)));
            let r4 = fe.emit_hw_intrinsic_call("hw_max_u64x2_at", &[path_arg(7, "ua"), usize_arg(8, 2)], 4).expect("umax ok");
            assert!(matches!(r4, Some(Some(ref iv)) if iv.ty == crate::types::ValType::UInt(64)));

            assert!(fe.emit_hw_intrinsic_call("hw_min_i64x2_at", &[path_arg(9, "sa")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_max_i64x2_at", &[path_arg(10, "sa")], 6).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_min_u64x2_at", &[path_arg(11, "ua")], 7).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_max_u64x2_at", &[path_arg(12, "ua")], 8).is_err());

            let body = fe.body_lines.join("\n");
            let decls = me.extern_decls.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 8, "target {target:?} must guard 4 windows (2 branches per guard)");
            assert!(
                body.matches("load <2 x i64>, ptr").count() == 4
                    && body.matches("getelementptr inbounds i64,").count() == 4
                    && body.matches(", align 1").count() >= 4
                    && body.contains("call i64 @llvm.vector.reduce.smin.v2i64(<2 x i64>")
                    && body.contains("call i64 @llvm.vector.reduce.smax.v2i64(<2 x i64>")
                    && body.contains("call i64 @llvm.vector.reduce.umin.v2i64(<2 x i64>")
                    && body.contains("call i64 @llvm.vector.reduce.umax.v2i64(<2 x i64>")
                    && decls.contains("declare i64 @llvm.vector.reduce.smin.v2i64(<2 x i64>)")
                    && decls.contains("declare i64 @llvm.vector.reduce.smax.v2i64(<2 x i64>)")
                    && decls.contains("declare i64 @llvm.vector.reduce.umin.v2i64(<2 x i64>)")
                    && decls.contains("declare i64 @llvm.vector.reduce.umax.v2i64(<2 x i64>)"),
                "target {target:?} missing i64x2/u64x2 minmax IR:\n{body}\n{decls}"
            );
        }

        // Compile and run actual Phase code through clang -O2 proving signed vs unsigned
        // cannot be swapped and OOB/usize::MAX wrap trap cleanly via fork/waitpid.
        let run_src = r#"
pub fn f_smin(buf: &[i64], off: usize) -> i64 { hw_min_i64x2_at(buf, off) }
pub fn f_smax(buf: &[i64], off: usize) -> i64 { hw_max_i64x2_at(buf, off) }
pub fn f_umin(buf: &[u64], off: usize) -> u64 { hw_min_u64x2_at(buf, off) }
pub fn f_umax(buf: &[u64], off: usize) -> u64 { hw_max_u64x2_at(buf, off) }
"#;
        let toks = phase_lexer::tokenize(0, run_src).expect("lex run_src");
        let prog = phase_parser::parse_program(&toks).expect("parse run_src");
        let hir = phase_hir::check_program(&prog).expect("hir run_src");
        let ir = crate::emit_llvm_ir(
            &prog,
            &hir,
            Target::NativeArm64,
            "i64x2_u64x2_minmax_run.ph",
        )
        .expect("emit run_src");

        let tmp = std::env::temp_dir().join(format!("phase_w41_mm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let ll = tmp.join("mod.ll");
        let drv = tmp.join("drv.c");
        let bin = tmp.join("drv");
        std::fs::write(&ll, &ir).expect("write ll");
        std::fs::write(
            &drv,
            r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct { const int64_t *ptr; int64_t len; } slice_i64;
typedef struct { const uint64_t *ptr; int64_t len; } slice_u64;

extern int64_t f_smin(slice_i64 s, uint64_t off);
extern int64_t f_smax(slice_i64 s, uint64_t off);
extern uint64_t f_umin(slice_u64 s, uint64_t off);
extern uint64_t f_umax(slice_u64 s, uint64_t off);

void phase_panic(const char *msg, int64_t line) {
    (void)msg; (void)line;
    _exit(42);
}
void phase_trap(const char *msg, const char *file, int32_t line) {
    (void)msg; (void)file; (void)line;
    _exit(42);
}
void phase_bounds_fail(int64_t idx, int64_t len, int64_t line) {
    (void)idx; (void)len; (void)line;
    _exit(42);
}

static int expect_trap_smin(slice_i64 s, uint64_t off) {
    pid_t pid = fork();
    if (pid == 0) {
        (void)f_smin(s, off);
        _exit(0);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 42;
}

static int expect_trap_umax(slice_u64 s, uint64_t off) {
    pid_t pid = fork();
    if (pid == 0) {
        (void)f_umax(s, off);
        _exit(0);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 42;
}

int main(void) {
    int64_t sa[4] = { INT64_MIN, INT64_MAX, -1, 0 };
    uint64_t ua[4] = { UINT64_MAX, 0, UINT64_MAX - 1, 1 };
    slice_i64 si = { sa, 4 };
    slice_u64 su = { ua, 4 };

    if (f_smin(si, 0) != INT64_MIN) return 1;
    if (f_smax(si, 0) != INT64_MAX) return 2;
    if (f_smin(si, 2) != -1) return 3;
    if (f_smax(si, 2) != 0) return 4;

    if (f_umin(su, 0) != 0) return 5;
    if (f_umax(su, 0) != UINT64_MAX) return 6;
    if (f_umin(su, 2) != 1) return 7;
    if (f_umax(su, 2) != UINT64_MAX - 1) return 8;

    /* Same bit pattern {-1, 0} as signed vs {UINT64_MAX, 0} as unsigned must differ. */
    uint64_t mix_u[2] = { UINT64_MAX, 0 };
    int64_t mix_s[2] = { -1, 0 };
    slice_u64 smu = { mix_u, 2 };
    slice_i64 sms = { mix_s, 2 };
    if (f_smin(sms, 0) != -1 || f_smax(sms, 0) != 0) return 9;
    if (f_umin(smu, 0) != 0 || f_umax(smu, 0) != UINT64_MAX) return 10;

    if (!expect_trap_smin(si, 3)) return 11;
    if (!expect_trap_smin(si, UINT64_MAX)) return 12;
    if (!expect_trap_umax(su, 3)) return 13;
    if (!expect_trap_umax(su, UINT64_MAX)) return 14;
    return 0;
}
"#,
        )
        .expect("write drv.c");
        let status = std::process::Command::new("clang")
            .args(["-O2", ll.to_str().unwrap(), drv.to_str().unwrap(), "-o", bin.to_str().unwrap()])
            .status()
            .expect("clang compile");
        assert!(status.success(), "clang -O2 failed for w41 i64x2/u64x2 minmax");
        let run = std::process::Command::new(&bin).status().expect("run drv");
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(run.success(), "w41 i64x2/u64x2 minmax runtime driver failed: {run:?}");
    }

    #[test]
    fn arm64_and_portable_i8x16_bitwise_codegen_and_run() {
        let src = "fn main() -> i32 { 0 }";
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = phase_parser::parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");

        let sp = phase_lexer::Span { file_id: 0, start: 0, end: 0, line: 1, col: 1 };
        let path_arg = |id: u32, name: &str| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Path(phase_ast::Path {
                    segments: vec![name.to_string()],
                    span: sp,
                }),
                span: sp,
            },
            span: sp,
        };
        let usize_arg = |id: u32, v: u64| phase_ast::Arg {
            id: phase_ast::NodeId(id),
            name: None,
            value: phase_ast::Expr {
                id: phase_ast::NodeId(id + 100),
                kind: phase_ast::ExprKind::Literal(phase_ast::Literal::Int {
                    value: v as u128,
                    suffix: Some("usize".into()),
                    raw: format!("{v}usize"),
                }),
                span: sp,
            },
            span: sp,
        };
        let i8_rw = crate::types::ValType::Slice { is_mut: true, elem: Box::new(crate::types::ValType::Int(8)) };
        let i8_ro = crate::types::ValType::Slice { is_mut: false, elem: Box::new(crate::types::ValType::Int(8)) };

        for target in [Target::NativeArm64, Target::X86_64, Target::Wasm32] {
            let mut me = crate::emit::ModuleEmitter::new(
                target,
                "i8x16_bitwise_test.ph",
                false,
                0,
                None,
                None,
                false,
                false,
            );
            me.emit_runtime_decls();
            let mut fe = crate::emit::FnEmitter {
                mod_emit: &mut me,
                hir: &hir,
                fn_name: "i8x16_bitwise_test".to_string(),
                fn_ret_ty: crate::types::ValType::Int(8),
                type_subst: std::collections::HashMap::new(),
                entry_allocas: Vec::new(),
                body_lines: Vec::new(),
                cur_bb: "entry".to_string(),
                bb_terminated: false,
                reg_counter: 0,
                bb_counter: 0,
                vars: std::collections::HashMap::new(),
                scopes: Vec::new(),
                expr_vals: std::collections::HashMap::new(),
                temp_drop_trees: std::collections::HashMap::new(),
                in_contract: false, promises: Vec::new(),
                is_user_main: false,
                in_fast_math: false,
                in_par_thunk: false,
                hoisted_region_ptrs: std::collections::HashMap::new(),
                fn_reassigned_vars: std::collections::HashSet::new(),
                fn_header_reassigned_vars: std::collections::HashSet::new(),
                proven_upper_bounds: std::collections::HashMap::new(),
                proven_min_slice_lens: std::collections::HashMap::new(),
                proven_const_u64: std::collections::HashMap::new(),
                proven_var_const_lt: std::collections::HashMap::new(),
                proven_sub_const: std::collections::HashMap::new(),
                proven_var_window: std::collections::HashMap::new(),
                proven_len_sum_ge: std::collections::HashSet::new(),
                proven_inbounds_slices: std::collections::HashMap::new(),
                proven_plus1_slices: std::collections::HashMap::new(),
                proven_var_lt: std::collections::HashMap::new(),
                proven_var_interior: std::collections::HashMap::new(),
                proven_mul_vars: std::collections::HashMap::new(),
                proven_mul3_vars: std::collections::HashMap::new(),
                proven_3d_idx: std::collections::HashMap::new(),
                tensor_static_dims: std::collections::HashMap::new(),
                closure_ast_bindings: std::collections::HashMap::new(),
                ad_region_override: None,
                fn_loop_hints: crate::emit::LoopOptHints::default(),
                active_qregime: crate::emit::QuantumRegime::DefaultDense,
                clifford_rng_alloca: None,
                hoisted_wv_calls: std::collections::HashMap::new(),
                wuffs_bce: crate::emit::wuffs_bce::WuffsBceState::new(),
                const_eval_depth: 0,
                slice_ptr_roots: std::collections::HashMap::new(),
                slot_slice_roots: std::collections::HashMap::new(),
                struct_param_roots: std::collections::HashMap::new(),
                slot_struct_param_roots: std::collections::HashMap::new(),
                next_alloc_root: 0,
            };
            fe.vars.insert("d".into(), vec![crate::emit::LocalVar { ptr_reg: "%d_slot".into(), ty: i8_rw.clone(), drop_tree: None }]);
            fe.vars.insert("a".into(), vec![crate::emit::LocalVar { ptr_reg: "%a_slot".into(), ty: i8_ro.clone(), drop_tree: None }]);
            fe.vars.insert("b".into(), vec![crate::emit::LocalVar { ptr_reg: "%b_slot".into(), ty: i8_ro.clone(), drop_tree: None }]);

            assert!(matches!(fe.emit_hw_intrinsic_call("hw_not_i8x16_at", &[path_arg(1, "d"), usize_arg(2, 0), path_arg(3, "a"), usize_arg(4, 16)], 1).expect("not ok"), Some(None)));
            assert!(matches!(fe.emit_hw_intrinsic_call("hw_and_i8x16_at", &[path_arg(5, "d"), usize_arg(6, 0), path_arg(7, "a"), usize_arg(8, 0), path_arg(9, "b"), usize_arg(10, 16)], 2).expect("and ok"), Some(None)));
            assert!(matches!(fe.emit_hw_intrinsic_call("hw_or_i8x16_at", &[path_arg(11, "d"), usize_arg(12, 16), path_arg(13, "a"), usize_arg(14, 0), path_arg(15, "b"), usize_arg(16, 0)], 3).expect("or ok"), Some(None)));
            assert!(matches!(fe.emit_hw_intrinsic_call("hw_xor_i8x16_at", &[path_arg(17, "d"), usize_arg(18, 0), path_arg(19, "a"), usize_arg(20, 16), path_arg(21, "b"), usize_arg(22, 16)], 4).expect("xor ok"), Some(None)));

            assert!(fe.emit_hw_intrinsic_call("hw_not_i8x16_at", &[path_arg(23, "d")], 5).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_and_i8x16_at", &[path_arg(24, "d")], 6).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_or_i8x16_at", &[path_arg(25, "d")], 7).is_err());
            assert!(fe.emit_hw_intrinsic_call("hw_xor_i8x16_at", &[path_arg(26, "d")], 8).is_err());

            let body = fe.body_lines.join("\n");
            assert_eq!(body.matches("hw_win_oob").count(), 22, "target {target:?} must guard 11 windows (2 branches per guard)");
            assert!(
                body.matches("load <16 x i8>, ptr").count() == 7
                    && body.matches("store <16 x i8>").count() == 4
                    && body.matches("getelementptr inbounds i8,").count() == 11
                    && body.matches(", align 1").count() >= 11
                    && body.contains("and <16 x i8>")
                    && body.contains("or <16 x i8>")
                    && body.contains("xor <16 x i8>")
                    && body.contains("i8 -1"),
                "target {target:?} missing i8x16 bitwise IR:\n{body}"
            );
        }

        let run_src = r#"
pub fn f_not(dst: &mut [i8], dst_off: usize, src: &[i8], src_off: usize) { hw_not_i8x16_at(dst, dst_off, src, src_off) }
pub fn f_and(dst: &mut [i8], dst_off: usize, a: &[i8], a_off: usize, b: &[i8], b_off: usize) { hw_and_i8x16_at(dst, dst_off, a, a_off, b, b_off) }
pub fn f_or(dst: &mut [i8], dst_off: usize, a: &[i8], a_off: usize, b: &[i8], b_off: usize) { hw_or_i8x16_at(dst, dst_off, a, a_off, b, b_off) }
pub fn f_xor(dst: &mut [i8], dst_off: usize, a: &[i8], a_off: usize, b: &[i8], b_off: usize) { hw_xor_i8x16_at(dst, dst_off, a, a_off, b, b_off) }
"#;
        let toks = phase_lexer::tokenize(0, run_src).expect("lex run_src");
        let prog = phase_parser::parse_program(&toks).expect("parse run_src");
        let hir = phase_hir::check_program(&prog).expect("hir run_src");
        let ir = crate::emit_llvm_ir(&prog, &hir, Target::NativeArm64, "i8x16_bitwise_run.ph").expect("emit run_src");

        let tmp = std::env::temp_dir().join(format!("phase_w42_i8bw_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let ll = tmp.join("mod.ll");
        let drv = tmp.join("drv.c");
        let bin = tmp.join("drv");
        std::fs::write(&ll, &ir).expect("write ll");
        std::fs::write(
            &drv,
            r#"
#include <stdint.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct { int8_t *ptr; int64_t len; } slice_i8_mut;
typedef struct { const int8_t *ptr; int64_t len; } slice_i8;

extern void f_not(slice_i8_mut d, uint64_t doff, slice_i8 s, uint64_t soff);
extern void f_and(slice_i8_mut d, uint64_t doff, slice_i8 a, uint64_t aoff, slice_i8 b, uint64_t boff);
extern void f_or(slice_i8_mut d, uint64_t doff, slice_i8 a, uint64_t aoff, slice_i8 b, uint64_t boff);
extern void f_xor(slice_i8_mut d, uint64_t doff, slice_i8 a, uint64_t aoff, slice_i8 b, uint64_t boff);

void phase_trap(const char *msg, const char *file, int32_t line) {
    (void)msg; (void)file; (void)line;
    _exit(42);
}

static int expect_trap_not(slice_i8_mut d, uint64_t doff, slice_i8 s, uint64_t soff) {
    pid_t pid = fork();
    if (pid == 0) { f_not(d, doff, s, soff); _exit(0); }
    int st = 0; waitpid(pid, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 42;
}

static int expect_trap_xor(slice_i8_mut d, uint64_t doff, slice_i8 a, uint64_t aoff, slice_i8 b, uint64_t boff) {
    pid_t pid = fork();
    if (pid == 0) { f_xor(d, doff, a, aoff, b, boff); _exit(0); }
    int st = 0; waitpid(pid, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 42;
}

int main(void) {
    int8_t a[16] = { -128, -1, 0, 127, -42, 42, -100, 100, -1, -128, 15, -16, 1, -2, 85, -86 };
    int8_t b[16] = { -1, -128, 127, 0, 15, -16, 127, -128, 0, -1, -1, 15, -1, 1, -86, 85 };
    int8_t d[16] = { 0 };
    slice_i8_mut sd = { d, 16 };
    slice_i8 sa = { a, 16 };
    slice_i8 sb = { b, 16 };

    f_not(sd, 0, sa, 0);
    for (int i = 0; i < 16; i++) if (d[i] != (int8_t)(~a[i])) return 1;
    f_and(sd, 0, sa, 0, sb, 0);
    for (int i = 0; i < 16; i++) if (d[i] != (int8_t)(a[i] & b[i])) return 2;
    f_or(sd, 0, sa, 0, sb, 0);
    for (int i = 0; i < 16; i++) if (d[i] != (int8_t)(a[i] | b[i])) return 3;
    f_xor(sd, 0, sa, 0, sb, 0);
    for (int i = 0; i < 16; i++) if (d[i] != (int8_t)(a[i] ^ b[i])) return 4;

    if (!expect_trap_not(sd, 1, sa, 0)) return 5;
    if (!expect_trap_not(sd, 0, sa, UINT64_MAX)) return 6;
    if (!expect_trap_xor(sd, 0, sa, 0, sb, 1)) return 7;
    if (!expect_trap_xor(sd, UINT64_MAX, sa, 0, sb, 0)) return 8;
    return 0;
}
"#,
        )
        .expect("write drv.c");
        let status = std::process::Command::new("clang")
            .args(["-O2", ll.to_str().unwrap(), drv.to_str().unwrap(), "-o", bin.to_str().unwrap()])
            .status()
            .expect("clang compile");
        assert!(status.success(), "clang -O2 failed for w42 i8x16 bitwise");
        let run = std::process::Command::new(&bin).status().expect("run drv");
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(run.success(), "w42 i8x16 bitwise runtime driver failed: {run:?}");
    }
}
