use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn phasec_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_phasec"))
}

fn assert_no_crash_or_panic(label: &str, output: &std::process::Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let code = output.status.code();
    assert!(
        code.is_some(),
        "case '{label}' terminated by signal! stderr={stderr}"
    );
    assert_ne!(
        code,
        Some(101),
        "case '{label}' exited with Rust panic code 101! stderr={stderr}"
    );
    assert!(
        !stderr.contains("panicked at") && !stdout.contains("panicked at"),
        "case '{label}' contained panic text! stderr={stderr}\nstdout={stdout}"
    );
}

#[derive(Clone)]
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn build_adversarial_corpus() -> Vec<(String, String)> {
    let mut cases: Vec<(String, String)> = Vec::new();

    let seeds = [
        "fn main() -> i64 { return 0; }",
        "fn add(a: i64, b: i64) -> i64 requires a >= 0 && b >= 0 { return a + b; }",
        "fn f() -> i64 { region r { let s: &mut [i64] = alloc<i64>(16) in r; s[0] = 42; return s[0]; } }",
        "fn g(n: usize) -> i64 { let mut acc: i64 = 0; for i in 0..n { acc = acc + (i as i64); } return acc; }",
        "fn h(x: i64) -> i64 { if x > 0 { return x; } else { return -x; } }",
        "fn p() -> i64 { let mut s: i64 = 0; region r { let a: &mut [i64] = alloc<i64>(8) in r; par for i in 0..8 { a[i] = i as i64; } s = a[3]; } return s; }",
    ];

    // 1. Systematic prefix truncations of valid Phase programs.
    for (si, src) in seeds.iter().enumerate() {
        let bytes = src.as_bytes();
        let mut step = 1;
        while step < bytes.len() {
            let cut = &src[..step];
            cases.push((format!("trunc_s{si}_len{step}"), cut.to_string()));
            step += std::cmp::max(1, bytes.len() / 10);
        }
    }

    // 2. Targeted parser, lexer, typechecker, and verifier edge cases.
    let edge_cases = [
        ("empty", ""),
        ("whitespace_only", "   \n\t\r\n  "),
        ("comment_only", "// unclosed thought\n/* unclosed block"),
        ("unclosed_string", "fn main() -> i64 { let s = \"abc; return 0; }"),
        ("bad_escape", "fn main() -> i64 { let s = \"\\xZZ\\q\"; return 0; }"),
        ("huge_int", "fn main() -> i64 { return 999999999999999999999999999999999999999; }"),
        ("neg_overflow", "fn main() -> i64 { return -9223372036854775809; }"),
        ("huge_shift", "fn main() -> i64 { return 1 << 999999; }"),
        ("div_zero_lit", "fn main() -> i64 { return 1 / 0; }"),
        ("bad_hex", "fn main() -> i64 { return 0xZZZZ; }"),
        ("bad_bin", "fn main() -> i64 { return 0b10203; }"),
        ("bad_float", "fn main() -> f64 { return 1.2.3.4e++; }"),
        ("missing_brace_semi", "fn eval_is_prime(n: i64) -> i64;"),
        ("dup_fn", "fn f() -> i64 { return 1; } fn f() -> i64 { return 2; }"),
        ("dup_param", "fn f(a: i64, a: i64) -> i64 { return a; }"),
        ("self_type_cycle", "struct A { b: A } fn main() -> i64 { return 0; }"),
        ("unknown_attr", "#nonexistent_attr(1, 2, 3)\nfn main() -> i64 { return 0; }"),
        ("malformed_requires", "fn f(x: i64) -> i64 requires { return x; }"),
        ("deep_parens", &"(".repeat(64).chars().chain(std::iter::once('1')).chain(")".repeat(64).chars()).collect::<String>()),
        ("deep_blocks", &format!("fn main() -> i64 {{ {} 0 {} }}", "{ ".repeat(48), " }".repeat(48))),
        ("region_escape", "fn main() -> i64 { let mut p: i64 = 0; region r { let s: &mut [i64] = alloc<i64>(4) in r; p = s[10]; } return p; }"),
        ("bad_par_for", "fn main() -> i64 { par for i in 0.. { return i; } return 0; }"),
        ("bad_tokens", "@@@ $$$ ~~~ ``` ??? ;;; :::"),
        ("unicode_ident", "fn f() -> i64 { let x = 1; // café 日本語\n return x; }"),
        ("nul_byte_comment", "// \0\0\0\nfn main() -> i64 { return 0; }"),
        ("empty_match", "fn main() -> i64 { match 0 {} }"),
        ("dangling_else", "fn main() -> i64 { else { return 1; } }"),
        ("triple_arrow", "fn f() -> -> -> i64 { return 0; }"),
        ("nested_generics", "fn f(x: &&&mut [][i64]) -> i64 { return 0; }"),
        ("zero_alloc_region", "fn main() -> i64 { region r { let a: &mut [i64] = alloc<i64>(0) in r; return a[0]; } }"),
        ("bad_cast", "fn main() -> i64 { return (1 as NoSuchType); }"),
        ("recursive_no_base", "fn inf(x: i64) -> i64 { return inf(x + 1); } fn main() -> i64 { return 0; }"),
    ];

    for (name, src) in edge_cases {
        cases.push((name.to_string(), src.to_string()));
    }

    // 3. Seeded token-mutation fuzz cases.
    let vocab = [
        "fn", "let", "mut", "return", "if", "else", "for", "par", "in", "while", "region",
        "alloc<i64>", "requires", "ensures", "i64", "usize", "f64", "bool", "main", "x", "y",
        "0", "1", "-1", "42", "999999999", "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>",
        "==", "!=", "<=", ">=", "&&", "||", "(", ")", "{", "}", "[", "]", ";", ":", ",", "->",
        "..", "=", "as", "struct", "#test",
    ];
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    for i in 0..64 {
        let len = 4 + rng.next_usize(28);
        let mut s = String::new();
        for _ in 0..len {
            s.push_str(vocab[rng.next_usize(vocab.len())]);
            s.push(' ');
        }
        cases.push((format!("mut_fuzz_{i:02}"), s));
    }

    cases
}

#[test]
fn test_fuzz_phasec_check_never_panics_on_adversarial_corpus() {
    let phasec = phasec_bin();
    let tmp = tempfile::tempdir().expect("tempdir");
    let cases = build_adversarial_corpus();
    assert!(cases.len() >= 120, "expected >=120 fuzz cases, got {}", cases.len());

    let mut clean_ok = 0usize;
    let mut clean_err = 0usize;

    for (i, (label, src)) in cases.iter().enumerate() {
        let path = tmp.path().join(format!("fuzz_{i:03}.ph"));
        fs::write(&path, src).expect("write fuzz file");
        let out = Command::new(&phasec)
            .args(["check", path.to_str().unwrap()])
            .output()
            .expect("run phasec check");
        assert_no_crash_or_panic(label, &out);
        if out.status.success() {
            clean_ok += 1;
        } else {
            clean_err += 1;
        }
    }

    eprintln!(
        "FUZZ_CHECK_SUMMARY total={} ok={} rejected={}",
        cases.len(),
        clean_ok,
        clean_err
    );
    assert!(clean_err > 0, "fuzzer should exercise rejection paths");
}

#[test]
fn test_fuzz_phasec_fmt_idempotence_and_check_roundtrip() {
    let phasec = phasec_bin();
    let tmp = tempfile::tempdir().expect("tempdir");

    let programs = [
        ("arith", "fn mix(a:i64,b:i64)->i64{let x:i64=(a+b)*3-(a&b);return x^17;}\nfn main()->i64{print_i64(mix(12,7));return 0;}\n"),
        ("loops", "fn sum_sq(n:usize)->i64{let mut s:i64=0;for i in 0..n{let v:i64=i as i64;s=s+v*v;}return s;}\nfn main()->i64{print_i64(sum_sq(16));return 0;}\n"),
        ("region_slice", "fn work()->i64{let mut acc:i64=0;region r{let a:&mut[i64]=alloc<i64>(16)in r;for i in 0..16{a[i]=(i as i64)*2;}for i in 0..16{acc=acc+a[i];}};return acc;}\nfn main()->i64{print_i64(work());return 0;}\n"),
    ];

    for (name, src) in programs {
        let p = tmp.path().join(format!("{name}.ph"));
        fs::write(&p, src).expect("write src");

        let out1 = Command::new(&phasec)
            .args(["fmt", p.to_str().unwrap()])
            .output()
            .expect("fmt pass 1");
        assert_no_crash_or_panic(&format!("fmt1_{name}"), &out1);
        assert!(out1.status.success(), "fmt1 failed for {name}: {}", String::from_utf8_lossy(&out1.stderr));
        let formatted1 = fs::read_to_string(&p).expect("read formatted1");

        let out2 = Command::new(&phasec)
            .args(["fmt", p.to_str().unwrap()])
            .output()
            .expect("fmt pass 2");
        assert_no_crash_or_panic(&format!("fmt2_{name}"), &out2);
        assert!(out2.status.success(), "fmt2 failed for {name}");
        let formatted2 = fs::read_to_string(&p).expect("read formatted2");

        assert_eq!(formatted1, formatted2, "phasec fmt not idempotent for {name}");

        let chk = Command::new(&phasec)
            .args(["check", p.to_str().unwrap()])
            .output()
            .expect("check after fmt");
        assert_no_crash_or_panic(&format!("chk_after_fmt_{name}"), &chk);
        assert!(chk.status.success(), "phasec check failed after fmt for {name}: {}", String::from_utf8_lossy(&chk.stderr));
    }
}

#[test]
fn test_differential_opt_level_o0_vs_o3_bit_exact() {
    let phasec = phasec_bin();
    let tmp = tempfile::tempdir().expect("tempdir");

    let programs: &[(&str, &str)] = &[
        (
            "egraph_bitwise_reassoc",
            r#"
fn mix(x: i64) -> i64 {
    let a: i64 = ((x + 7) + 11) - 5;
    let b: i64 = (a & 65535) & 4095;
    let c: i64 = (b << 2) << 1;
    let d: i64 = (c ^ 91) ^ 91;
    let e: i64 = (d * 2) * 3;
    return e + 0 - 0;
}
fn main() -> i64 {
    let mut acc: i64 = 0;
    for i in 0..256 {
        acc = acc + mix(i as i64);
    }
    print_i64(acc);
    return 0;
}
"#,
        ),
        (
            "affine_2d_slice_region",
            r#"
fn grid_sum(rows: usize, cols: usize) -> i64 {
    let total: usize = rows * cols;
    let mut acc: i64 = 0;
    region r {
        let g: &mut [i64] = alloc<i64>(total) in r;
        for i in 0..rows {
            for j in 0..cols {
                g[i * cols + j] = (i as i64) * 5 + (j as i64) * 3;
            }
        }
        for i in 0..rows {
            let base: usize = i * cols;
            for j in 0..cols {
                acc = acc + g[base + j];
            }
        }
    }
    return acc;
}
fn main() -> i64 {
    print_i64(grid_sum(16, 12));
    return 0;
}
"#,
        ),
        (
            "recursion_and_branching",
            r#"
fn fib_like(n: i64) -> i64 {
    if n <= 1 {
        return n;
    }
    return fib_like(n - 1) + fib_like(n - 2);
}
fn main() -> i64 {
    print_i64(fib_like(18));
    return 0;
}
"#,
        ),
        (
            "par_for_vs_serial",
            r#"
fn run_both() -> i64 {
    let n: usize = 128;
    let mut s_serial: i64 = 0;
    let mut s_par: i64 = 0;
    region r {
        let a: &mut [i64] = alloc<i64>(n) in r;
        let b: &mut [i64] = alloc<i64>(n) in r;
        for i in 0..n {
            let v: i64 = (i as i64) * 7 + 3;
            a[i] = v * v - v;
        }
        par for i in 0..n {
            let v: i64 = (i as i64) * 7 + 3;
            b[i] = v * v - v;
        }
        for i in 0..n {
            s_serial = s_serial + a[i];
            s_par = s_par + b[i];
        }
    }
    print_i64(s_serial);
    print_i64(s_par);
    if s_serial != s_par {
        return 2;
    }
    return 0;
}
fn main() -> i64 {
    return run_both();
}
"#,
        ),
        (
            "f64_arithmetic",
            r#"
fn poly_sum(n: usize) -> i64 {
    let mut acc: f64 = 0.0;
    for i in 0..n {
        let x: f64 = (i as f64) * 0.25;
        acc = acc + (x * x + 1.5 * x - 0.5);
    }
    return (acc * 100.0) as i64;
}
fn main() -> i64 {
    print_i64(poly_sum(64));
    return 0;
}
"#,
        ),
    ];

    for (name, src) in programs {
        let ph_path = tmp.path().join(format!("{name}.ph"));
        let bin_o0 = tmp.path().join(format!("{name}_o0"));
        let bin_o3 = tmp.path().join(format!("{name}_o3"));
        fs::write(&ph_path, src).expect("write diff program");

        for (opt, bin) in [("0", &bin_o0), ("3", &bin_o3)] {
            let build = Command::new(&phasec)
                .args([
                    "build",
                    ph_path.to_str().unwrap(),
                    "--opt-level",
                    opt,
                    "-o",
                    bin.to_str().unwrap(),
                ])
                .output()
                .expect("run phasec build");
            assert_no_crash_or_panic(&format!("build_{name}_O{opt}"), &build);
            assert!(
                build.status.success(),
                "build {name} -O{opt} failed: {}",
                String::from_utf8_lossy(&build.stderr)
            );
        }

        let run_o0 = Command::new(&bin_o0).output().expect("run O0 binary");
        let run_o3 = Command::new(&bin_o3).output().expect("run O3 binary");
        assert_no_crash_or_panic(&format!("run_{name}_O0"), &run_o0);
        assert_no_crash_or_panic(&format!("run_{name}_O3"), &run_o3);
        assert_eq!(run_o0.status.code(), Some(0), "{name} -O0 exit != 0");
        assert_eq!(run_o3.status.code(), Some(0), "{name} -O3 exit != 0");
        assert_eq!(
            run_o0.stdout,
            run_o3.stdout,
            "O0 vs O3 stdout mismatch for {name}: O0={:?} O3={:?}",
            String::from_utf8_lossy(&run_o0.stdout),
            String::from_utf8_lossy(&run_o3.stdout)
        );
    }
}

#[test]
fn test_differential_check_rejection_matches_build_rejection() {
    let phasec = phasec_bin();
    let tmp = tempfile::tempdir().expect("tempdir");

    let bad_programs = [
        ("syntax_semi", "fn eval_is_prime(n: i64) -> i64;"),
        ("type_err", "fn main() -> i64 { return \"oops\"; }"),
        ("undef_var", "fn main() -> i64 { return missing_var; }"),
    ];

    for (name, src) in bad_programs {
        let ph_path = tmp.path().join(format!("{name}.ph"));
        let bin_path = tmp.path().join(format!("{name}_bin"));
        fs::write(&ph_path, src).expect("write bad file");

        let chk = Command::new(&phasec)
            .args(["check", ph_path.to_str().unwrap()])
            .output()
            .expect("phasec check");
        assert_no_crash_or_panic(&format!("chk_{name}"), &chk);
        assert!(!chk.status.success(), "expected check failure for {name}");

        let bld = Command::new(&phasec)
            .args(["build", ph_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()])
            .output()
            .expect("phasec build");
        assert_no_crash_or_panic(&format!("bld_{name}"), &bld);
        assert!(!bld.status.success(), "expected build failure for {name}");
    }
}
