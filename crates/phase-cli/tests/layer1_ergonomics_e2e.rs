use std::fs;
use std::process::Command;

fn phasec_bin() -> &'static str {
    env!("CARGO_BIN_EXE_phasec")
}

#[test]
fn layer1_impl_methods_index_destructure_println_ensure_and_tensor_coerce_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("layer1_pos.ph");
    let exe_path = tmp.path().join("layer1_pos");
    let src = r#"
struct BoxPair {
  pub a: i64,
  pub b: i64,
}
impl BoxPair {
  pub fn add(&mut self, da: i64, db: i64) {
    self.a += da
    self.b += db
  }
  pub fn total(&self) -> i64 {
    self.a + self.b
  }
  pub fn index(&self, idx: i64) -> i64 {
    if idx == 0 { self.a } else { self.b }
  }
  pub fn checked_add(&self, d: i64) -> i64
    requires d >= 0
  {
    self.a + d
  }
}

fn sum_i64_slice(xs: &[i64]) -> i64 {
  let mut acc = 0
  for x in xs { acc += x }
  acc
}

fn main() -> i32 {
  let mut p = BoxPair(10, 20)
  p.add(3, 4)
  ensure(p.total() == 37, "bad total")

  let t = tensor<i64>[3](5)
  let [mut x, y, _] = t
  x += 2
  ensure(x == 7 && y == 5, "bad destructure")

  let mut loops = 0
  for _ in 0..4 { loops += 1 }
  ensure(loops == 4, "bad wildcard loop")

  let mut v = vec()
  v.push(11)
  v.push(22)
  let mut total = p[0] + p[1] + p.checked_add(3) + sum_i64_slice(t) + v[0] + v[1] + loops
  println(total)
  println(t.join(":"))
  0i32
}
"#;
    fs::write(&src_path, src).expect("write src");

    let ver = Command::new(phasec_bin())
        .args(["verify", "--format", "json"])
        .arg(&src_path)
        .output()
        .expect("run verify");
    assert!(
        ver.status.success(),
        "verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );
    let vjson: serde_json::Value = serde_json::from_slice(&ver.stdout).expect("json");
    assert_eq!(vjson["ok"], true);
    assert_eq!(vjson["unproven_contracts"].as_array().unwrap().len(), 0);

    let bld = Command::new(phasec_bin())
        .args(["build", "--opt-level", "3"])
        .arg(&src_path)
        .arg("-o")
        .arg(&exe_path)
        .output()
        .expect("run build");
    assert!(
        bld.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&bld.stderr)
    );

    let run = Command::new(&exe_path).output().expect("run exe");
    assert!(run.status.success());
    // p[0]=13, p[1]=24, p.checked_add(3)=16, sum_i64_slice=15, v[0]+v[1]=33, loops=4 => 105
    assert_eq!(String::from_utf8_lossy(&run.stdout), "105\n5:5:5\n");
}

#[test]
fn layer1_ensure_fails_closed_and_feeds_verifier_facts() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Runtime fail-closed: rc=2, stdout=0 B, stderr exact reason
    let fail_src = tmp.path().join("ens_fail.ph");
    let fail_exe = tmp.path().join("ens_fail");
    fs::write(
        &fail_src,
        "let x = -1\nensure(x > 0, \"must be positive\")\nprintln(\"unreachable\")\n",
    )
    .expect("write");
    let bld = Command::new(phasec_bin())
        .args(["build"])
        .arg(&fail_src)
        .arg("-o")
        .arg(&fail_exe)
        .output()
        .expect("build");
    assert!(bld.status.success());
    let run = Command::new(&fail_exe).output().expect("run");
    assert_eq!(run.status.code(), Some(2));
    assert!(run.stdout.is_empty(), "stdout must be 0 B on fail-closed");
    assert_eq!(String::from_utf8_lossy(&run.stderr), "must be positive\n");

    // 2. Verifier propagates ensure(cond, msg) as a proven path fact for downstream requires
    let proof_src = tmp.path().join("ens_proof.ph");
    fs::write(
        &proof_src,
        r#"
fn need_pos(x: i64) -> i64
  requires x > 0
{ x }
fn main() -> i32 {
  let x = 5
  ensure(x > 0, "bad")
  let _ = need_pos(x)
  0i32
}
"#,
    )
    .expect("write");
    let ver = Command::new(phasec_bin())
        .args(["verify", "--format", "json"])
        .arg(&proof_src)
        .output()
        .expect("verify");
    assert!(ver.status.success());
    let vjson: serde_json::Value = serde_json::from_slice(&ver.stdout).expect("json");
    assert_eq!(vjson["ok"], true);
    assert_eq!(vjson["unproven_contracts"].as_array().unwrap().len(), 0);
}

#[test]
fn layer1_negative_safety_guards_reject_aliasing_immut_and_bad_requires() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Calling &mut self method on immutable binding -> E_IMMUT_BORROW + machine_applicable edit
    let immut = tmp.path().join("neg_immut.ph");
    fs::write(&immut, "let v = vec()\nv.push(1)\n").expect("write");
    let chk = Command::new(phasec_bin())
        .args(["check", "--format", "json"])
        .arg(&immut)
        .output()
        .expect("check");
    let d: serde_json::Value = serde_json::from_slice(&chk.stdout).expect("json");
    assert_eq!(d["ok"], false);
    assert_eq!(d["diagnostics"][0]["code"], "E_IMMUT_BORROW");
    assert!(
        !d["diagnostics"][0]["edits"].as_array().unwrap().is_empty(),
        "immutable receiver borrow should emit structured fix-it"
    );

    // 2. Receiver + arg aliasing (`s.sort_pairs(&mut s)`) -> E_BORROW_ALIAS
    let alias = tmp.path().join("neg_alias.ph");
    fs::write(&alias, "let mut s = vec()\ns.push(1)\ns.sort_pairs(&mut s)\n").expect("write");
    let chk = Command::new(phasec_bin())
        .args(["check", "--format", "json"])
        .arg(&alias)
        .output()
        .expect("check");
    let d: serde_json::Value = serde_json::from_slice(&chk.stdout).expect("json");
    assert_eq!(d["ok"], false);
    assert_eq!(d["diagnostics"][0]["code"], "E_BORROW_ALIAS");

    // 3. Assigning to an element of a type with its own `index` and no `set` -> E_IMMUT_ASSIGN.
    // (`v[0] = 2` on a `vec()` stands for `v.set(0, 2)`, see beginner_lists_e2e.)
    let idx_asgn = tmp.path().join("neg_idx_assign.ph");
    let own = "struct Row { a: i64 }\nfn Row__index(r: &Row, i: usize) -> i64 { r.a + i as i64 }\nfn main() {\n  let mut v = Row { a: 1 }\n  v[0] = 2\n}\n";
    fs::write(&idx_asgn, own).expect("write");
    let chk = Command::new(phasec_bin())
        .args(["check", "--format", "json"])
        .arg(&idx_asgn)
        .output()
        .expect("check");
    let d: serde_json::Value = serde_json::from_slice(&chk.stdout).expect("json");
    assert_eq!(d["ok"], false);
    assert_eq!(d["diagnostics"][0]["code"], "E_IMMUT_ASSIGN");

    // 4. tensor<i64> MUST NOT auto-coerce to &mut [i64]
    let mut_coerce = tmp.path().join("neg_mut_coerce.ph");
    fs::write(
        &mut_coerce,
        "fn w(xs: &mut [i64]) {}\nfn main() -> i32 { let mut t = tensor<i64>[2](0)\n w(t)\n 0i32 }\n",
    )
    .expect("write");
    let chk = Command::new(phasec_bin())
        .args(["check", "--format", "json"])
        .arg(&mut_coerce)
        .output()
        .expect("check");
    let d: serde_json::Value = serde_json::from_slice(&chk.stdout).expect("json");
    assert_eq!(d["ok"], false);
    assert_eq!(d["diagnostics"][0]["code"], "E_TYPE_MISMATCH");

    // 5. println(non_formattable) MUST fail closed with E_FORMAT_TYPE
    let bad_fmt = tmp.path().join("neg_fmt.ph");
    fs::write(&bad_fmt, "let t = tensor<f32>[2](0.0f32)\nprintln(t)\n").expect("write");
    let chk = Command::new(phasec_bin())
        .args(["check", "--format", "json"])
        .arg(&bad_fmt)
        .output()
        .expect("check");
    let d: serde_json::Value = serde_json::from_slice(&chk.stdout).expect("json");
    assert_eq!(d["ok"], false);
    assert_eq!(d["diagnostics"][0]["code"], "E_FORMAT_TYPE");

    // 6. A method call that plainly breaks `requires` is refused by `check`, and by `verify` too
    let broken = tmp.path().join("neg_broken.ph");
    fs::write(
        &broken,
        "struct S { pub n: i64 }\nimpl S { pub fn f(&self, x: i64) -> i64 requires x > 0 { self.n + x } }\nfn main() -> i32 { let s = S(1)\n let _ = s.f(-3)\n 0i32 }\n",
    )
    .expect("write");
    for cmd in ["check", "verify"] {
        let out = Command::new(phasec_bin())
            .args([cmd, "--format", "json"])
            .arg(&broken)
            .output()
            .expect(cmd);
        let d: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(d["ok"], false, "{cmd}");
        assert_eq!(d["diagnostics"][0]["code"], "E_BROKEN_REQUIRES", "{cmd}");
    }

    // 7. One that only might break it MUST be caught by `phasec verify`
    let bad_req = tmp.path().join("neg_req.ph");
    fs::write(
        &bad_req,
        "struct S { pub n: i64 }\nimpl S { pub fn f(&self, x: i64) -> i64 requires x > 0 { self.n + x } }\nfn g(s: &S, x: i64) -> i64 { s.f(x) }\nfn main() -> i32 { let s = S(1)\n let _ = g(&s, -3)\n 0i32 }\n",
    )
    .expect("write");
    let ver = Command::new(phasec_bin())
        .args(["verify", "--format", "json"])
        .arg(&bad_req)
        .output()
        .expect("verify");
    let d: serde_json::Value = serde_json::from_slice(&ver.stdout).expect("json");
    assert_eq!(d["ok"], false);
    assert!(
        !d["unproven_contracts"].as_array().unwrap().is_empty(),
        "unproven inherent method requires must be reported"
    );
}

#[test]
fn layer1_v2_exact_mixed_sign_hylo_autoref_seq_patterns_in_raw_str_and_pair_loops_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("layer1_v2_pos.ph");
    let exe_path = tmp.path().join("layer1_v2_pos");
    let src = r####"
struct BoxPair {
  pub a: i64,
  pub b: i64,
}
fn sum_pair(p: &BoxPair) -> i64 {
  p.a + p.b
}
fn need_in_bounds(u: i64, n: i64) -> i64
  requires u >= 0 && u < n
{
  u
}

fn main() -> i32 {
  // 1. Exact mixed-sign comparisons (ISO C++20 P0586R2, zero wraparound)
  let neg1: i64 = -1
  let zero_u: usize = 0
  let three_u: usize = 3
  let umax: usize = 18446744073709551615usize
  let imax: i64 = 9223372036854775807
  let imax_plus1: usize = 9223372036854775808usize
  ensure(neg1 < zero_u, "neg1 < 0u")
  ensure(neg1 <= zero_u, "neg1 <= 0u")
  ensure(!(neg1 > zero_u), "!(neg1 > 0u)")
  ensure(!(neg1 >= zero_u), "!(neg1 >= 0u)")
  ensure(three_u > neg1, "3u > -1i")
  ensure(three_u >= neg1, "3u >= -1i")
  ensure(!(three_u < neg1), "!(3u < -1i)")
  ensure(!(neg1 == umax), "-1i != usize::MAX")
  ensure(neg1 != umax, "-1i != usize::MAX neq")
  ensure(neg1 < umax, "-1i < usize::MAX")
  ensure(imax < imax_plus1, "i64::MAX < i64::MAX+1u")
  ensure(!(imax == imax_plus1), "i64::MAX != i64::MAX+1u")
  ensure(5 == 5usize && 5usize == 5 && 5usize <= 5 && 5 >= 5usize, "eq 5")

  // 2. Hylo MVS read-only auto-borrow (value & rvalue -> &T)
  let bp = BoxPair(17, 25)
  ensure(sum_pair(bp) == 42, "hylo auto-ref lvalue")
  ensure(sum_pair(BoxPair(10, 32)) == 42, "hylo auto-ref rvalue")
  let mut s1 = set()
  let mut s2 = set()
  s1.add("a")
  s1.add("b")
  s2.add("b")
  s2.add("c")
  ensure(s1.inter_len(s2) == 1 && s1.diff_len(s2) == 1, "StrSet hylo auto-ref")

  // 3. `in` membership (tuples, ranges, verified requires facts) + alloc in region
  let n: i64 = 10
  let u: i64 = 4
  ensure(u in 0..n, "range in")
  let checked_u = need_in_bounds(u, n)
  ensure(checked_u == 4, "verified in-bounds")
  let tag = "api:"
  ensure(tag in ("auth:", "api:"), "tuple in")
  ensure(!("web:" in ("auth:", "api:")), "tuple not in")
  ensure('5' in ['0'..='9', '_'], "range-in-array")
  region r {
    let mut scratch = alloc<i64>(2) in r
    scratch[0] = 9
    ensure(scratch[0] in 0..10, "alloc in r + in range")
  }

  // 4. Sequence patterns in `if let` & `match` + rest slicing + PairsI64 + StrMapI64 + raw str + StrPairs
  let w_ok = words("[ERROR] auth: boom")
  let mut hit = 0
  match w_ok {
    ["[ERROR]", "auth:" | "api:", ..] => hit = 1
    ["[WARN]", "auth:" | "api:", ..] => hit = 2
    _ => hit = 3
  }
  ensure(hit == 1, "match seq pattern")

  let exact_miss = words("E 1 2")
  let mut em = 0
  match exact_miss {
    ["E", _] => em = 1
    _ => em = 2
  }
  ensure(em == 2, "exact length rejects extra elem")

  let mut ps = pairs()
  ps.push(5, 7)
  ps.push(1, 3)
  ps.push(2, 4)
  ps.sort()
  let mut psum = 0
  if let [(mut a0, mut b0), ..rest] = ps {
    a0 += 10
    b0 += 10
    psum = a0 + b0
    for (x, y) in rest { psum += x + y }
  }
  ensure(psum == 11 + 13 + 2 + 4 + 5 + 7, "PairsI64 destructure + rest + for (x, y)")

  let mut m = map()
  m.add("b", 2)
  m.add("a", 5)
  m.sort_keys()
  let mut msum = 0
  for (k, v) in m[..2] {
    if k == "a" { msum += v * 10 } else { msum += v }
  }
  ensure(msum == 52, "StrMapI64 slice + for (k, v)")

  let links = re_findall(r"\[([^\[\]]+)\]\(([^()]+)\)", "see [hi](https://x) and [yo](https://y)")
  let mut lcnt = 0
  for (t, url_s) in links.pairs() {
    if t.len > 0 && url_s.len > 0 { lcnt += 1 }
  }
  ensure(lcnt == 2, "raw str + StrPairs")

  // 5. `if/else` tensor<u8> + str unification + bool as i64 + zeros + pipe
  let z = zeros(3)
  let msg = if z.len == 3 { z.join(",") } else { "BAD" }
  let flag_i = true as i64
  println("{msg}:{flag_i}")
  0i32
}
"####;
    fs::write(&src_path, src).expect("write src");

    let ver = Command::new(phasec_bin())
        .args(["verify", "--format", "json"])
        .arg(&src_path)
        .output()
        .expect("run verify");
    assert!(
        ver.status.success(),
        "verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );
    let vjson: serde_json::Value = serde_json::from_slice(&ver.stdout).expect("json");
    assert_eq!(vjson["ok"], true);
    assert_eq!(vjson["unproven_contracts"].as_array().unwrap().len(), 0);

    let bld = Command::new(phasec_bin())
        .args(["build", "--opt-level", "3"])
        .arg(&src_path)
        .arg("-o")
        .arg(&exe_path)
        .output()
        .expect("run build");
    assert!(
        bld.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&bld.stderr)
    );
    let run = Command::new(&exe_path).output().expect("run exe");
    assert!(
        run.status.success(),
        "exe failed rc={:?} stderr={}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout), "0,0,0:1\n");
}

#[test]
fn layer1_v2_negative_hylo_autoref_rejects_mut_elision_and_aliasing() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Passing value to &mut T MUST fail with E_TYPE_MISMATCH (no C++ silent mutation)
    let mut_elide = tmp.path().join("neg_mut_elide.ph");
    fs::write(
        &mut_elide,
        "struct S { pub x: i64 }\nfn bump(s: &mut S) { s.x += 1 }\nfn main() -> i32 { let mut s = S(1)\n bump(s)\n 0i32 }\n",
    )
    .expect("write");
    let chk = Command::new(phasec_bin())
        .args(["check", "--format", "json"])
        .arg(&mut_elide)
        .output()
        .expect("check");
    let d: serde_json::Value = serde_json::from_slice(&chk.stdout).expect("json");
    assert_eq!(d["ok"], false);
    assert_eq!(d["diagnostics"][0]["code"], "E_TYPE_MISMATCH");

    // 2. Aliasing f(&mut x, x) with Hylo auto-ref MUST fail with E_BORROW_ALIAS
    let alias = tmp.path().join("neg_hylo_alias.ph");
    fs::write(
        &alias,
        "struct S { pub x: i64 }\nfn touch(a: &mut S, b: &S) { a.x += b.x }\nfn main() -> i32 { let mut s = S(1)\n touch(&mut s, s)\n 0i32 }\n",
    )
    .expect("write");
    let chk = Command::new(phasec_bin())
        .args(["check", "--format", "json"])
        .arg(&alias)
        .output()
        .expect("check");
    let d: serde_json::Value = serde_json::from_slice(&chk.stdout).expect("json");
    assert_eq!(d["ok"], false);
    assert_eq!(d["diagnostics"][0]["code"], "E_BORROW_ALIAS");

    // 3. Mutating StrMapI64 inside `for (k, v) in m` MUST fail with E_BORROW_ALIAS
    let map_mut = tmp.path().join("neg_map_for_mut.ph");
    fs::write(
        &map_mut,
        "let mut m = map()\nm.add(\"a\", 1)\nfor (k, v) in m { m.add(\"b\", v) }\n",
    )
    .expect("write");
    let chk = Command::new(phasec_bin())
        .args(["check", "--format", "json"])
        .arg(&map_mut)
        .output()
        .expect("check");
    let d: serde_json::Value = serde_json::from_slice(&chk.stdout).expect("json");
    assert_eq!(d["ok"], false);
    assert_eq!(d["diagnostics"][0]["code"], "E_BORROW_ALIAS");
}
