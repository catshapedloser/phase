use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

fn phasec() -> &'static str {
    env!("CARGO_BIN_EXE_phasec")
}

#[test]
fn noinline_surface_attr_checks_verifies_and_lowers_to_llvm_noinline() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_path = dir.path().join("noinline_case.ph");
    let ir_native = dir.path().join("native.ll");
    let ir_wasm = dir.path().join("wasm.ll");
    let src = r#"
#noinline
fn small_noinline(x: i64) -> i64 {
    x + 1
}

#inline(always)
#noinline
fn conflict_noinline(x: i64) -> i64 {
    x + 2
}

fn small_plain(x: i64) -> i64 {
    x + 3
}

fn main() -> i32 {
    (small_noinline(1) + conflict_noinline(2) + small_plain(3)) as i32
}
"#;
    fs::write(&src_path, src).expect("write noinline_case.ph");

    // 1. `phasec check` accepts `#noinline`.
    let check_out = Command::new(phasec())
        .args(["check", "--format", "json", src_path.to_str().unwrap()])
        .output()
        .expect("run phasec check");
    assert!(
        check_out.status.success(),
        "phasec check rejected #noinline:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );

    // 2. `phasec verify` accepts `#noinline`.
    let verify_out = Command::new(phasec())
        .args(["verify", src_path.to_str().unwrap()])
        .output()
        .expect("run phasec verify");
    assert!(
        verify_out.status.success(),
        "phasec verify rejected #noinline:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // 3. Native -O2 LLVM IR emits `#3` (`nounwind noinline`) for `#noinline` and overrides `#inline(always)`.
    let emit_native = Command::new(phasec())
        .args([
            "emit-ir",
            src_path.to_str().unwrap(),
            "--opt-level",
            "2",
            "-o",
            ir_native.to_str().unwrap(),
        ])
        .output()
        .expect("run phasec emit-ir native");
    assert!(
        emit_native.status.success(),
        "emit-ir native failed:\n{}",
        String::from_utf8_lossy(&emit_native.stderr)
    );
    let native_ll = fs::read_to_string(&ir_native).expect("read native.ll");
    assert!(
        native_ll.contains("define i64 @small_noinline(i64 %arg_0) #3 {"),
        "expected #3 (noinline) on @small_noinline:\n{native_ll}"
    );
    assert!(
        native_ll.contains("define i64 @conflict_noinline(i64 %arg_0) #3 {"),
        "expected #3 (noinline) on @conflict_noinline:\n{native_ll}"
    );
    assert!(
        native_ll.contains("define i64 @small_plain(i64 %arg_0) #1 {"),
        "expected #1 (alwaysinline) on unannotated @small_plain:\n{native_ll}"
    );
    assert!(
        native_ll.contains("attributes #3 = { nounwind noinline }"),
        "missing `attributes #3 = {{ nounwind noinline }}`:\n{native_ll}"
    );

    // 4. WASM32 -O2 LLVM IR also emits `#3` (`nounwind noinline`) for `#noinline`.
    let emit_wasm = Command::new(phasec())
        .args([
            "emit-ir",
            src_path.to_str().unwrap(),
            "--target",
            "wasm32",
            "--opt-level",
            "2",
            "-o",
            ir_wasm.to_str().unwrap(),
        ])
        .output()
        .expect("run phasec emit-ir wasm32");
    assert!(
        emit_wasm.status.success(),
        "emit-ir wasm32 failed:\n{}",
        String::from_utf8_lossy(&emit_wasm.stderr)
    );
    let wasm_ll = fs::read_to_string(&ir_wasm).expect("read wasm.ll");
    assert!(
        wasm_ll.contains("define i64 @small_noinline(i64 %arg_0) #3 {"),
        "expected #3 (noinline) on wasm @small_noinline:\n{wasm_ll}"
    );
    assert!(
        wasm_ll.contains("define i64 @small_plain(i64 %arg_0) #0 {"),
        "expected #0 (no blind auto-alwaysinline) on wasm @small_plain:\n{wasm_ll}"
    );
    assert!(
        wasm_ll.contains("attributes #3 = { nounwind noinline }"),
        "missing wasm `attributes #3 = {{ nounwind noinline }}`:\n{wasm_ll}"
    );
}

#[test]
fn agent_spec_includes_noinline_and_matches_hir_under_budget() {
    // Full spec exposes `#noinline` and matches `phase_hir::VALID_HIR_ATTRIBUTES`.
    let full_out = Command::new(phasec())
        .args(["agent-spec", "--format", "json", "--full"])
        .output()
        .expect("run phasec agent-spec --full");
    assert!(
        full_out.status.success(),
        "agent-spec --full failed:\n{}",
        String::from_utf8_lossy(&full_out.stderr)
    );
    let full_json: serde_json::Value =
        serde_json::from_slice(&full_out.stdout).expect("parse full agent-spec JSON");
    let spec_attrs: BTreeSet<String> = full_json["attributes"]
        .as_array()
        .expect("attributes array")
        .iter()
        .map(|v| {
            let s = v.as_str().expect("attribute string");
            assert!(s.starts_with('#'), "attribute `{s}` must start with `#`");
            s.trim_start_matches('#')
                .split('(')
                .next()
                .expect("attr name")
                .to_string()
        })
        .collect();
    let hir_attrs: BTreeSet<String> = phase_hir::VALID_HIR_ATTRIBUTES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(spec_attrs, hir_attrs);
    assert!(spec_attrs.contains("noinline"));

    // Compact spec stays within the 3,072-byte ceiling.
    let compact_out = Command::new(phasec())
        .args(["agent-spec", "--format", "json"])
        .output()
        .expect("run phasec agent-spec");
    assert!(
        compact_out.status.success(),
        "agent-spec compact failed:\n{}",
        String::from_utf8_lossy(&compact_out.stderr)
    );
    let compact_trimmed = String::from_utf8(compact_out.stdout)
        .expect("utf8")
        .trim_end()
        .to_string();
    assert!(
        compact_trimmed.len() <= 3072,
        "compact agent-spec exceeded 3,072 B budget: {} B",
        compact_trimmed.len()
    );
}

#[test]
fn unknown_attribute_still_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bad_path = dir.path().join("bad_attr.ph");
    fs::write(
        &bad_path,
        "#not_a_real_attr\nfn f(x: i64) -> i64 { x }\nfn main() -> i32 { f(1) as i32 }\n",
    )
    .expect("write bad_attr.ph");

    let check_out = Command::new(phasec())
        .args(["check", "--format", "json", bad_path.to_str().unwrap()])
        .output()
        .expect("run phasec check on unknown attr");
    assert!(
        !check_out.status.success(),
        "unknown attribute `#not_a_real_attr` must fail closed"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
    assert!(
        combined.contains("E_INVALID_ATTR") && combined.contains("not_a_real_attr"),
        "expected E_INVALID_ATTR diagnostic for `#not_a_real_attr`, got:\n{combined}"
    );
}

#[test]
fn noinline_with_arguments_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");

    for (idx, attr) in [
        "#noinline(foo)",
        "#noinline(always)",
        "#noinline(never)",
        "#noinline(1, 2)",
    ]
    .iter()
    .enumerate()
    {
        let bad_path = dir.path().join(format!("bad_noinline_arg_{idx}.ph"));
        fs::write(
            &bad_path,
            format!("{attr}\nfn f(x: i64) -> i64 {{ x }}\nfn main() -> i32 {{ f(1) as i32 }}\n"),
        )
        .expect("write bad_noinline_arg");

        let check_out = Command::new(phasec())
            .args(["check", "--format", "json", bad_path.to_str().unwrap()])
            .output()
            .expect("run phasec check on #noinline(arg)");
        assert!(
            !check_out.status.success(),
            "`{attr}` must fail closed in phasec check"
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&check_out.stdout),
            String::from_utf8_lossy(&check_out.stderr)
        );
        assert!(
            combined.contains("E_INVALID_ATTR") && combined.contains("#noinline"),
            "expected E_INVALID_ATTR for `{attr}`, got:\n{combined}"
        );

        let verify_out = Command::new(phasec())
            .args(["verify", bad_path.to_str().unwrap()])
            .output()
            .expect("run phasec verify on #noinline(arg)");
        assert!(
            !verify_out.status.success(),
            "`{attr}` must fail closed in phasec verify"
        );
    }

    // Empty parens `#noinline()` are already rejected by the parser.
    let empty_path = dir.path().join("bad_noinline_empty.ph");
    fs::write(
        &empty_path,
        "#noinline()\nfn f(x: i64) -> i64 { x }\nfn main() -> i32 { f(1) as i32 }\n",
    )
    .expect("write bad_noinline_empty");
    let empty_out = Command::new(phasec())
        .args(["check", "--format", "json", empty_path.to_str().unwrap()])
        .output()
        .expect("run phasec check on #noinline()");
    assert!(
        !empty_out.status.success(),
        "`#noinline()` must fail closed in phasec check"
    );
    let empty_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&empty_out.stdout),
        String::from_utf8_lossy(&empty_out.stderr)
    );
    assert!(
        empty_combined.contains("E_PARSE_ATTR"),
        "expected E_PARSE_ATTR for `#noinline()`, got:\n{empty_combined}"
    );
}
