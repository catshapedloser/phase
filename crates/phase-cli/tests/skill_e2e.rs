use std::fs;
use std::process::Command;

use serde_json::Value;

fn phasec() -> &'static str {
    env!("CARGO_BIN_EXE_phasec")
}

fn extract_phase_fences(md: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut in_phase = false;
    let mut cur = String::new();
    for line in md.lines() {
        if !in_phase {
            if line.trim() == "```phase" {
                in_phase = true;
                cur.clear();
            }
        } else if line.trim() == "```" {
            blocks.push(cur.clone());
            in_phase = false;
        } else {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    assert!(!in_phase, "unterminated ```phase fence in skill markdown");
    blocks
}

#[test]
fn skill_markdown_default_aliases_and_live_snippet_check() {
    let out = Command::new(phasec())
        .args(["skill"])
        .output()
        .expect("run phasec skill");
    assert!(
        out.status.success(),
        "phasec skill failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    let md = String::from_utf8(out.stdout).expect("utf8");
    assert!(md.is_ascii(), "skill markdown must be pure ASCII");
    assert!(!md.contains('\r'), "skill markdown must use LF only");
    assert!(md.starts_with("---\nname: phase\n"));
    for needle in [
        "What to aim for",
        "region",
        "requires",
        "ensures",
        "std/simd.ph",
        "std/core/rt.ph",
        "phasec emit-mir --opt",
        "phasec verify <file.ph> --format json",
        "phasec agent-spec",
    ] {
        assert!(md.contains(needle), "missing `{needle}` in skill markdown");
    }

    // --format md and --format markdown must match default byte-for-byte.
    for alias in ["md", "markdown"] {
        let alias_out = Command::new(phasec())
            .args(["skill", "--format", alias])
            .output()
            .expect("run phasec skill alias");
        assert!(alias_out.status.success());
        assert_eq!(String::from_utf8(alias_out.stdout).unwrap(), md);
    }

    // Every ```phase snippet in Markdown must pass `phasec check`.
    let blocks = extract_phase_fences(&md);
    assert!(
        blocks.len() >= 6,
        "expected >= 6 live ```phase snippets, got {}",
        blocks.len()
    );
    let dir = tempfile::tempdir().expect("tempdir");
    for (idx, code) in blocks.iter().enumerate() {
        for banned in [
            ".as_flat()",
            "eq_lit(",
            "bytes_eq(",
            "0usize",
            "0i64",
            "0i32",
            "32u8",
            "10u8",
            "48u8",
        ] {
            assert!(
                !code.contains(banned),
                "snippet #{idx} contains banned noise `{banned}`:\n{code}"
            );
        }
        let path = dir.path().join(format!("snippet_{idx}.ph"));
        fs::write(&path, code).expect("write snippet");
        let chk = Command::new(phasec())
            .args(["check", path.to_str().unwrap()])
            .output()
            .expect("run phasec check on snippet");
        assert!(
            chk.status.success(),
            "snippet #{idx} failed phasec check:\n{code}\nstderr:\n{}",
            String::from_utf8_lossy(&chk.stderr)
        );
    }
}

#[test]
fn skill_json_schema_live_verify_and_agent_spec_unchanged() {
    let out = Command::new(phasec())
        .args(["skill", "--format", "json"])
        .output()
        .expect("run phasec skill --format json");
    assert!(
        out.status.success(),
        "phasec skill --format json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).expect("utf8");
    assert!(text.is_ascii());
    assert!(!text.contains('\r'));
    let val: Value = serde_json::from_str(&text).expect("valid skill json");

    let required_keys = [
        "version",
        "golden_rules",
        "idioms",
        "stdlib_highlights",
        "verify_loop",
        "anti_patterns",
        "toolbelt_hint",
    ];
    for key in required_keys {
        assert!(val.get(key).is_some(), "missing JSON key `{key}`");
    }
    assert_eq!(val["version"].as_str(), Some("2.8-ultra"));
    assert_eq!(val["golden_rules"].as_array().unwrap().len(), 4);
    assert!(!val["stdlib_highlights"].as_array().unwrap().is_empty());
    assert!(!val["verify_loop"].as_array().unwrap().is_empty());
    assert!(!val["anti_patterns"].as_array().unwrap().is_empty());
    assert!(val["toolbelt_hint"].as_str().unwrap().contains("phasec build"));

    // Check every JSON idiom with phasec check, and verify pure-fn contract/region/stdlib idioms.
    let dir = tempfile::tempdir().expect("tempdir");
    let idioms = val["idioms"].as_array().unwrap();
    assert!(idioms.len() >= 6);
    for idiom in idioms {
        let name = idiom["name"].as_str().unwrap();
        let code = idiom["code"].as_str().unwrap();
        let path = dir.path().join(format!("{name}.ph"));
        fs::write(&path, code).expect("write idiom");
        let chk = Command::new(phasec())
            .args(["check", path.to_str().unwrap()])
            .output()
            .expect("phasec check idiom");
        assert!(
            chk.status.success(),
            "idiom `{name}` failed phasec check:\n{code}\nstderr:\n{}",
            String::from_utf8_lossy(&chk.stderr)
        );
        if matches!(
            name,
            "region_arena" | "contracts_bce" | "std_simd_kernel" | "std_core_rt"
        ) {
            let ver = Command::new(phasec())
                .args(["verify", path.to_str().unwrap(), "--format", "json"])
                .output()
                .expect("phasec verify idiom");
            assert!(
                ver.status.success(),
                "idiom `{name}` failed phasec verify:\n{code}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&ver.stdout),
                String::from_utf8_lossy(&ver.stderr)
            );
            let vj: Value = serde_json::from_slice(&ver.stdout).expect("verify json");
            assert_eq!(vj["ok"], true, "idiom `{name}` verify ok != true: {vj}");
            assert!(
                vj["unproven_contracts"].as_array().unwrap().is_empty(),
                "idiom `{name}` has unproven contracts: {vj}"
            );
            if name == "contracts_bce" {
                assert!(
                    !vj["elided_bounds_checks"].as_array().unwrap().is_empty(),
                    "contracts_bce must elide bounds checks: {vj}"
                );
                let mir = Command::new(phasec())
                    .args(["emit-mir", "--opt", path.to_str().unwrap()])
                    .output()
                    .expect("phasec emit-mir --opt contracts_bce");
                assert!(
                    mir.status.success(),
                    "emit-mir --opt failed: {}",
                    String::from_utf8_lossy(&mir.stderr)
                );
                let mir_text = String::from_utf8(mir.stdout).expect("mir utf8");
                assert!(!mir_text.contains("slot_alloc"));
                assert!(mir_text.contains("unchecked"));
            }
        }
    }

    // agent-spec stays small enough to read before every task.
    let spec = Command::new(phasec())
        .args(["agent-spec"])
        .output()
        .expect("run phasec agent-spec");
    assert!(spec.status.success());
    assert!(spec.stdout.len() <= 3072, "agent-spec is {} bytes, over 3072", spec.stdout.len());
}

#[test]
fn skill_out_creates_parent_and_invalid_format_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("nested").join("dir").join("SKILL.md");
    let write_out = Command::new(phasec())
        .args(["skill", "--out", out_path.to_str().unwrap()])
        .output()
        .expect("run phasec skill --out");
    assert!(
        write_out.status.success(),
        "phasec skill --out failed: {}",
        String::from_utf8_lossy(&write_out.stderr)
    );
    assert!(write_out.stdout.is_empty(), "stdout must be empty with --out");
    let written = fs::read_to_string(&out_path).expect("read written SKILL.md");
    let direct = Command::new(phasec())
        .args(["skill"])
        .output()
        .expect("run phasec skill");
    assert_eq!(written, String::from_utf8(direct.stdout).unwrap());

    // Fail-closed on invalid --format (rc != 0, stdout=0 B, non-empty stderr, no output file).
    let bad_path = dir.path().join("should_not_exist.txt");
    let bad_out = Command::new(phasec())
        .args([
            "skill",
            "--format",
            "xml",
            "--out",
            bad_path.to_str().unwrap(),
        ])
        .output()
        .expect("run phasec skill --format xml");
    assert!(!bad_out.status.success());
    assert!(bad_out.stdout.is_empty(), "invalid --format must have 0 B stdout");
    assert!(
        !bad_out.stderr.is_empty(),
        "invalid --format must print stderr reason"
    );
    assert!(!bad_path.exists(), "invalid --format must not write --out");
}
