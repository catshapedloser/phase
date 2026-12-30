use std::fs;
use std::path::Path;

use serde::Serialize;

pub const SKILL_VERSION: &str = "2.8-ultra";

#[derive(Debug, Clone, Serialize)]
pub struct GoldenRule {
    pub id: u8,
    pub title: &'static str,
    pub summary: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillIdiom {
    pub name: &'static str,
    pub summary: &'static str,
    pub code: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct StdlibHighlight {
    pub module: &'static str,
    pub highlights: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyStep {
    pub step: u8,
    pub command: &'static str,
    pub purpose: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct AntiPattern {
    pub avoid: &'static str,
    pub use_instead: &'static str,
    pub why: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct PhaseSkill {
    pub version: &'static str,
    pub golden_rules: Vec<GoldenRule>,
    pub idioms: Vec<SkillIdiom>,
    pub stdlib_highlights: Vec<StdlibHighlight>,
    pub verify_loop: Vec<VerifyStep>,
    pub anti_patterns: Vec<AntiPattern>,
    pub toolbelt_hint: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillFormat {
    Markdown,
    Json,
}

pub fn parse_skill_format(raw: Option<&str>) -> Result<SkillFormat, String> {
    match raw {
        None | Some("md") | Some("markdown") => Ok(SkillFormat::Markdown),
        Some("json") => Ok(SkillFormat::Json),
        Some(other) => Err(format!(
            "invalid --format `{other}` (expected `md`, `markdown`, or `json`)"
        )),
    }
}

pub fn build_phase_skill() -> PhaseSkill {
    PhaseSkill {
        version: SKILL_VERSION,
        golden_rules: vec![
            GoldenRule {
                id: 1,
                title: "Pure safe Phase",
                summary: "Write apps, tools, and libraries in pure safe Phase (0 unsafe, contracts proven, no outside packages).",
            },
            GoldenRule {
                id: 2,
                title: "Universal single language",
                summary: "Use one language across CLIs, servers, 3D, SIMD, AI/ML, science, quantum, and bare metal.",
            },
            GoldenRule {
                id: 3,
                title: "Short and easy to read",
                summary: "Prefer auto-prelude helpers, unsuffixed literals, native ==/!=, string match, and machine_applicable fix-its.",
            },
            GoldenRule {
                id: 4,
                title: "Convert and blend two ways",
                summary: "Convert whole tools to pure Phase for speed and safety, or blend Phase into host apps via --dylib and flat C ABI.",
            },
        ],
        idioms: vec![
            SkillIdiom {
                name: "native_str_eq_and_match",
                summary: "Use native ==/!= and string literal match directly on prelude strings (no eq_lit or bytes_eq).",
                code: r#"let ls = nonempty_lines()
for l in ls {
  let p = first_field(l, ' ').len + 1
  let cmd = head(&l, p)
  let arg = tail(&l, p)
  match &cmd {
    "add " => println("add: {arg}")
    "done " | "del " => println("update: {arg}")
    _ => {
      if cmd != "quit" {
        println("other: {l}")
      }
    }
  }
}"#,
            },
            SkillIdiom {
                name: "strlist_loop_and_index",
                summary: "Iterate StrList directly with `for l in ls` and read entries with bounds-checked `ls[i]`.",
                code: r#"let ls = nonempty_lines()
if ls.n > 0 {
  println("first: {ls[0]}")
}
for l in ls {
  if l == "ERROR" {
    println("alert: {l}")
  }
}"#,
            },
            SkillIdiom {
                name: "region_arena",
                summary: "Allocate scratch buffers inside a scoped `region` arena so memory frees deterministically on exit.",
                code: r#"fn sum_iota(n: usize) -> i64 {
  region r {
    let buf: &mut [i64] = alloc<i64>(n) in r
    let mut total = 0
    for i in 0..n {
      buf[i] = i as i64
      total += buf[i]
    }
    total
  }
}"#,
            },
            SkillIdiom {
                name: "contracts_bce",
                summary: "Attach `requires` and `ensures` contracts so `phasec verify` discharges bounds checks at compile time (`ensures` checks interval/nonneg facts).",
                code: r#"fn sum_prefix(xs: &[i64], n: usize) -> i64
  requires n <= xs.len()
  ensures n >= 0
{
  let mut acc = 0
  for i in 0..n {
    acc += xs[i]
  }
  acc
}"#,
            },
            SkillIdiom {
                name: "std_simd_kernel",
                summary: "Call pure-Phase portable 128-bit Highway-style SIMD batch kernels and checked wrappers from `std/simd.ph`.",
                code: r#"use std::simd;

fn dot_pair(a: &[f64], b: &[f64], n: usize) -> f64 {
  let mut out = 0.0
  if dot_f64_checked(a, b, n, &mut out) {
    return out
  }
  0.0
}"#,
            },
            SkillIdiom {
                name: "std_core_rt",
                summary: "Reuse pure-Phase freestanding runtime helpers from `std/core/rt.ph` (47/47 phase_rt.c symbols replaced).",
                code: r#"use std::core::rt;

fn shift_left(buf: &mut [u8], len: usize) -> bool {
  if len == 0 {
    return true
  }
  rt_memmove(buf, 0, 1, len - 1)
}"#,
            },
        ],
        stdlib_highlights: vec![
            StdlibHighlight {
                module: "std/prelude.ph",
                highlights: "Auto-prelude: stdin, lines, nonempty_lines, trimmed_lines, first_field, head, tail, trim, parse_int, buf, list, count_char, count_words.",
            },
            StdlibHighlight {
                module: "std/simd.ph",
                highlights: "Portable 128-bit SIMD: F64x2, F32x4, I32x4, U32x4, I16x8, U8x16; batch kernels dot_f64, axpy_f32, sad_u8, dot_i16, arx_mix_rounds_u32 + *_checked.",
            },
            StdlibHighlight {
                module: "std/core/rt.ph",
                highlights: "Freestanding pure-Phase runtime (47/47 phase_rt.c symbols replaced): region arena, trap, unbuffered fd I/O, Dragon4 f64 format, PRNG, rt_memmove/rt_memset_range, clock, sysconf, Apple GCD parallel-for/ranges/reduce/sum.",
            },
            StdlibHighlight {
                module: "std/soa.ph",
                highlights: "Struct-of-arrays container helpers: Vec3, SoaVec3, soa_vec3_new, soa_vec3_push, soa_vec3_len, soa_vec3_reserve.",
            },
            StdlibHighlight {
                module: "std/{signal,sim,cap,ad}.ph",
                highlights: "Reactive DAG SignalGraph, deterministic SimRng, capability scopes (FsScope, NetScope, LinearLease), and Dual forward-mode autodiff.",
            },
        ],
        verify_loop: vec![
            VerifyStep {
                step: 1,
                command: "phasec agent-spec",
                purpose: "Load the compact Turn-1 JSON spec (3,058 B <= 3,072 B) before generating code.",
            },
            VerifyStep {
                step: 2,
                command: "phasec check <file.ph> --format json",
                purpose: "Inspect structured diagnostics; apply `machine_applicable` fix-its (or pass `--fix`) in one shot.",
            },
            VerifyStep {
                step: 3,
                command: "phasec verify <file.ph> --format json",
                purpose: "Record receipt: confirm `ok: true`, `unproven_contracts: []`, `elided_bounds_checks`, and `witness_sha256`.",
            },
            VerifyStep {
                step: 4,
                command: "phasec emit-mir --opt <file.ph>",
                purpose: "Confirm SSA/CFG Micro-MIR eliminated `slot_alloc` and proved hot accesses `unchecked`.",
            },
            VerifyStep {
                step: 5,
                command: "phasec test [path]",
                purpose: "Run `#test` and `test_*` functions before shipping.",
            },
            VerifyStep {
                step: 6,
                command: "phasec build <file.ph> -o <bin> --opt-level 3",
                purpose: "Compile release binary (add `--dylib` to blend into an existing host app).",
            },
        ],
        anti_patterns: vec![
            AntiPattern {
                avoid: ".as_flat() / eq_lit() / bytes_eq() in app code",
                use_instead: "Native ==, !=, string match, and `for l in ls` / `ls[i]`",
                why: "Verbose helper calls bloat token count and hide real intent.",
            },
            AntiPattern {
                avoid: "Beginner numeric suffixes (0usize, 0i64, 0i32)",
                use_instead: "Unsuffixed literals (0, 1, n)",
                why: "Type inference resolves loop bounds and counters cleanly.",
            },
            AntiPattern {
                avoid: "Magic ASCII byte numbers (32u8, 10u8, 48u8)",
                use_instead: "Readable char literals (' ', '\\n', '0') or `' ' as u8`",
                why: "Self-documenting and less error-prone for humans and agents.",
            },
            AntiPattern {
                avoid: "Naive parity ports without region, requires, or std::simd",
                use_instead: "Scoped `region` arenas, `requires`/`ensures`, and `std::simd` kernels",
                why: "Pure parity ports miss Phase safety proofs, BCE, and vector speed.",
            },
            AntiPattern {
                avoid: "unsafe blocks or raw asm! strings",
                use_instead: "Safe Phase + `std/simd.ph` + `std/core/rt.ph`",
                why: "Phase can't check what happens inside them.",
            },
            AntiPattern {
                avoid: "Reporting done without verification receipts",
                use_instead: "`phasec verify --format json` + `phasec emit-mir --opt` + tests",
                why: "Unverified code hides unproven contracts, bounds traps, and slow MIR.",
            },
        ],
        toolbelt_hint: "Command line tools written in Phase are in the `apps` folder: sort, sed, awk, jq, diff, tar, gzip and more. Build one with `phasec build --opt-level 3 apps/phase_jq/phase_jq.ph -o phase-jq`.",
    }
}

pub fn render_skill_markdown(skill: &PhaseSkill) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("---\n");
    out.push_str("name: phase\n");
    out.push_str("description: Short Phase coding guide, verified idioms, stdlib highlights, and verification-receipt loop generated by `phasec skill`.\n");
    out.push_str("---\n\n");

    out.push_str(&format!("# Phase coding guide (`{}`)\n\n", skill.version));
    out.push_str("Deploy directly for any coding agent:\n\n");
    out.push_str("```sh\n");
    out.push_str("phasec skill --out SKILL.md\n");
    out.push_str("phasec agent-spec\n");
    out.push_str("```\n\n");

    out.push_str("## What to aim for\n\n");
    for rule in &skill.golden_rules {
        out.push_str(&format!("{}. **{}:** {}\n", rule.id, rule.title, rule.summary));
    }
    out.push('\n');

    out.push_str("## Verified Modern Idioms\n\n");
    for idiom in &skill.idioms {
        out.push_str(&format!("### `{}`\n\n", idiom.name));
        out.push_str(&format!("{}\n\n", idiom.summary));
        out.push_str("```phase\n");
        out.push_str(idiom.code);
        if !idiom.code.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("```\n\n");
    }

    out.push_str("## Stdlib Highlights\n\n");
    for item in &skill.stdlib_highlights {
        out.push_str(&format!("- **`{}`:** {}\n", item.module, item.highlights));
    }
    out.push('\n');

    out.push_str("## Verification & Receipt Loop\n\n");
    for step in &skill.verify_loop {
        out.push_str(&format!(
            "{}. `{}` -- {}\n",
            step.step, step.command, step.purpose
        ));
    }
    out.push('\n');

    out.push_str("## Anti-Patterns (Avoid)\n\n");
    out.push_str("| Avoid | Use Instead | Why |\n");
    out.push_str("| :--- | :--- | :--- |\n");
    for ap in &skill.anti_patterns {
        out.push_str(&format!(
            "| {} | {} | {} |\n",
            ap.avoid, ap.use_instead, ap.why
        ));
    }
    out.push('\n');

    out.push_str("## Tools\n\n");
    out.push_str(skill.toolbelt_hint);
    out.push('\n');

    out
}

pub fn render_skill(format: SkillFormat) -> Result<String, String> {
    let skill = build_phase_skill();
    match format {
        SkillFormat::Markdown => Ok(render_skill_markdown(&skill)),
        SkillFormat::Json => {
            let mut json = serde_json::to_string_pretty(&skill).map_err(|e| e.to_string())?;
            json.push('\n');
            Ok(json)
        }
    }
}

pub fn cmd_skill(format: Option<&str>, out: Option<&Path>) -> Result<i32, String> {
    let fmt = parse_skill_format(format)?;
    let content = render_skill(fmt)?;
    if let Some(out_path) = out {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        fs::write(out_path, content).map_err(|e| e.to_string())?;
    } else {
        print!("{content}");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_skill_format_accepts_known_and_rejects_unknown() {
        assert_eq!(parse_skill_format(None).unwrap(), SkillFormat::Markdown);
        assert_eq!(parse_skill_format(Some("md")).unwrap(), SkillFormat::Markdown);
        assert_eq!(
            parse_skill_format(Some("markdown")).unwrap(),
            SkillFormat::Markdown
        );
        assert_eq!(parse_skill_format(Some("json")).unwrap(), SkillFormat::Json);
        assert!(parse_skill_format(Some("yaml")).is_err());
        assert!(parse_skill_format(Some("")).is_err());
        assert!(parse_skill_format(Some("MD")).is_err());
    }

    #[test]
    fn rendered_outputs_are_pure_ascii_lf_and_idioms_clean() {
        let md = render_skill(SkillFormat::Markdown).unwrap();
        assert!(md.is_ascii());
        assert!(!md.contains('\r'));
        assert!(md.ends_with('\n'));
        assert!(md.starts_with("---\nname: phase\n"));

        let json = render_skill(SkillFormat::Json).unwrap();
        assert!(json.is_ascii());
        assert!(!json.contains('\r'));
        assert!(json.ends_with('\n'));

        let skill = build_phase_skill();
        for idiom in &skill.idioms {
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
                    !idiom.code.contains(banned),
                    "idiom `{}` contains banned noise `{banned}`",
                    idiom.name
                );
            }
        }
    }
}
