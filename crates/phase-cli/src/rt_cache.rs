//! Content-hashed persistent object cache for the compiled Phase C runtime (`phase_rt.c`).
//!
//! Avoids recompiling `runtime/phase_rt.c` on every `phasec build` / `phasec run` / `phasec test`
//! invocation while staying 100% sound under source, header, compiler, or flag changes,
//! race-free under concurrent builds (atomic same-directory temp file + `rename(2)`),
//! bounded on disk (configurable `PHASE_RT_CACHE_MAX_BYTES` + max entry count with oldest-mtime
//! eviction), and fail-closed against truncated, corrupt, symlinked, or cross-workspace entries.
//!
//! The runtime parts written in Phase (`std/core/rt_abi.ph` and friends) are kept in the same
//! folder with the same checks and limits, and so are the finished programs of `phasec run`.
//! `phase_codegen::BuildKey` says what each of them depends on. `PHASE_NO_RUN_CACHE=1` turns off
//! the kept programs, `PHASE_NO_RT_CACHE=1` turns off everything here.

use std::collections::{HashSet, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use phase_codegen::{
    compile_to_executable_cached, BuildCache, BuildKey, BuildOutput, CodegenError, CompileOptions,
    Target,
};

const CACHE_SCHEMA_VERSION: &str = "phase_rt_cache_v2";
const DEFAULT_MAX_CACHE_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_MAX_CACHE_ENTRIES: usize = 128;
const MAX_SIDECAR_BYTES: u64 = 4096;
const STALE_TMP_MAX_AGE: Duration = Duration::from_secs(600);
const CACHE_FILE_PREFIX: &str = "phase_rt_";
const TMP_FILE_PREFIX: &str = ".phase_rt_";
const OBJ_EXT: &str = ".o";
const PROGRAM_EXT: &str = ".bin";
const SIDECAR_EXT: &str = ".sha256";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Disk budget enforced after cache writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CacheBudget {
    pub(crate) max_bytes: u64,
    pub(crate) max_entries: usize,
}

impl Default for CacheBudget {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_CACHE_BYTES,
            max_entries: DEFAULT_MAX_CACHE_ENTRIES,
        }
    }
}

/// Removes tracked temporary files on drop unless explicitly disarmed after commit.
struct TempFileGuard {
    paths: Vec<PathBuf>,
}

impl TempFileGuard {
    fn new() -> Self {
        Self { paths: Vec::new() }
    }

    fn track(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn disarm_one(&mut self, path: &Path) {
        self.paths.retain(|p| p.as_path() != path);
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = fs::remove_file(path);
        }
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 hasher (zero external crate dependencies).
pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub(crate) fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(crate) fn update_field(&mut self, tag: &str, bytes: &[u8]) {
        self.update(&(tag.len() as u64).to_le_bytes());
        self.update(tag.as_bytes());
        self.update(&(bytes.len() as u64).to_le_bytes());
        self.update(bytes);
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub(crate) fn finalize_hex(mut self) -> String {
        let total_bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        } else {
            for b in &mut self.buf[self.buf_len..56] {
                *b = 0;
            }
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize_hex()
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn target_id(target: Target) -> &'static str {
    match target {
        Target::NativeArm64 => "aarch64-apple-darwin",
        Target::IosArm64 => "aarch64-apple-ios",
        Target::AndroidArm64 => "aarch64-linux-android",
        Target::LinuxArm64 => "aarch64-unknown-linux-gnu",
        Target::LinuxX86_64 => "x86_64-unknown-linux-gnu",
        Target::WindowsX86_64 => "x86_64-pc-windows-msvc",
        Target::WindowsArm64 => "aarch64-pc-windows-msvc",
        Target::X86_64 => "x86_64-apple-darwin",
        Target::Wasm32 => "wasm32-unknown-unknown",
        Target::WasiP2 => "wasm32-wasip2",
        Target::Nvptx64 => "nvptx64-nvidia-cuda",
    }
}

fn has_valid_object_header(target: Target, bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    if bytes.starts_with(b"BC\xc0\xde") {
        return true;
    }
    let magic4 = [bytes[0], bytes[1], bytes[2], bytes[3]];
    match target {
        Target::NativeArm64 | Target::IosArm64 | Target::X86_64 => {
            matches!(
                magic4,
                [0xcf, 0xfa, 0xed, 0xfe]
                    | [0xfe, 0xed, 0xfa, 0xcf]
                    | [0xce, 0xfa, 0xed, 0xfe]
                    | [0xfe, 0xed, 0xfa, 0xce]
                    | [0xca, 0xfe, 0xba, 0xbe]
                    | [0xbe, 0xba, 0xfe, 0xca]
            )
        }
        Target::LinuxArm64 | Target::LinuxX86_64 | Target::AndroidArm64 => {
            magic4 == *b"\x7fELF"
        }
        Target::WindowsX86_64 | Target::WindowsArm64 => {
            let machine = u16::from_le_bytes([bytes[0], bytes[1]]);
            matches!(machine, 0x014c | 0x8664 | 0xaa64) || bytes.starts_with(b"MZ") // a whole program
        }
        Target::Wasm32 | Target::WasiP2 => magic4 == *b"\0asm",
        Target::Nvptx64 => {
            magic4 == *b"\x7fELF" || bytes.starts_with(b"//") || bytes.starts_with(b".version")
        }
    }
}

/// Parses `PHASE_RT_CACHE_MAX_BYTES`.
///
/// Returns `Ok(None)` when explicitly set to `0` (disables caching), `Ok(Some(n))` for a valid
/// positive byte limit, and `Err` for malformed, negative, empty, or overflowing inputs.
pub(crate) fn parse_max_bytes_value(raw: &str) -> Result<Option<u64>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty value");
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned decimal integer");
    }
    let val = trimmed
        .parse::<u64>()
        .map_err(|_| "integer overflow")?;
    if val == 0 {
        Ok(None)
    } else {
        Ok(Some(val))
    }
}

/// Resolves the active cache budget from environment variables.
/// Fail-closed: invalid or zero `PHASE_RT_CACHE_MAX_BYTES` disables caching safely.
fn resolve_cache_budget() -> Option<CacheBudget> {
    // Asked for more than once in a build; the warning belongs on the screen once.
    static BUDGET: OnceLock<Option<CacheBudget>> = OnceLock::new();
    *BUDGET.get_or_init(read_cache_budget)
}

fn read_cache_budget() -> Option<CacheBudget> {
    match env::var("PHASE_RT_CACHE_MAX_BYTES") {
        Err(env::VarError::NotPresent) => Some(CacheBudget::default()),
        Err(env::VarError::NotUnicode(_)) => {
            eprintln!("phasec: warning: invalid PHASE_RT_CACHE_MAX_BYTES (non-UTF-8); disabling rt_cache");
            None
        }
        Ok(raw) => match parse_max_bytes_value(&raw) {
            Ok(Some(max_bytes)) => Some(CacheBudget {
                max_bytes,
                max_entries: DEFAULT_MAX_CACHE_ENTRIES,
            }),
            Ok(None) => None,
            Err(reason) => {
                eprintln!(
                    "phasec: warning: invalid PHASE_RT_CACHE_MAX_BYTES ({reason}); disabling rt_cache"
                );
                None
            }
        },
    }
}

/// Returns the clang compile flags for compiling `runtime/phase_rt.c` into an object file.
///
/// Matches `phase-codegen`'s optimization, ELF dead-strip section splitting, and sanitizer
/// configuration across macOS ARM64 and Linux targets.
pub(crate) fn clang_rt_compile_flags(target: Target, opt_level: u8, sanitize: bool) -> Vec<String> {
    let mut flags = Vec::new();
    if sanitize {
        flags.push("-O1".to_string());
        flags.push("-g".to_string());
        flags.push("-fsanitize=address,undefined".to_string());
    } else {
        let clamped = opt_level.min(3);
        flags.push(format!("-O{clamped}"));
        if clamped >= 2 {
            if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                flags.push("-mcpu=native".to_string());
            } else {
                flags.push("-march=native".to_string());
            }
        }
    }
    if cfg!(target_os = "linux")
        || matches!(
            target,
            Target::LinuxArm64 | Target::LinuxX86_64 | Target::AndroidArm64
        )
    {
        flags.push("-ffunction-sections".to_string());
        flags.push("-fdata-sections".to_string());
    }
    flags.extend(phase_codegen::EXACT_C_MATH.map(String::from));
    flags.push("-Wno-override-module".to_string());
    flags
}

fn resolve_executable_on_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn hash_file_identity(hasher: &mut Sha256, label: &str, path: &Path) {
    hasher.update_field(label, path.to_string_lossy().as_bytes());
    if let Ok(meta) = fs::metadata(path) {
        hasher.update_field("len", &meta.len().to_le_bytes());
        if let Ok(mtime) = meta.modified() {
            if let Ok(dur) = mtime.duration_since(UNIX_EPOCH) {
                hasher.update_field("mtime_s", &dur.as_secs().to_le_bytes());
                hasher.update_field("mtime_ns", &dur.subsec_nanos().to_le_bytes());
            }
        }
        // If clang on PATH is a small wrapper/shim script, hash its exact contents so
        // edits to the shim immediately invalidate the cache without spawning a subprocess.
        if meta.len() <= 8192 {
            if let Ok(bytes) = fs::read(path) {
                hasher.update_field("shim_bytes", &bytes);
            }
        }
    }
}

/// The processor `-march=native` compiles for. A cache folder can be shared between machines, and
/// an object built for a newer processor would stop an older one with an illegal instruction.
fn hash_processor_identity(hasher: &mut Sha256) {
    let Ok(info) = fs::read_to_string("/proc/cpuinfo") else {
        return;
    };
    const STEADY_FIELDS: [&str; 11] = [
        "vendor_id",
        "cpu family",
        "model",
        "model name",
        "stepping",
        "flags",
        "Features",
        "CPU implementer",
        "CPU variant",
        "CPU part",
        "CPU revision",
    ];
    for line in info.lines().take_while(|line| !line.trim().is_empty()) {
        if let Some((name, value)) = line.split_once(':') {
            if STEADY_FIELDS.contains(&name.trim()) {
                hasher.update_field(name.trim(), value.trim().as_bytes());
            }
        }
    }
}

fn resolve_runtime_c_path() -> Option<PathBuf> {
    if let Some(override_path) = env::var_os("PHASE_RUNTIME_C") {
        let p = PathBuf::from(override_path);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(cwd) = env::current_dir() {
        for ancestor in cwd.ancestors() {
            let candidate = ancestor.join("runtime").join("phase_rt.c");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors() {
            let candidate = ancestor.join("runtime").join("phase_rt.c");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let manifest_fallback = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("runtime")
        .join("phase_rt.c");
    if manifest_fallback.is_file() {
        return Some(manifest_fallback);
    }
    None
}

fn env_switch_is_on(name: &str) -> bool {
    env::var(name).is_ok_and(|v| {
        let trimmed = v.trim();
        trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
    })
}

fn resolve_cache_dir() -> Option<PathBuf> {
    if env_switch_is_on("PHASE_NO_RT_CACHE") {
        return None;
    }
    if let Ok(dir) = env::var("PHASE_RT_CACHE_DIR") {
        let trimmed = dir.trim();
        if trimmed.is_empty()
            || trimmed == "0"
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("disable")
        {
            return None;
        }
        return Some(PathBuf::from(trimmed));
    }
    if let Some(xdg) = env::var_os("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            let p = PathBuf::from(xdg).join("phase").join("rt_cache");
            if fs::create_dir_all(&p).is_ok() {
                return Some(p);
            }
        }
    }
    if let Some(home) = env::var_os("HOME") {
        if !home.is_empty() {
            let p = PathBuf::from(home)
                .join(".cache")
                .join("phase")
                .join("rt_cache");
            if fs::create_dir_all(&p).is_ok() {
                return Some(p);
            }
        }
    }
    #[cfg(windows)]
    if let Some(local) = env::var_os("LOCALAPPDATA").filter(|d| !d.is_empty()) {
        let p = PathBuf::from(local).join("phase").join("rt_cache");
        if fs::create_dir_all(&p).is_ok() {
            return Some(p);
        }
    }
    Some(env::temp_dir().join("phase_rt_cache"))
}

enum IncludeScanResult {
    Found(Vec<PathBuf>),
    Fallback,
}

enum IncludeClosureResult {
    Files(Vec<(String, Vec<u8>)>),
    Fallback,
}

/// Strip C `/* ... */` and `// ...` comments from a logical preprocessor directive line,
/// replacing block comments with a single ASCII space.
/// Returns `None` if an unterminated block comment or comment starts after a directive token
/// that cannot be cleanly parsed.
fn strip_directive_comments(line: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;
    while i < line.len() {
        let b = line[i];
        if let Some(q) = in_quote {
            out.push(b);
            if b == b'\\' && i + 1 < line.len() {
                out.push(line[i + 1]);
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'<' {
            in_quote = Some(if b == b'"' { b'"' } else { b'>' });
            out.push(b);
            i += 1;
        } else if b == b'/' && i + 1 < line.len() && line[i + 1] == b'/' {
            break;
        } else if b == b'/' && i + 1 < line.len() && line[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < line.len() {
                if line[i] == b'*' && line[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return None;
            }
            out.push(b' ');
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some(out)
}

fn trim_ascii_ws(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .map(|idx| idx + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

fn parse_include_directive(
    logical_line: &[u8],
    cur_parent: &Path,
    runtime_dir: &Path,
) -> Option<Option<PathBuf>> {
    // Strip comments on the logical line (excluding initial '#').
    let cleaned = strip_directive_comments(logical_line)?;
    let trimmed = trim_ascii_ws(&cleaned);
    let mut i = 0usize;
    while i < trimmed.len() && (trimmed[i].is_ascii_alphanumeric() || trimmed[i] == b'_') {
        i += 1;
    }
    let directive = &trimmed[..i];
    if directive == b"include_next" {
        return None;
    }
    if directive != b"include" {
        return Some(None);
    }

    let rest = trim_ascii_ws(&trimmed[i..]);
    if rest.is_empty() {
        return None;
    }

    match rest[0] {
        b'"' => {
            let close = rest[1..].iter().position(|&b| b == b'"')? + 1;
            let trailing = trim_ascii_ws(&rest[close + 1..]);
            if !trailing.is_empty() {
                return None;
            }
            let header_bytes = &rest[1..close];
            if header_bytes.is_empty() {
                return None;
            }
            let header = std::str::from_utf8(header_bytes).ok()?;
            let rel_cand = cur_parent.join(header);
            if rel_cand.is_file() {
                return Some(Some(rel_cand));
            }
            let dir_cand = runtime_dir.join(header);
            if dir_cand.is_file() {
                return Some(Some(dir_cand));
            }
            // Local quoted include not found on disk: fall back to full dir hash.
            None
        }
        b'<' => {
            let close = rest[1..].iter().position(|&b| b == b'>')? + 1;
            let trailing = trim_ascii_ws(&rest[close + 1..]);
            if !trailing.is_empty() {
                return None;
            }
            let header_bytes = &rest[1..close];
            if header_bytes.is_empty() {
                return None;
            }
            let header = std::str::from_utf8(header_bytes).ok()?;
            // Clang is invoked with `-I runtime_dir`, so angle includes can resolve there.
            let dir_cand = runtime_dir.join(header);
            if dir_cand.is_file() {
                Some(Some(dir_cand))
            } else {
                Some(None)
            }
        }
        // Dynamic/macro `#include FOO` or malformed directive: fall back soundly.
        _ => None,
    }
}

/// Scans a C source/header file for all `#include` directives (conservatively ignoring `#if`
/// branches so conditional headers are always hashed). Returns `Fallback` if any directive is
/// dynamic, uses `#include_next`, is malformed, or names an unreadable/missing local header.
fn scan_c_includes(bytes: &[u8], cur_parent: &Path, runtime_dir: &Path) -> IncludeScanResult {
    let mut found = Vec::new();
    let len = bytes.len();
    let mut i = 0usize;
    let mut at_line_start = true;
    let mut in_block_comment = false;

    while i < len {
        let b = bytes[i];
        if in_block_comment {
            if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                if b == b'\n' {
                    at_line_start = true;
                }
                i += 1;
            }
            continue;
        }

        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }

        if at_line_start {
            if b == b' ' || b == b'\t' || b == b'\r' {
                i += 1;
                continue;
            }
            if b == b'\n' {
                i += 1;
                continue;
            }
            if b == b'#' {
                i += 1;
                let mut logical = Vec::new();
                while i < len {
                    if bytes[i] == b'\\' {
                        if i + 1 < len && bytes[i + 1] == b'\n' {
                            i += 2;
                            continue;
                        }
                        if i + 2 < len && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                            i += 3;
                            continue;
                        }
                    }
                    if bytes[i] == b'\n' {
                        i += 1;
                        break;
                    }
                    logical.push(bytes[i]);
                    i += 1;
                }
                match parse_include_directive(&logical, cur_parent, runtime_dir) {
                    Some(Some(path)) => found.push(path),
                    Some(None) => {}
                    None => return IncludeScanResult::Fallback,
                }
                at_line_start = true;
                continue;
            }
            at_line_start = false;
        }

        match b {
            b'\n' => {
                at_line_start = true;
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                at_line_start = false;
            }
            _ => i += 1,
        }
    }

    if in_block_comment {
        return IncludeScanResult::Fallback;
    }
    IncludeScanResult::Found(found)
}

fn collect_runtime_include_closure(
    runtime_c_path: &Path,
    runtime_dir: &Path,
) -> IncludeClosureResult {
    let runtime_dir_canon =
        fs::canonicalize(runtime_dir).unwrap_or_else(|_| runtime_dir.to_path_buf());
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut files = Vec::new();
    queue.push_back(runtime_c_path.to_path_buf());

    while let Some(path) = queue.pop_front() {
        let Ok(canon) = fs::canonicalize(&path) else {
            return IncludeClosureResult::Fallback;
        };
        if !visited.insert(canon.clone()) {
            continue;
        }
        let Ok(bytes) = fs::read(&canon) else {
            return IncludeClosureResult::Fallback;
        };
        let parent = canon.parent().unwrap_or(runtime_dir);
        match scan_c_includes(&bytes, parent, &runtime_dir_canon) {
            IncludeScanResult::Found(includes) => {
                for inc in includes {
                    queue.push_back(inc);
                }
            }
            IncludeScanResult::Fallback => return IncludeClosureResult::Fallback,
        }
        let display_name = canon
            .strip_prefix(&runtime_dir_canon)
            .map(|rel| rel.to_string_lossy().into_owned())
            .unwrap_or_else(|_| canon.to_string_lossy().into_owned());
        files.push((display_name, bytes));
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    IncludeClosureResult::Files(files)
}

fn collect_runtime_source_files(runtime_dir: &Path) -> Option<Vec<PathBuf>> {
    let entries = fs::read_dir(runtime_dir).ok()?;
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if ext == "c" || ext == "h" {
            files.push(path);
        }
    }
    files.sort();
    Some(files)
}

pub(crate) fn compute_cache_key(
    compiler_path: &Path,
    target: Target,
    flags: &[String],
    runtime_c_path: &Path,
) -> Option<String> {
    let runtime_dir = runtime_c_path.parent()?;
    let source_entries: Vec<(String, Vec<u8>)> =
        match collect_runtime_include_closure(runtime_c_path, runtime_dir) {
            IncludeClosureResult::Files(files) if !files.is_empty() => files,
            _ => {
                let source_files = collect_runtime_source_files(runtime_dir)?;
                if source_files.is_empty() {
                    return None;
                }
                let mut entries = Vec::with_capacity(source_files.len());
                for src in source_files {
                    let name = src
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned();
                    let bytes = fs::read(&src).ok()?;
                    entries.push((name, bytes));
                }
                entries
            }
        };

    let mut hasher = Sha256::new();
    hasher.update_field("schema", CACHE_SCHEMA_VERSION.as_bytes());
    hasher.update_field("cli_version", env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update_field("host_os", env::consts::OS.as_bytes());
    hasher.update_field("host_arch", env::consts::ARCH.as_bytes());
    hasher.update_field("target_id", target_id(target).as_bytes());
    hasher.update_field("target_dbg", format!("{target:?}").as_bytes());

    hash_file_identity(&mut hasher, "compiler", compiler_path);
    if let Ok(canon) = fs::canonicalize(compiler_path) {
        if canon != compiler_path {
            hash_file_identity(&mut hasher, "compiler_canon", &canon);
        }
    }

    hash_processor_identity(&mut hasher);

    for flag in flags {
        hasher.update_field("flag", flag.as_bytes());
    }

    hasher.update_field(
        "rt_entry",
        runtime_c_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .as_bytes(),
    );

    for (name, bytes) in source_entries {
        hasher.update_field("src_name", name.as_bytes());
        hasher.update_field("src_bytes", &bytes);
    }

    Some(hasher.finalize_hex())
}

fn cache_entry_path(cache_dir: &Path, key: &str, ext: &str) -> PathBuf {
    cache_dir.join(format!("{CACHE_FILE_PREFIX}{key}{ext}"))
}

fn cache_sidecar_path(cache_dir: &Path, key: &str) -> PathBuf {
    cache_dir.join(format!("{CACHE_FILE_PREFIX}{key}{SIDECAR_EXT}"))
}

fn format_sidecar(key: &str, target: Target, obj_len: u64, obj_sha256: &str) -> String {
    format!(
        "schema={CACHE_SCHEMA_VERSION}\nkey={key}\ntarget={}\nlen={obj_len}\nsha256={obj_sha256}\n",
        target_id(target)
    )
}

fn verify_cached_entry(obj_path: &Path, sidecar_path: &Path, expected_key: &str, target: Target) -> bool {
    read_verified_entry(obj_path, sidecar_path, expected_key, target).is_some()
}

/// Returns the entry's bytes only when they match everything its sidecar says about them.
fn read_verified_entry(
    obj_path: &Path,
    sidecar_path: &Path,
    expected_key: &str,
    target: Target,
) -> Option<Vec<u8>> {
    let Ok(obj_meta) = fs::symlink_metadata(obj_path) else {
        return None;
    };
    if obj_meta.file_type().is_symlink() || !obj_meta.is_file() || obj_meta.len() == 0 {
        return None;
    }

    let Ok(sidecar_meta) = fs::symlink_metadata(sidecar_path) else {
        return None;
    };
    if sidecar_meta.file_type().is_symlink()
        || !sidecar_meta.is_file()
        || sidecar_meta.len() == 0
        || sidecar_meta.len() > MAX_SIDECAR_BYTES
    {
        return None;
    }

    let Ok(sidecar_text) = fs::read_to_string(sidecar_path) else {
        return None;
    };

    let mut schema: Option<&str> = None;
    let mut key: Option<&str> = None;
    let mut tgt: Option<&str> = None;
    let mut len: Option<u64> = None;
    let mut digest: Option<&str> = None;

    for line in sidecar_text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            return None;
        };
        match k {
            "schema" if schema.is_none() => schema = Some(v),
            "key" if key.is_none() => key = Some(v),
            "target" if tgt.is_none() => tgt = Some(v),
            "len" if len.is_none() => match v.parse::<u64>() {
                Ok(n) => len = Some(n),
                Err(_) => return None,
            },
            "sha256" if digest.is_none() => digest = Some(v),
            _ => return None,
        }
    }

    let Some(expected_len) = len else {
        return None;
    };
    let Some(expected_digest) = digest else {
        return None;
    };

    if schema != Some(CACHE_SCHEMA_VERSION)
        || key != Some(expected_key)
        || tgt != Some(target_id(target))
        || expected_len == 0
        || expected_len != obj_meta.len()
        || !is_lower_hex_64(expected_digest)
    {
        return None;
    }

    let Ok(obj_bytes) = fs::read(obj_path) else {
        return None;
    };
    if obj_bytes.len() as u64 != expected_len {
        return None;
    }
    if !has_valid_object_header(target, &obj_bytes) {
        return None;
    }
    (sha256_bytes(&obj_bytes) == expected_digest).then_some(obj_bytes)
}

fn remove_entry_pair(obj_path: &Path, sidecar_path: &Path) {
    let _ = fs::remove_file(obj_path);
    let _ = fs::remove_file(sidecar_path);
}

fn touch_mtime(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return;
        }
    } else {
        return;
    }
    if let Ok(file) = OpenOptions::new().write(true).open(path) {
        let _ = file.set_modified(SystemTime::now());
    }
}

fn parse_managed_key<'a>(name: &'a str, ext: &str) -> Option<&'a str> {
    let rest = name.strip_prefix(CACHE_FILE_PREFIX)?;
    let key = rest.strip_suffix(ext)?;
    if is_lower_hex_64(key) {
        Some(key)
    } else {
        None
    }
}

fn is_active_tmp_name(name: &str) -> bool {
    name.starts_with(TMP_FILE_PREFIX) && name.contains(".tmp.")
}

struct ManagedEntry {
    key: String,
    obj_path: PathBuf,
    sidecar_path: PathBuf,
    bytes: u64,
    mtime: SystemTime,
}

fn remove_file_ignoring_not_found(path: &Path) -> Result<(), std::io::Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Evicts oldest-mtime stale cache entries until total bytes and entry count fit within `budget`.
///
/// Never deletes active `.tmp.` files younger than `STALE_TMP_MAX_AGE`, never removes the
/// `protected_key` entry, and never panics or aborts a build on concurrent eviction races.
pub(crate) fn evict_cache_entries(cache_dir: &Path, budget: CacheBudget, protected_key: &str) {
    let read_dir = match fs::read_dir(cache_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            eprintln!("phasec: warning: failed to scan rt_cache for eviction: {e}");
            return;
        }
    };

    let now = SystemTime::now();
    let mut obj_keys = HashSet::new();
    let mut sidecar_entries: Vec<(String, PathBuf, u64, SystemTime)> = Vec::new();
    let mut managed_objs: Vec<(String, PathBuf, u64, SystemTime)> = Vec::new();

    for entry_res in read_dir {
        let Ok(entry) = entry_res else {
            continue;
        };
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }

        if is_active_tmp_name(name) {
            if let Ok(mtime) = meta.modified() {
                if let Ok(age) = now.duration_since(mtime) {
                    if age > STALE_TMP_MAX_AGE {
                        let _ = remove_file_ignoring_not_found(&path);
                    }
                }
            }
            continue;
        }

        let entry_key = [OBJ_EXT, PROGRAM_EXT]
            .iter()
            .find_map(|ext| parse_managed_key(name, ext));
        if let Some(key) = entry_key {
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            obj_keys.insert(key.to_string());
            managed_objs.push((key.to_string(), path, meta.len(), mtime));
        } else if let Some(key) = parse_managed_key(name, SIDECAR_EXT) {
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            sidecar_entries.push((key.to_string(), path, meta.len(), mtime));
        }
    }

    let mut sidecar_bytes_by_key = std::collections::HashMap::with_capacity(sidecar_entries.len());
    for (key, path, len, mtime) in sidecar_entries {
        if !obj_keys.contains(&key) && key != protected_key {
            let is_stale = now
                .duration_since(mtime)
                .map(|age| age > STALE_TMP_MAX_AGE)
                .unwrap_or(false);
            if is_stale {
                let _ = remove_file_ignoring_not_found(&path);
            }
        } else {
            sidecar_bytes_by_key.insert(key, len);
        }
    }

    let mut entries: Vec<ManagedEntry> = Vec::with_capacity(managed_objs.len());
    let mut total_bytes: u64 = 0;
    for (key, obj_path, obj_len, mtime) in managed_objs {
        let sidecar_len = sidecar_bytes_by_key.get(&key).copied().unwrap_or(0);
        let bytes = obj_len.saturating_add(sidecar_len);
        total_bytes = total_bytes.saturating_add(bytes);
        entries.push(ManagedEntry {
            sidecar_path: cache_sidecar_path(cache_dir, &key),
            key,
            obj_path,
            bytes,
            mtime,
        });
    }

    let mut total_entries = entries.len();
    if total_entries <= budget.max_entries && total_bytes <= budget.max_bytes {
        return;
    }

    entries.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.key.cmp(&b.key)));

    for entry in entries {
        if total_entries <= budget.max_entries && total_bytes <= budget.max_bytes {
            break;
        }
        if entry.key == protected_key {
            continue;
        }

        let obj_rm = remove_file_ignoring_not_found(&entry.obj_path);
        let sidecar_rm = remove_file_ignoring_not_found(&entry.sidecar_path);
        match (obj_rm, sidecar_rm) {
            (Ok(()), Ok(())) => {
                total_entries = total_entries.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(entry.bytes);
            }
            (Err(e), _) | (_, Err(e)) => {
                eprintln!(
                    "phasec: warning: failed to evict rt_cache entry {}: {e}",
                    entry.obj_path.display()
                );
            }
        }
    }
}

fn next_tmp_path(cache_dir: &Path, key: &str, ext: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    cache_dir.join(format!("{TMP_FILE_PREFIX}{key}.{pid}.{seq}.{nanos}.tmp{ext}"))
}

fn write_atomic_temp_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.flush()
}

/// Core implementation parameterized by compiler, runtime_c_path, cache_dir, and budget for
/// deterministic unit testing as well as production CLI use.
pub(crate) fn get_or_compile_runtime_object_with_budget(
    compiler_path: &Path,
    runtime_c_path: &Path,
    cache_dir: &Path,
    target: Target,
    opt_level: u8,
    sanitize: bool,
    budget: CacheBudget,
) -> Option<PathBuf> {
    if budget.max_bytes == 0 || budget.max_entries == 0 {
        return None;
    }

    let flags = clang_rt_compile_flags(target, opt_level, sanitize);
    let key = compute_cache_key(compiler_path, target, &flags, runtime_c_path)?;
    if !is_lower_hex_64(&key) {
        return None;
    }

    let cached_obj = cache_entry_path(cache_dir, &key, OBJ_EXT);
    let cached_sidecar = cache_sidecar_path(cache_dir, &key);

    // Check existing entry fail-closed: reject missing sidecars, truncated/corrupt objects,
    // wrong headers, or symlinks, and remove bad artifacts before rebuilding.
    // Avoid deleting a fresh sidecar-only entry so we do not race an in-flight writer between
    // its sidecar and object renames; orphan sidecars are reaped by eviction once stale.
    let obj_meta_opt = fs::symlink_metadata(&cached_obj).ok();
    let sidecar_meta_opt = fs::symlink_metadata(&cached_sidecar).ok();
    if obj_meta_opt.is_some() {
        if verify_cached_entry(&cached_obj, &cached_sidecar, &key, target) {
            touch_mtime(&cached_obj);
            touch_mtime(&cached_sidecar);
            return Some(cached_obj);
        }
        remove_entry_pair(&cached_obj, &cached_sidecar);
    } else if sidecar_meta_opt
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink() || !m.is_file())
    {
        let _ = fs::remove_file(&cached_sidecar);
    }

    fs::create_dir_all(cache_dir).ok()?;

    let tmp_obj = next_tmp_path(cache_dir, &key, OBJ_EXT);
    let mut guard = TempFileGuard::new();
    guard.track(tmp_obj.clone());

    let runtime_dir = runtime_c_path.parent()?;
    let mut cmd = Command::new(compiler_path);
    cmd.arg("-c");
    for flag in &flags {
        cmd.arg(flag);
    }
    cmd.arg("-I")
        .arg(runtime_dir)
        .arg(runtime_c_path)
        .arg("-o")
        .arg(&tmp_obj);

    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }

    let obj_meta = fs::symlink_metadata(&tmp_obj).ok()?;
    if obj_meta.file_type().is_symlink() || !obj_meta.is_file() || obj_meta.len() == 0 {
        return None;
    }

    let obj_bytes = fs::read(&tmp_obj).ok()?;
    commit_entry(cache_dir, &key, OBJ_EXT, target, budget, &tmp_obj, &obj_bytes, guard)?;
    Some(cached_obj)
}

/// Moves a finished temporary file into the cache under `key`, with its sidecar, then evicts.
/// `guard` already tracks `tmp_obj`, so every early return leaves no temporary files.
fn commit_entry(
    cache_dir: &Path,
    key: &str,
    ext: &str,
    target: Target,
    budget: CacheBudget,
    tmp_obj: &Path,
    obj_bytes: &[u8],
    mut guard: TempFileGuard,
) -> Option<()> {
    let cached_obj = cache_entry_path(cache_dir, key, ext);
    let cached_sidecar = cache_sidecar_path(cache_dir, key);
    if !has_valid_object_header(target, obj_bytes) {
        return None;
    }
    let obj_len = obj_bytes.len() as u64;
    let obj_sha256 = sha256_bytes(obj_bytes);
    let sidecar_content = format_sidecar(key, target, obj_len, &obj_sha256);
    let entry_total_bytes = obj_len.saturating_add(sidecar_content.len() as u64);

    // Fail closed if the single compiled artifact exceeds the configured cache budget.
    if entry_total_bytes > budget.max_bytes {
        return None;
    }

    let tmp_sidecar = next_tmp_path(cache_dir, key, SIDECAR_EXT);
    guard.track(tmp_sidecar.clone());
    write_atomic_temp_file(&tmp_sidecar, sidecar_content.as_bytes()).ok()?;

    // Atomic same-directory renames; verify the committed pair fail-closed so concurrent
    // writers can never return a mismatched object/sidecar or leave partial entries.
    if fs::rename(&tmp_sidecar, &cached_sidecar).is_err() {
        if verify_cached_entry(&cached_obj, &cached_sidecar, key, target) {
            return Some(());
        }
        return None;
    }
    guard.disarm_one(&tmp_sidecar);

    if fs::rename(tmp_obj, &cached_obj).is_err() {
        if verify_cached_entry(&cached_obj, &cached_sidecar, key, target) {
            return Some(());
        }
        remove_entry_pair(&cached_obj, &cached_sidecar);
        return None;
    }
    guard.disarm_one(tmp_obj);

    if !verify_cached_entry(&cached_obj, &cached_sidecar, key, target) {
        remove_entry_pair(&cached_obj, &cached_sidecar);
        return None;
    }

    evict_cache_entries(cache_dir, budget, key);
    Some(())
}

/// Core implementation using the default cache budget.
#[cfg(test)]
pub(crate) fn get_or_compile_runtime_object_in(
    compiler_path: &Path,
    runtime_c_path: &Path,
    cache_dir: &Path,
    target: Target,
    opt_level: u8,
    sanitize: bool,
) -> Option<PathBuf> {
    get_or_compile_runtime_object_with_budget(
        compiler_path,
        runtime_c_path,
        cache_dir,
        target,
        opt_level,
        sanitize,
        CacheBudget::default(),
    )
}

/// Returns a precompiled, content-hashed, integrity-verified `phase_rt_<hash>.o` path when
/// caching is applicable, or `None` to fall back cleanly to `phase-codegen`'s default
/// `runtime/phase_rt.c` compilation.
fn cached_runtime_object(
    target: Target,
    opt_level: u8,
    sanitize: bool,
    extra_c_sources_empty: bool,
) -> Option<PathBuf> {
    if !extra_c_sources_empty {
        return None;
    }
    if matches!(target, Target::Wasm32 | Target::WasiP2 | Target::Nvptx64) {
        return None;
    }

    let budget = resolve_cache_budget()?;
    let cache_dir = resolve_cache_dir()?;
    let runtime_c_path = resolve_runtime_c_path()?;
    let compiler_path = resolve_executable_on_path("clang")
        .or_else(|| resolve_executable_on_path("cc"))
        .or_else(|| resolve_executable_on_path("gcc"))?;

    get_or_compile_runtime_object_with_budget(
        &compiler_path,
        &runtime_c_path,
        &cache_dir,
        target,
        opt_level,
        sanitize,
        budget,
    )
}

/// The same folder and rules, for outputs whose key `phase-codegen` works out.
struct DiskBuildCache {
    dir: PathBuf,
    budget: CacheBudget,
    target: Target,
}

impl DiskBuildCache {
    fn open(target: Target) -> Option<Self> {
        Some(Self {
            budget: resolve_cache_budget()?,
            dir: resolve_cache_dir()?,
            target,
        })
    }

    fn entry_key(&self, key: &BuildKey) -> Option<String> {
        let mut hasher = Sha256::new();
        hasher.update_field("schema", CACHE_SCHEMA_VERSION.as_bytes());
        hasher.update_field("output", format!("{:?}", key.output).as_bytes());
        hasher.update_field("cli_version", env!("CARGO_PKG_VERSION").as_bytes());
        hash_file_identity(&mut hasher, "phasec", &env::current_exe().ok()?);
        hasher.update_field("target_id", target_id(self.target).as_bytes());
        for (name, bytes) in key.parts() {
            hasher.update_field(name, bytes);
        }
        Some(hasher.finalize_hex())
    }
}

impl BuildCache for DiskBuildCache {
    fn restore(&self, wanted: &BuildKey, out: &Path) -> bool {
        let Some(key) = self.entry_key(wanted) else {
            return false;
        };
        let cached = cache_entry_path(&self.dir, &key, entry_ext(wanted.output));
        let sidecar = cache_sidecar_path(&self.dir, &key);
        if fs::symlink_metadata(&cached).is_err() || !only_we_can_write(&self.dir, out) {
            return false;
        }
        let Some(bytes) = read_verified_entry(&cached, &sidecar, &key, self.target) else {
            remove_entry_pair(&cached, &sidecar);
            return false;
        };
        // The caller gets its own copy of the bytes just checked, so nothing that happens to the
        // cache afterwards (eviction, another build, a full disk) can reach it.
        if write_output(out, &bytes, wanted.output).is_err() {
            return false;
        }
        touch_mtime(&cached);
        touch_mtime(&sidecar);
        true
    }

    fn store(&self, wanted: &BuildKey, built: &Path) {
        let Some(key) = self.entry_key(wanted) else {
            return;
        };
        if fs::create_dir_all(&self.dir).is_err() || !only_we_can_write(&self.dir, built) {
            return;
        }
        let Ok(bytes) = fs::read(built) else {
            return;
        };
        let ext = entry_ext(wanted.output);
        let tmp = next_tmp_path(&self.dir, &key, ext);
        let mut guard = TempFileGuard::new();
        guard.track(tmp.clone());
        if write_atomic_temp_file(&tmp, &bytes).is_ok() {
            let _ = commit_entry(&self.dir, &key, ext, self.target, self.budget, &tmp, &bytes, guard);
        }
    }
}

fn entry_ext(output: BuildOutput) -> &'static str {
    match output {
        BuildOutput::RuntimeObject => OBJ_EXT,
        BuildOutput::Program => PROGRAM_EXT,
    }
}

fn write_output(out: &Path, bytes: &[u8], output: BuildOutput) -> Result<(), std::io::Error> {
    let mut open = OpenOptions::new();
    open.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if output == BuildOutput::Program {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o777); // less the umask, as the linker does
    }
    #[cfg(not(unix))]
    let _ = output;
    open.open(out)?.write_all(bytes)
}

/// True when `dir` belongs to whoever made `our_file` (or to root) and is closed to everybody
/// else. The checksum catches damage; this catches an entry planted by another user.
#[cfg(unix)]
fn only_we_can_write(dir: &Path, our_file: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Some(our_dir) = our_file.parent() else {
        return false;
    };
    match (fs::metadata(dir), fs::metadata(our_dir)) {
        (Ok(dir), Ok(ours)) => {
            (dir.uid() == ours.uid() || dir.uid() == 0) && dir.mode() & 0o002 == 0
        }
        _ => false,
    }
}

#[cfg(not(unix))]
fn only_we_can_write(_dir: &Path, _our_file: &Path) -> bool {
    true
}

/// Builds a program, reusing the runtime parts that were compiled before.
pub fn compile_executable(ir: &str, opts: &CompileOptions, out: &Path) -> Result<(), CodegenError> {
    compile_with_cache(ir, opts, out, false)
}

/// Builds a program that is about to be run and thrown away, or takes the one kept from last time.
pub fn compile_for_run(ir: &str, opts: &CompileOptions, out: &Path) -> Result<(), CodegenError> {
    compile_with_cache(ir, opts, out, !env_switch_is_on("PHASE_NO_RUN_CACHE"))
}

fn compile_with_cache(
    ir: &str,
    opts: &CompileOptions,
    out: &Path,
    keep_program: bool,
) -> Result<(), CodegenError> {
    let mut opts = opts.clone();
    if opts.runtime_c_path.is_none() && phase_codegen::needs_c_runtime(ir, &opts) {
        opts.runtime_c_path = cached_runtime_object(
            opts.target,
            opts.opt_level,
            opts.sanitize,
            opts.extra_c_sources.is_empty(),
        );
    }
    let opts = &opts;
    match DiskBuildCache::open(opts.target) {
        Some(cache) => compile_to_executable_cached(ir, opts, out, &cache, keep_program),
        None => phase_codegen::compile_to_executable(ir, opts, out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    const FAKE_MACHO_PAYLOAD: &[u8] = b"\xcf\xfa\xed\xfeFAKE_OBJ_PAYLOAD";

    #[test]
    fn sha256_matches_fips_vectors() {
        let h_empty = Sha256::new().finalize_hex();
        assert_eq!(
            h_empty,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let mut h_abc = Sha256::new();
        h_abc.update(b"abc");
        assert_eq!(
            h_abc.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[cfg(unix)]
    fn make_counting_compiler(dir: &Path, count_file: &Path, payload: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let script = dir.join("fake_clang.sh");
        let body = format!(
            "#!/bin/sh\n\
             echo x >> \"{}\"\n\
             out=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"-o\" ]; then\n\
                 shift\n\
                 out=\"$1\"\n\
               fi\n\
               shift\n\
             done\n\
             printf '{payload}' > \"$out\"\n",
            count_file.display()
        );
        fs::write(&script, body).expect("write fake clang");
        let mut perms = fs::metadata(&script).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("chmod");
        script
    }

    #[cfg(unix)]
    fn make_default_fake_clang(dir: &Path, count_file: &Path) -> PathBuf {
        make_counting_compiler(dir, count_file, "\\317\\372\\355\\376FAKE_OBJ_PAYLOAD")
    }

    #[cfg(unix)]
    fn make_failing_compiler(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let script = dir.join("failing_clang.sh");
        let body = "#!/bin/sh\n\
             out=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"-o\" ]; then\n\
                 shift\n\
                 out=\"$1\"\n\
               fi\n\
               shift\n\
             done\n\
             printf 'PARTIAL' > \"$out\"\n\
             exit 1\n";
        fs::write(&script, body).expect("write failing clang");
        let mut perms = fs::metadata(&script).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("chmod");
        script
    }

    fn set_file_mtime(path: &Path, secs_since_epoch: u64) {
        let f = OpenOptions::new().write(true).open(path).expect("open for mtime");
        f.set_modified(UNIX_EPOCH + Duration::from_secs(secs_since_epoch))
            .expect("set mtime");
    }

    fn count_managed_objs(cache_dir: &Path) -> Vec<PathBuf> {
        let mut objs = Vec::new();
        for entry in fs::read_dir(cache_dir).expect("read_dir").flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if parse_managed_key(&name, OBJ_EXT).is_some() {
                objs.push(entry.path());
            }
        }
        objs.sort();
        objs
    }

    fn sidecar_for(obj: &Path) -> PathBuf {
        let name = obj.file_name().unwrap().to_str().unwrap();
        let key = parse_managed_key(name, OBJ_EXT).unwrap();
        cache_sidecar_path(obj.parent().unwrap(), key)
    }

    #[test]
    #[cfg(unix)]
    fn cache_hit_and_invalidation_on_source_header_and_flags() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt_dir = tmp.path().join("runtime");
        let cache_dir = tmp.path().join("cache");
        let count_file = tmp.path().join("compile_count.txt");
        fs::create_dir_all(&rt_dir).expect("mkdir rt");

        let rt_c = rt_dir.join("phase_rt.c");
        let rt_h = rt_dir.join("phase_rt.h");
        fs::write(&rt_h, "#define PHASE_VER 1\n").expect("write h");
        fs::write(
            &rt_c,
            "#include \"phase_rt.h\"\nint rt_fn(void) { return PHASE_VER; }\n",
        )
        .expect("write c");

        let fake_clang = make_default_fake_clang(tmp.path(), &count_file);

        // 1. Cold miss -> compiles once.
        let obj1 = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .expect("cold compile");
        assert!(obj1.is_file());
        assert!(sidecar_for(&obj1).is_file());
        assert_eq!(fs::read(&obj1).unwrap(), FAKE_MACHO_PAYLOAD);
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);

        // 2. Warm hit -> zero recompilation, exact same path.
        let obj2 = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .expect("warm hit");
        assert_eq!(obj1, obj2);
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);

        // 3. Flag change (opt_level 2 -> 3) -> invalidates and recompiles.
        let obj3 = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            3,
            false,
        )
        .expect("opt3 compile");
        assert_ne!(obj1, obj3);
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 2);

        // 4. Header edit -> invalidates even with same opt_level=2.
        fs::write(&rt_h, "#define PHASE_VER 2\n").expect("edit h");
        let obj4 = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .expect("header invalidation");
        assert_ne!(obj1, obj4);
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 3);

        // 5. C source edit -> invalidates again.
        fs::write(
            &rt_c,
            "#include \"phase_rt.h\"\nint rt_fn(void) { return PHASE_VER + 1; }\n",
        )
        .expect("edit c");
        let obj5 = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .expect("source invalidation");
        assert_ne!(obj4, obj5);
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 4);
    }

    #[test]
    #[cfg(unix)]
    fn concurrent_cold_cache_builds_are_race_free() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt_dir = tmp.path().join("runtime");
        let cache_dir = Arc::new(tmp.path().join("cache"));
        let count_file = tmp.path().join("compile_count.txt");
        fs::create_dir_all(&rt_dir).expect("mkdir rt");

        let rt_c = Arc::new(rt_dir.join("phase_rt.c"));
        fs::write(&*rt_c, "int rt_fn(void) { return 7; }\n").expect("write c");
        let fake_clang = Arc::new(make_default_fake_clang(tmp.path(), &count_file));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let clang = Arc::clone(&fake_clang);
            let c_path = Arc::clone(&rt_c);
            let c_dir = Arc::clone(&cache_dir);
            handles.push(thread::spawn(move || {
                get_or_compile_runtime_object_in(
                    &clang,
                    &c_path,
                    &c_dir,
                    Target::NativeArm64,
                    2,
                    false,
                )
                .expect("concurrent compile")
            }));
        }

        let results: Vec<PathBuf> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for p in &results {
            assert_eq!(p, &results[0]);
            assert_eq!(fs::read(p).unwrap(), FAKE_MACHO_PAYLOAD);
            assert!(sidecar_for(p).is_file());
        }

        let leftover_temps: Vec<_> = fs::read_dir(&*cache_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "leftover temp files: {leftover_temps:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn eviction_enforces_max_bytes_and_preserves_most_recent_and_active_tmp() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt_dir = tmp.path().join("runtime");
        let cache_dir = tmp.path().join("cache");
        let count_file = tmp.path().join("compile_count.txt");
        fs::create_dir_all(&rt_dir).expect("mkdir rt");
        fs::create_dir_all(&cache_dir).expect("mkdir cache");

        let rt_c = rt_dir.join("phase_rt.c");
        let fake_clang = make_default_fake_clang(tmp.path(), &count_file);

        // Compute exact single-entry size (obj + sidecar).
        fs::write(&rt_c, "int rt_fn(void) { return 0; }\n").unwrap();
        let seed = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .unwrap();
        let single_bytes =
            fs::metadata(&seed).unwrap().len() + fs::metadata(sidecar_for(&seed)).unwrap().len();
        let budget = CacheBudget {
            max_bytes: single_bytes * 2,
            max_entries: 16,
        };
        set_file_mtime(&seed, 1_700_000_001);

        // Place an active (fresh) temp file that eviction must NOT remove.
        let active_tmp = cache_dir.join(".phase_rt_active.123.0.1.tmp.o");
        fs::write(&active_tmp, b"ACTIVE").unwrap();

        let mut objs = vec![seed];
        for i in 1..4u64 {
            fs::write(&rt_c, format!("int rt_fn(void) {{ return {i}; }}\n")).unwrap();
            let obj = get_or_compile_runtime_object_with_budget(
                &fake_clang,
                &rt_c,
                &cache_dir,
                Target::NativeArm64,
                2,
                false,
                budget,
            )
            .expect("compile under budget");
            set_file_mtime(&obj, 1_700_000_001 + i * 10);
            objs.push(obj);
        }

        let remaining = count_managed_objs(&cache_dir);
        assert_eq!(remaining.len(), 2, "expected 2 remaining entries: {remaining:?}");
        assert!(!objs[0].exists(), "oldest entry should be evicted");
        assert!(!sidecar_for(&objs[0]).exists(), "oldest sidecar should be evicted");
        assert!(!objs[1].exists(), "second oldest entry should be evicted");
        assert!(objs[2].exists(), "second newest entry should remain");
        assert!(objs[3].exists(), "most recent entry should remain");
        assert!(active_tmp.exists(), "active temp file must not be evicted");

        let total_bytes: u64 = remaining
            .iter()
            .map(|p| fs::metadata(p).unwrap().len() + fs::metadata(sidecar_for(p)).unwrap().len())
            .sum();
        assert!(
            total_bytes <= budget.max_bytes,
            "total_bytes={total_bytes} exceeded max_bytes={}",
            budget.max_bytes
        );

        // Most recent entry still hits cache with zero extra compilation.
        let compiles_before = fs::read_to_string(&count_file).unwrap().lines().count();
        let hit = get_or_compile_runtime_object_with_budget(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
            budget,
        )
        .unwrap();
        assert_eq!(hit, objs[3]);
        assert_eq!(
            fs::read_to_string(&count_file).unwrap().lines().count(),
            compiles_before
        );
    }

    #[test]
    #[cfg(unix)]
    fn eviction_enforces_max_entries_and_cleans_stale_tmp_and_orphan_sidecar() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt_dir = tmp.path().join("runtime");
        let cache_dir = tmp.path().join("cache");
        let count_file = tmp.path().join("compile_count.txt");
        fs::create_dir_all(&rt_dir).expect("mkdir rt");
        fs::create_dir_all(&cache_dir).expect("mkdir cache");

        let rt_c = rt_dir.join("phase_rt.c");
        let fake_clang = make_default_fake_clang(tmp.path(), &count_file);
        let budget = CacheBudget {
            max_bytes: 10 * 1024 * 1024,
            max_entries: 2,
        };

        let stale_tmp = cache_dir.join(".phase_rt_stale.999.0.1.tmp.o");
        fs::write(&stale_tmp, b"STALE").unwrap();
        set_file_mtime(&stale_tmp, 1_600_000_000);

        let fresh_tmp = cache_dir.join(".phase_rt_fresh.999.1.2.tmp.o");
        fs::write(&fresh_tmp, b"FRESH").unwrap();

        let orphan_key = "a".repeat(64);
        let orphan_sidecar = cache_sidecar_path(&cache_dir, &orphan_key);
        fs::write(&orphan_sidecar, "schema=phase_rt_cache_v2\n").unwrap();
        set_file_mtime(&orphan_sidecar, 1_600_000_000);

        let inflight_key = "b".repeat(64);
        let inflight_sidecar = cache_sidecar_path(&cache_dir, &inflight_key);
        fs::write(&inflight_sidecar, "schema=phase_rt_cache_v2\n").unwrap();

        let mut objs = Vec::new();
        for i in 0..4u64 {
            fs::write(&rt_c, format!("int entry_{i}(void) {{ return {i}; }}\n")).unwrap();
            let obj = get_or_compile_runtime_object_with_budget(
                &fake_clang,
                &rt_c,
                &cache_dir,
                Target::NativeArm64,
                2,
                false,
                budget,
            )
            .unwrap();
            set_file_mtime(&obj, 1_700_000_000 + i * 10);
            objs.push(obj);
        }

        let remaining = count_managed_objs(&cache_dir);
        assert_eq!(remaining.len(), 2, "expected 2 entries: {remaining:?}");
        assert!(objs[2].exists());
        assert!(objs[3].exists());
        assert!(!stale_tmp.exists(), "stale tmp should be cleaned");
        assert!(fresh_tmp.exists(), "fresh tmp must be preserved");
        assert!(!orphan_sidecar.exists(), "stale orphan sidecar should be cleaned");
        assert!(
            inflight_sidecar.exists(),
            "fresh sidecar-only entry must be preserved against in-flight rename race"
        );
    }

    #[test]
    #[cfg(unix)]
    fn corrupt_truncated_unverified_and_wrong_target_entries_are_rejected_and_rebuilt() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt_dir = tmp.path().join("runtime");
        let cache_dir = tmp.path().join("cache");
        let count_file = tmp.path().join("compile_count.txt");
        fs::create_dir_all(&rt_dir).expect("mkdir rt");

        let rt_c = rt_dir.join("phase_rt.c");
        fs::write(&rt_c, "int rt_fn(void) { return 42; }\n").unwrap();
        let fake_clang = make_default_fake_clang(tmp.path(), &count_file);

        let obj = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .unwrap();
        let sidecar = sidecar_for(&obj);
        let key = parse_managed_key(obj.file_name().unwrap().to_str().unwrap(), OBJ_EXT)
            .unwrap()
            .to_string();
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);

        // A. Truncated object -> rejected and rebuilt.
        fs::write(&obj, b"\xcf").unwrap();
        let rebuilt_a = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .unwrap();
        assert_eq!(rebuilt_a, obj);
        assert_eq!(fs::read(&obj).unwrap(), FAKE_MACHO_PAYLOAD);
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 2);

        // B. Single-byte bit-flip (same length & valid magic) -> SHA-256 mismatch -> rebuilt.
        let mut flipped = FAKE_MACHO_PAYLOAD.to_vec();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        fs::write(&obj, &flipped).unwrap();
        let _ = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .unwrap();
        assert_eq!(fs::read(&obj).unwrap(), FAKE_MACHO_PAYLOAD);
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 3);

        // C. Missing sidecar (legacy/unverified object) -> rejected and rebuilt.
        fs::remove_file(&sidecar).unwrap();
        let _ = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .unwrap();
        assert!(sidecar.is_file());
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 4);

        // D. Wrong target in sidecar -> rejected and rebuilt.
        let bad_target_sidecar = format_sidecar(
            &key,
            Target::LinuxX86_64,
            FAKE_MACHO_PAYLOAD.len() as u64,
            &sha256_bytes(FAKE_MACHO_PAYLOAD),
        );
        fs::write(&sidecar, bad_target_sidecar).unwrap();
        let _ = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .unwrap();
        assert!(fs::read_to_string(&sidecar)
            .unwrap()
            .contains("target=aarch64-apple-darwin"));
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 5);

        // E. Invalid object header magic even if sidecar SHA-256 matches -> rejected and rebuilt.
        let garbage = b"NOT_AN_OBJECT_FILE";
        fs::write(&obj, garbage).unwrap();
        fs::write(
            &sidecar,
            format_sidecar(
                &key,
                Target::NativeArm64,
                garbage.len() as u64,
                &sha256_bytes(garbage),
            ),
        )
        .unwrap();
        let _ = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .unwrap();
        assert_eq!(fs::read(&obj).unwrap(), FAKE_MACHO_PAYLOAD);
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 6);
    }

    #[test]
    #[cfg(unix)]
    fn symlink_cache_entry_is_rejected_without_modifying_target() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tempdir");
        let rt_dir = tmp.path().join("runtime");
        let cache_dir = tmp.path().join("cache");
        let count_file = tmp.path().join("compile_count.txt");
        fs::create_dir_all(&rt_dir).expect("mkdir rt");
        fs::create_dir_all(&cache_dir).expect("mkdir cache");

        let rt_c = rt_dir.join("phase_rt.c");
        fs::write(&rt_c, "int rt_fn(void) { return 99; }\n").unwrap();
        let fake_clang = make_default_fake_clang(tmp.path(), &count_file);

        let flags = clang_rt_compile_flags(Target::NativeArm64, 2, false);
        let key = compute_cache_key(&fake_clang, Target::NativeArm64, &flags, &rt_c).unwrap();
        let obj_path = cache_entry_path(&cache_dir, &key, OBJ_EXT);
        let sidecar_path = cache_sidecar_path(&cache_dir, &key);

        let external_target = tmp.path().join("external.o");
        fs::write(&external_target, b"\xcf\xfa\xed\xfeEXTERNAL").unwrap();
        symlink(&external_target, &obj_path).unwrap();
        fs::write(
            &sidecar_path,
            format_sidecar(
                &key,
                Target::NativeArm64,
                b"\xcf\xfa\xed\xfeEXTERNAL".len() as u64,
                &sha256_bytes(b"\xcf\xfa\xed\xfeEXTERNAL"),
            ),
        )
        .unwrap();

        let rebuilt = get_or_compile_runtime_object_in(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        )
        .unwrap();
        assert_eq!(rebuilt, obj_path);
        assert!(!fs::symlink_metadata(&obj_path).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&obj_path).unwrap(), FAKE_MACHO_PAYLOAD);
        assert_eq!(fs::read(&external_target).unwrap(), b"\xcf\xfa\xed\xfeEXTERNAL");
    }

    #[test]
    fn parse_max_bytes_handles_valid_zero_and_invalid_fail_closed() {
        assert_eq!(parse_max_bytes_value("1024"), Ok(Some(1024)));
        assert_eq!(parse_max_bytes_value(" 268435456 "), Ok(Some(268_435_456)));
        assert_eq!(parse_max_bytes_value("0"), Ok(None));
        assert_eq!(parse_max_bytes_value("000"), Ok(None));

        for bad in [
            "",
            "   ",
            "-1",
            "+10",
            "abc",
            "10mb",
            "12.34",
            "999999999999999999999999999999",
        ] {
            assert!(
                parse_max_bytes_value(bad).is_err(),
                "expected Err for invalid PHASE_RT_CACHE_MAX_BYTES={bad:?}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn oversize_entry_and_failed_compile_leave_zero_temp_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt_dir = tmp.path().join("runtime");
        let cache_dir = tmp.path().join("cache");
        let count_file = tmp.path().join("compile_count.txt");
        fs::create_dir_all(&rt_dir).expect("mkdir rt");

        let rt_c = rt_dir.join("phase_rt.c");
        fs::write(&rt_c, "int rt_fn(void) { return 1; }\n").unwrap();
        let fake_clang = make_default_fake_clang(tmp.path(), &count_file);

        // Single entry exceeds tiny budget -> returns None, leaves cache empty.
        let tiny_budget = CacheBudget {
            max_bytes: 16,
            max_entries: 16,
        };
        let res = get_or_compile_runtime_object_with_budget(
            &fake_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
            tiny_budget,
        );
        assert!(res.is_none());
        let entries: Vec<_> = fs::read_dir(&cache_dir).unwrap().flatten().collect();
        assert!(entries.is_empty(), "expected empty cache dir, got {entries:?}");

        // Failing compiler writes partial bytes and exits non-zero -> leaves cache empty.
        let failing_clang = make_failing_compiler(tmp.path());
        let res2 = get_or_compile_runtime_object_in(
            &failing_clang,
            &rt_c,
            &cache_dir,
            Target::NativeArm64,
            2,
            false,
        );
        assert!(res2.is_none());
        let entries2: Vec<_> = fs::read_dir(&cache_dir).unwrap().flatten().collect();
        assert!(entries2.is_empty(), "expected empty cache dir, got {entries2:?}");
    }

    #[test]
    fn include_closure_ignores_unrelated_files_tracks_transitive_and_falls_back() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rt_dir = tmp.path().join("runtime");
        let sub_dir = rt_dir.join("sub");
        fs::create_dir_all(&sub_dir).expect("mkdir sub");

        let rt_c = rt_dir.join("phase_rt.c");
        let rt_h = rt_dir.join("phase_rt.h");
        let sub_h = sub_dir.join("helper.h");
        let leaf_h = sub_dir.join("leaf.h");
        let angle_h = rt_dir.join("local_angle.h");
        let unrelated_c = rt_dir.join("unrelated.c");
        let unrelated_h = rt_dir.join("unrelated.h");
        let compiler = tmp.path().join("clang");
        fs::write(&compiler, b"fake").unwrap();

        fs::write(&leaf_h, "#define LEAF 1\n").unwrap();
        fs::write(&sub_h, "#include \"leaf.h\"\n#define SUB LEAF\n").unwrap();
        fs::write(&angle_h, "#define ANGLE 2\n").unwrap();
        fs::write(
            &rt_h,
            "/* #include \"missing_in_comment.h\" */\n\
             // #include DYNAMIC_IN_LINE_COMMENT\n\
             #include /* inline */ \"sub/helper.h\"\n\
             #include <local_angle.h>\n\
             #include <stdio.h>\n",
        )
        .unwrap();
        fs::write(
            &rt_c,
            "#include \"phase_rt.h\"\n\
             const char *s = \"#include DYNAMIC_IN_STRING\";\n\
             int rt_fn(void) { return SUB + ANGLE; }\n",
        )
        .unwrap();
        fs::write(&unrelated_c, "int other(void) { return 1; }\n").unwrap();
        fs::write(&unrelated_h, "#define OTHER 1\n").unwrap();

        let flags = clang_rt_compile_flags(Target::NativeArm64, 2, false);
        let key_base = compute_cache_key(&compiler, Target::NativeArm64, &flags, &rt_c).unwrap();

        // Editing or adding an unrelated file must NOT change the key.
        fs::write(&unrelated_c, "int other(void) { return 999; }\n").unwrap();
        fs::write(&unrelated_h, "#define OTHER 999\n").unwrap();
        fs::write(rt_dir.join("extra_unused.c"), "int x(void) { return 0; }\n").unwrap();
        let key_after_unrelated =
            compute_cache_key(&compiler, Target::NativeArm64, &flags, &rt_c).unwrap();
        assert_eq!(key_base, key_after_unrelated);

        // Editing a transitive relative header MUST invalidate the key.
        fs::write(&leaf_h, "#define LEAF 2\n").unwrap();
        let key_after_leaf =
            compute_cache_key(&compiler, Target::NativeArm64, &flags, &rt_c).unwrap();
        assert_ne!(key_base, key_after_leaf);

        // Editing a local angle-bracket header under runtime/ MUST invalidate the key.
        fs::write(&angle_h, "#define ANGLE 3\n").unwrap();
        let key_after_angle =
            compute_cache_key(&compiler, Target::NativeArm64, &flags, &rt_c).unwrap();
        assert_ne!(key_after_leaf, key_after_angle);

        // Dynamic `#include MACRO` MUST fall back to full dir hash (so editing unrelated.h invalidates).
        fs::write(
            &rt_c,
            "#include \"phase_rt.h\"\n#include SOME_MACRO\nint rt_fn(void) { return 0; }\n",
        )
        .unwrap();
        let key_dyn_1 = compute_cache_key(&compiler, Target::NativeArm64, &flags, &rt_c).unwrap();
        fs::write(&unrelated_h, "#define OTHER 1000\n").unwrap();
        let key_dyn_2 = compute_cache_key(&compiler, Target::NativeArm64, &flags, &rt_c).unwrap();
        assert_ne!(key_dyn_1, key_dyn_2);

        // Missing local quoted header MUST also fall back to full dir hash.
        fs::write(
            &rt_c,
            "#include \"does_not_exist.h\"\nint rt_fn(void) { return 0; }\n",
        )
        .unwrap();
        let key_miss_1 = compute_cache_key(&compiler, Target::NativeArm64, &flags, &rt_c).unwrap();
        fs::write(&unrelated_h, "#define OTHER 1001\n").unwrap();
        let key_miss_2 = compute_cache_key(&compiler, Target::NativeArm64, &flags, &rt_c).unwrap();
        assert_ne!(key_miss_1, key_miss_2);
    }

    #[test]
    fn linux_targets_emit_function_and_data_section_flags() {
        for linux_target in [Target::LinuxX86_64, Target::LinuxArm64, Target::AndroidArm64] {
            for sanitize in [false, true] {
                let flags = clang_rt_compile_flags(linux_target, 2, sanitize);
                assert!(
                    flags.iter().any(|f| f == "-ffunction-sections"),
                    "expected -ffunction-sections for {linux_target:?} (sanitize={sanitize}): {flags:?}"
                );
                assert!(
                    flags.iter().any(|f| f == "-fdata-sections"),
                    "expected -fdata-sections for {linux_target:?} (sanitize={sanitize}): {flags:?}"
                );
            }
        }
        #[cfg(target_os = "macos")]
        {
            let mac_flags = clang_rt_compile_flags(Target::NativeArm64, 2, false);
            assert!(
                !mac_flags.iter().any(|f| f == "-ffunction-sections"),
                "macOS NativeArm64 should not emit ELF -ffunction-sections: {mac_flags:?}"
            );
            assert!(
                !mac_flags.iter().any(|f| f == "-fdata-sections"),
                "macOS NativeArm64 should not emit ELF -fdata-sections: {mac_flags:?}"
            );
        }
    }
}
