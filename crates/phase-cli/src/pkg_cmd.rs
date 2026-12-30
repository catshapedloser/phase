use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum PkgCmd {
    /// Initialize a new Phase package with Phase.toml, src/main.ph, tests/basic.ph, and phase.lock
    Init {
        /// Target project directory
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Package name (defaults to directory name)
        #[arg(long)]
        name: Option<String>,
        /// Initial SemVer version
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Add or update a dependency in Phase.toml and regenerate phase.lock
    Add {
        /// Dependency package name
        dep: String,
        /// SemVer requirement (for example: ^1.2.0, >=0.1.0, =2.0.0, *)
        req: String,
        /// Project directory containing Phase.toml
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Remove a dependency from Phase.toml and regenerate phase.lock
    Remove {
        /// Dependency package name
        dep: String,
        /// Project directory containing Phase.toml
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Generate a deterministic phase.lock from Phase.toml, src/*.ph, and tests/*.ph
    Lock {
        /// Project directory containing Phase.toml
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Verify Phase.toml, package names, SemVer, dependencies, and phase.lock checksums
    Verify {
        /// Project directory containing Phase.toml and phase.lock
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// List package metadata, sorted dependencies, and locked .ph source files
    List {
        /// Project directory containing Phase.toml
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Verify and publish an immutable package snapshot to a local registry directory
    Publish {
        /// Project directory containing Phase.toml and phase.lock
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Search published packages in a local registry index.json
    Search {
        /// Case-insensitive substring query
        query: String,
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Resolve transitive dependencies deterministically from a local registry, verify integrity, and vendor them
    Install {
        /// Project directory containing Phase.toml
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Vendor destination directory (defaults to <dir>/.phase/packages)
        #[arg(long)]
        vendor: Option<PathBuf>,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Display the deterministically resolved dependency tree from a local registry
    Tree {
        /// Project directory containing Phase.toml
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Offline integrity audit verifying phase.resolved.lock, manifest alignment, and vendored packages
    Audit {
        /// Project directory containing Phase.toml and phase.resolved.lock
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Vendor directory (defaults to <dir>/.phase/packages)
        #[arg(long)]
        vendor: Option<PathBuf>,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Check locked dependencies against newer compatible and major versions in a local registry
    Outdated {
        /// Project directory containing Phase.toml
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Re-resolve dependencies against a local registry, diff changes, and update vendor + phase.resolved.lock
    Update {
        /// Project directory containing Phase.toml
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Vendor destination directory (defaults to <dir>/.phase/packages)
        #[arg(long)]
        vendor: Option<PathBuf>,
        /// Preview dependency changes without modifying phase.resolved.lock or vendored packages
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Mark a published package version as yanked in a local registry index
    Yank {
        /// Package name
        name: String,
        /// Exact SemVer version to yank
        version: String,
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Clear the yanked flag for a published package version in a local registry index
    Unyank {
        /// Package name
        name: String,
        /// Exact SemVer version to unyank
        version: String,
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Inspect package metadata, published versions, yanked status, and dependencies in a local registry
    Info {
        /// Package name
        name: String,
        /// Optional exact SemVer version to inspect
        #[arg(long)]
        version: Option<String>,
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Remove orphaned vendor directories not listed in phase.resolved.lock
    Clean {
        /// Project directory containing phase.resolved.lock
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Vendor directory (defaults to <dir>/.phase/packages)
        #[arg(long)]
        vendor: Option<PathBuf>,
        /// Preview directories to remove without deleting anything
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Explain why a dependency is included in phase.resolved.lock (offline provenance chains)
    Why {
        /// Dependency package name to trace
        dep: String,
        /// Project directory containing phase.resolved.lock
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Verify local registry integrity across index.json, index.entry.json, snapshots, and phase.lock
    CheckIndex {
        /// Local registry directory
        #[arg(long, default_value = ".phase-registry")]
        registry: PathBuf,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Create a reproducible POSIX ustar package archive (.phpkg.tar) with deterministic metadata and checksum
    Pack {
        /// Project directory containing Phase.toml and phase.lock
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Output archive file path (defaults to <dir>/<name>-<version>.phpkg.tar)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Preview archive entries, size, and checksum without writing the output file
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Verify and extract a .phpkg.tar archive into an empty destination directory
    Unpack {
        /// Path to the .phpkg.tar archive
        #[arg(long)]
        archive: PathBuf,
        /// Destination directory to extract into (must not exist or be empty)
        #[arg(long)]
        dest: PathBuf,
        /// Optional expected archive_fnv64 hex checksum verified before extraction
        #[arg(long)]
        expected_fnv64: Option<String>,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Cryptographically sign a .phpkg.tar archive with SHA-256 + HMAC-SHA256 (writes .sig.json sidecar)
    Sign {
        /// Path to the .phpkg.tar archive to sign
        #[arg(long)]
        archive: PathBuf,
        /// Path to the secret signing key file
        #[arg(long)]
        key_file: PathBuf,
        /// Key identifier recorded in the signature receipt
        #[arg(long, default_value = "default")]
        key_id: String,
        /// Output signature JSON path (defaults to <archive>.sig.json)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
    /// Verify a .phpkg.tar archive against its SHA-256 + HMAC-SHA256 signature sidecar
    VerifySig {
        /// Path to the .phpkg.tar archive to verify
        #[arg(long)]
        archive: PathBuf,
        /// Path to the signature JSON sidecar (defaults to <archive>.sig.json)
        #[arg(long)]
        sig: Option<PathBuf>,
        /// Path to the secret signing key file
        #[arg(long)]
        key_file: PathBuf,
        /// Optional expected key_id required to match the signature
        #[arg(long)]
        expected_key_id: Option<String>,
        /// Optional expected archive SHA-256 hex digest required to match
        #[arg(long)]
        expected_sha256: Option<String>,
        /// Emit machine-readable JSON receipt
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl SemVer {
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut parts = s.trim().split('.');
        let major = parts
            .next()
            .ok_or_else(|| format!("invalid semver '{s}'"))?
            .parse::<u32>()
            .map_err(|_| format!("invalid semver major in '{s}'"))?;
        let minor = parts
            .next()
            .ok_or_else(|| format!("invalid semver '{s}'"))?
            .parse::<u32>()
            .map_err(|_| format!("invalid semver minor in '{s}'"))?;
        let patch = parts
            .next()
            .ok_or_else(|| format!("invalid semver '{s}'"))?
            .parse::<u32>()
            .map_err(|_| format!("invalid semver patch in '{s}'"))?;
        if parts.next().is_some() {
            return Err(format!("trailing version segment in '{s}'"));
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    pub fn format(&self) -> String {
        format!("{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemVerReq {
    Any,
    Exact(SemVer),
    Caret(SemVer),
    Tilde(SemVer),
    Gte(SemVer),
    Gt(SemVer),
    Lte(SemVer),
    Lt(SemVer),
}

impl SemVerReq {
    pub fn parse(s: &str) -> Result<Self, String> {
        let t = s.trim();
        if t.is_empty() {
            return Err("empty version requirement".to_string());
        }
        if t == "*" {
            return Ok(Self::Any);
        }
        if let Some(rest) = t.strip_prefix(">=") {
            return Ok(Self::Gte(SemVer::parse(rest)?));
        }
        if let Some(rest) = t.strip_prefix("<=") {
            return Ok(Self::Lte(SemVer::parse(rest)?));
        }
        if let Some(rest) = t.strip_prefix('>') {
            return Ok(Self::Gt(SemVer::parse(rest)?));
        }
        if let Some(rest) = t.strip_prefix('<') {
            return Ok(Self::Lt(SemVer::parse(rest)?));
        }
        if let Some(rest) = t.strip_prefix('^') {
            return Ok(Self::Caret(SemVer::parse(rest)?));
        }
        if let Some(rest) = t.strip_prefix('~') {
            return Ok(Self::Tilde(SemVer::parse(rest)?));
        }
        if let Some(rest) = t.strip_prefix('=') {
            return Ok(Self::Exact(SemVer::parse(rest)?));
        }
        Ok(Self::Exact(SemVer::parse(t)?))
    }

    pub fn matches(&self, v: &SemVer) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(req) => v == req,
            Self::Gte(req) => v >= req,
            Self::Gt(req) => v > req,
            Self::Lte(req) => v <= req,
            Self::Lt(req) => v < req,
            Self::Caret(req) => {
                if v < req {
                    return false;
                }
                if req.major > 0 {
                    v.major == req.major
                } else if req.minor > 0 {
                    v.major == 0 && v.minor == req.minor
                } else {
                    v.major == 0 && v.minor == 0 && v.patch == req.patch
                }
            }
            Self::Tilde(req) => v >= req && v.major == req.major && v.minor == req.minor,
        }
    }
}

pub fn pkg_name_valid(name: &str) -> bool {
    if name.is_empty() || name.len() > 63 {
        return false;
    }
    for (i, b) in name.bytes().enumerate() {
        let ok = if i == 0 {
            b.is_ascii_lowercase() || b.is_ascii_digit()
        } else {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
        };
        if !ok {
            return false;
        }
    }
    true
}

pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

pub struct ParsedManifest {
    pub pkg_kv: BTreeMap<String, String>,
    pub deps: BTreeMap<String, String>,
}

pub fn parse_manifest(raw: &str) -> ParsedManifest {
    let mut pkg_kv = BTreeMap::new();
    let mut deps = BTreeMap::new();
    let mut section = String::from("package");
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            section = t[1..t.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            if section == "dependencies" {
                deps.insert(key, val);
            } else if section == "package" {
                pkg_kv.insert(key, val);
            }
        }
    }
    ParsedManifest { pkg_kv, deps }
}

pub fn render_manifest(
    pkg_kv: &BTreeMap<String, String>,
    deps: &BTreeMap<String, String>,
) -> String {
    let mut out = String::from("[package]\n");
    if let Some(name) = pkg_kv.get("name") {
        out.push_str(&format!("name = \"{name}\"\n"));
    }
    if let Some(version) = pkg_kv.get("version") {
        out.push_str(&format!("version = \"{version}\"\n"));
    }
    for (k, v) in pkg_kv {
        if k == "name" || k == "version" {
            continue;
        }
        out.push_str(&format!("{k} = \"{v}\"\n"));
    }
    if !deps.is_empty() {
        out.push_str("\n[dependencies]\n");
        for (k, v) in deps {
            out.push_str(&format!("{k} = \"{v}\"\n"));
        }
    }
    out
}

fn collect_ph_hashes_recursive(
    root: &Path,
    subdir: &str,
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let target = root.join(subdir);
    if !target.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(&target)
        .map_err(|e| format!("failed to read {}: {e}", target.display()))?;
    for ent in entries {
        let ent = ent.map_err(|e| format!("dir entry error: {e}"))?;
        let path = ent.path();
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown");
        let rel = format!("{subdir}/{file_name}");
        if path.is_dir() {
            collect_ph_hashes_recursive(root, &rel, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("ph") {
            let bytes = fs::read(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            out.insert(rel, format!("{:016x}", fnv1a64(&bytes)));
        }
    }
    Ok(())
}

pub struct LockBundle {
    pub text: String,
    pub name: String,
    pub ver: SemVer,
    pub deps: BTreeMap<String, String>,
    pub files: BTreeMap<String, String>,
    pub lock_hash: u64,
}

pub fn build_lockfile_bundle(dir: &Path) -> Result<LockBundle, String> {
    let manifest_path = dir.join("Phase.toml");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let manifest = parse_manifest(&raw);
    let name = manifest
        .pkg_kv
        .get("name")
        .ok_or_else(|| "Phase.toml missing required 'name'".to_string())?
        .clone();
    if !pkg_name_valid(&name) {
        return Err(format!(
            "invalid package name '{name}' (must match [a-z0-9][a-z0-9_-]*)"
        ));
    }
    for (dep_name, dep_ver) in &manifest.deps {
        if !pkg_name_valid(dep_name) {
            return Err(format!(
                "invalid dependency name '{dep_name}' (must match [a-z0-9][a-z0-9_-]*)"
            ));
        }
        validate_semver_req(dep_ver).map_err(|e| {
            format!("invalid version requirement '{dep_ver}' for dependency '{dep_name}': {e}")
        })?;
    }
    let ver_str = manifest
        .pkg_kv
        .get("version")
        .map(|s| s.as_str())
        .unwrap_or("0.1.0");
    let ver = SemVer::parse(ver_str)?;

    let mut files = BTreeMap::new();
    collect_ph_hashes_recursive(dir, "src", &mut files)?;
    collect_ph_hashes_recursive(dir, "tests", &mut files)?;

    let mut body = String::new();
    body.push_str("lock_version = 2\n");
    body.push_str(&format!("name = \"{name}\"\n"));
    body.push_str(&format!("version = \"{}\"\n", ver.format()));
    for (dep_name, dep_ver) in &manifest.deps {
        body.push_str(&format!(
            "\n[[dependency]]\nname = \"{dep_name}\"\nreq = \"{dep_ver}\"\n"
        ));
    }
    for (rel, hash) in &files {
        body.push_str(&format!("\n[[file]]\npath = \"{rel}\"\nfnv64 = \"{hash}\"\n"));
    }
    let lock_hash = fnv1a64(body.as_bytes());
    let text = format!("lock_fnv64 = \"{lock_hash:016x}\"\n{body}");
    Ok(LockBundle {
        text,
        name,
        ver,
        deps: manifest.deps,
        files,
        lock_hash,
    })
}

fn emit_err(cmd: &str, msg: &str, json: bool) -> ExitCode {
    if json {
        println!(
            "{{\"status\":\"error\",\"cmd\":\"{cmd}\",\"error\":{}}}",
            serde_json::to_string(msg).unwrap_or_else(|_| "\"error\"".to_string())
        );
    } else {
        eprintln!("phasec {cmd} error: {msg}");
    }
    ExitCode::FAILURE
}

fn do_init(dir: &Path, name: Option<&str>, version: &str) -> Result<LockBundle, String> {
    let manifest_path = dir.join("Phase.toml");
    if manifest_path.exists() {
        return Err(format!("{} already exists", manifest_path.display()));
    }
    let ver = SemVer::parse(version)?;
    let pkg_name = match name {
        Some(n) => n.to_string(),
        None => dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("phase_pkg")
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect(),
    };
    if !pkg_name_valid(&pkg_name) {
        return Err(format!(
            "invalid package name '{pkg_name}' (must match [a-z0-9][a-z0-9_-]*)"
        ));
    }
    fs::create_dir_all(dir.join("src"))
        .map_err(|e| format!("failed to create src/: {e}"))?;
    fs::create_dir_all(dir.join("tests"))
        .map_err(|e| format!("failed to create tests/: {e}"))?;

    let mut pkg_kv = BTreeMap::new();
    pkg_kv.insert("name".to_string(), pkg_name);
    pkg_kv.insert("version".to_string(), ver.format());
    let manifest_text = render_manifest(&pkg_kv, &BTreeMap::new());
    fs::write(&manifest_path, manifest_text)
        .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))?;

    let main_path = dir.join("src/main.ph");
    if !main_path.exists() {
        fs::write(&main_path, "fn main() -> i64 {\n    return 0;\n}\n")
            .map_err(|e| format!("failed to write src/main.ph: {e}"))?;
    }
    let test_path = dir.join("tests/basic.ph");
    if !test_path.exists() {
        fs::write(
            &test_path,
            "#[test]\nfn test_basic() {\n    assert_eq(1 + 1, 2);\n}\n",
        )
        .map_err(|e| format!("failed to write tests/basic.ph: {e}"))?;
    }
    let bundle = build_lockfile_bundle(dir)?;
    fs::write(dir.join("phase.lock"), &bundle.text)
        .map_err(|e| format!("failed to write phase.lock: {e}"))?;
    Ok(bundle)
}

fn do_add(dir: &Path, dep: &str, req: &str) -> Result<LockBundle, String> {
    if !pkg_name_valid(dep) {
        return Err(format!(
            "invalid dependency name '{dep}' (must match [a-z0-9][a-z0-9_-]*)"
        ));
    }
    validate_semver_req(req)
        .map_err(|e| format!("invalid version requirement '{req}' for '{dep}': {e}"))?;
    let manifest_path = dir.join("Phase.toml");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let mut manifest = parse_manifest(&raw);
    manifest.deps.insert(dep.to_string(), req.trim().to_string());
    fs::write(&manifest_path, render_manifest(&manifest.pkg_kv, &manifest.deps))
        .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))?;
    let bundle = build_lockfile_bundle(dir)?;
    fs::write(dir.join("phase.lock"), &bundle.text)
        .map_err(|e| format!("failed to write phase.lock: {e}"))?;
    Ok(bundle)
}

fn do_remove(dir: &Path, dep: &str) -> Result<LockBundle, String> {
    let manifest_path = dir.join("Phase.toml");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let mut manifest = parse_manifest(&raw);
    if manifest.deps.remove(dep).is_none() {
        return Err(format!("dependency '{dep}' not found in Phase.toml"));
    }
    fs::write(&manifest_path, render_manifest(&manifest.pkg_kv, &manifest.deps))
        .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))?;
    let bundle = build_lockfile_bundle(dir)?;
    fs::write(dir.join("phase.lock"), &bundle.text)
        .map_err(|e| format!("failed to write phase.lock: {e}"))?;
    Ok(bundle)
}

#[derive(Debug, Clone)]
pub struct RegistryEntry {
    pub name: String,
    pub version: String,
    pub lock_fnv64: String,
    pub deps: usize,
    pub files: usize,
    pub yanked: bool,
}

fn load_registry_index(registry: &Path) -> Result<BTreeMap<String, RegistryEntry>, String> {
    let idx_path = registry.join("index.json");
    if !idx_path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(&idx_path)
        .map_err(|e| format!("failed to read {}: {e}", idx_path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid registry index.json: {e}"))?;
    let mut out = BTreeMap::new();
    if let Some(arr) = val.get("packages").and_then(|v| v.as_array()) {
        for item in arr {
            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let version = item.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let lock_fnv64 = item
                .get("lock_fnv64")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let deps = item.get("deps").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let files = item.get("files").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let yanked = item.get("yanked").and_then(|v| v.as_bool()).unwrap_or(false);
            if !name.is_empty() && !version.is_empty() {
                out.insert(
                    format!("{name}@{version}"),
                    RegistryEntry {
                        name,
                        version,
                        lock_fnv64,
                        deps,
                        files,
                        yanked,
                    },
                );
            }
        }
    }
    Ok(out)
}

fn save_registry_index(
    registry: &Path,
    entries: &BTreeMap<String, RegistryEntry>,
) -> Result<(), String> {
    let pkgs: Vec<serde_json::Value> = entries
        .values()
        .map(|e| {
            serde_json::json!({
                "name": e.name,
                "version": e.version,
                "lock_fnv64": e.lock_fnv64,
                "deps": e.deps,
                "files": e.files,
                "yanked": e.yanked,
            })
        })
        .collect();
    let root = serde_json::json!({
        "index_version": 1,
        "packages": pkgs,
    });
    let text = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("failed to serialize index.json: {e}"))?;
    fs::write(registry.join("index.json"), format!("{text}\n"))
        .map_err(|e| format!("failed to write index.json: {e}"))?;
    Ok(())
}

fn do_publish(dir: &Path, registry: &Path) -> Result<(LockBundle, PathBuf), String> {
    let lock_path = dir.join("phase.lock");
    let existing = fs::read_to_string(&lock_path)
        .map_err(|e| format!("failed to read {} (run `phasec pkg lock` first): {e}", lock_path.display()))?;
    let b = build_lockfile_bundle(dir)?;
    if existing != b.text {
        return Err("phase.lock mismatch; refusing to publish tampered or unlocked package".to_string());
    }
    let ver_str = b.ver.format();
    let dest = registry.join(&b.name).join(&ver_str);
    if dest.exists() {
        return Err(format!(
            "immutable registry version already exists: {}@{ver_str}",
            b.name
        ));
    }
    fs::create_dir_all(&dest)
        .map_err(|e| format!("failed to create {}: {e}", dest.display()))?;
    fs::copy(dir.join("Phase.toml"), dest.join("Phase.toml"))
        .map_err(|e| format!("failed to copy Phase.toml: {e}"))?;
    fs::copy(&lock_path, dest.join("phase.lock"))
        .map_err(|e| format!("failed to copy phase.lock: {e}"))?;
    for rel in b.files.keys() {
        let target = dest.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::copy(dir.join(rel), &target)
            .map_err(|e| format!("failed to copy {rel}: {e}"))?;
    }

    let entry = RegistryEntry {
        name: b.name.clone(),
        version: ver_str.clone(),
        lock_fnv64: format!("{:016x}", b.lock_hash),
        deps: b.deps.len(),
        files: b.files.len(),
        yanked: false,
    };
    let entry_json = serde_json::json!({
        "name": entry.name,
        "version": entry.version,
        "lock_fnv64": entry.lock_fnv64,
        "deps": entry.deps,
        "files": entry.files,
        "yanked": entry.yanked,
    });
    fs::write(
        dest.join("index.entry.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&entry_json)
                .map_err(|e| format!("failed to serialize index.entry.json: {e}"))?
        ),
    )
    .map_err(|e| format!("failed to write index.entry.json: {e}"))?;

    fs::create_dir_all(registry)
        .map_err(|e| format!("failed to create registry dir {}: {e}", registry.display()))?;
    let mut index = load_registry_index(registry)?;
    index.insert(format!("{}@{ver_str}", b.name), entry);
    save_registry_index(registry, &index)?;
    Ok((b, dest))
}

fn do_search(registry: &Path, query: &str) -> Result<Vec<RegistryEntry>, String> {
    let q = query.trim().to_ascii_lowercase();
    let index = load_registry_index(registry)?;
    let matches = index
        .into_values()
        .filter(|e| q.is_empty() || e.name.to_ascii_lowercase().contains(&q))
        .collect();
    Ok(matches)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPkg {
    pub name: String,
    pub version: SemVer,
    pub lock_fnv64: String,
    pub deps: BTreeMap<String, String>,
    pub files: usize,
}

#[derive(Debug, Clone)]
pub struct ResolvedGraph {
    pub root_name: String,
    pub root_version: SemVer,
    pub root_deps: BTreeMap<String, String>,
    pub packages: BTreeMap<String, ResolvedPkg>,
    pub graph_hash: u64,
}

#[derive(Debug, Clone)]
struct CandidatePkg {
    name: String,
    version: SemVer,
    lock_fnv64: String,
    deps: BTreeMap<String, String>,
    files: usize,
    dir: PathBuf,
}

fn validate_semver_req(req_str: &str) -> Result<(), String> {
    let dummy = SemVer { major: 0, minor: 0, patch: 0 };
    req_matches_all(req_str, &dummy).map(|_| ())
}

fn req_matches_all(req_str: &str, ver: &SemVer) -> Result<bool, String> {
    let trimmed = req_str.trim();
    if trimmed.is_empty() {
        return Err("empty version requirement".to_string());
    }
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return Err(format!("empty clause in version requirement '{req_str}'"));
        }
        let r = SemVerReq::parse(p)?;
        if !r.matches(ver) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn load_registry_candidates(registry: &Path) -> Result<BTreeMap<String, Vec<CandidatePkg>>, String> {
    let index = load_registry_index(registry)?;
    let mut by_name: BTreeMap<String, Vec<CandidatePkg>> = BTreeMap::new();
    for entry in index.into_values() {
        if entry.yanked {
            continue;
        }
        let ver = SemVer::parse(&entry.version)?;
        let pkg_dir = registry.join(&entry.name).join(&entry.version);
        let manifest_path = pkg_dir.join("Phase.toml");
        if !manifest_path.is_file() {
            return Err(format!(
                "registry snapshot missing manifest: {}",
                manifest_path.display()
            ));
        }
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
        let manifest = parse_manifest(&raw);
        for (dep_name, dep_req) in &manifest.deps {
            if !pkg_name_valid(dep_name) {
                return Err(format!(
                    "invalid dependency name '{dep_name}' in registry package {}@{}",
                    entry.name, entry.version
                ));
            }
            req_matches_all(dep_req, &ver).map_err(|e| {
                format!(
                    "invalid requirement '{dep_req}' for '{dep_name}' in {}@{}: {e}",
                    entry.name, entry.version
                )
            })?;
        }
        by_name.entry(entry.name.clone()).or_default().push(CandidatePkg {
            name: entry.name,
            version: ver,
            lock_fnv64: entry.lock_fnv64,
            deps: manifest.deps,
            files: entry.files,
            dir: pkg_dir,
        });
    }
    // Sort highest version first for deterministic greedy-with-backtracking resolution.
    for list in by_name.values_mut() {
        list.sort_by(|a, b| b.version.cmp(&a.version));
    }
    Ok(by_name)
}

fn verify_constraints(
    chosen: &BTreeMap<String, CandidatePkg>,
    constraints: &BTreeMap<String, Vec<(String, String)>>,
) -> Result<(), String> {
    for (pkg, reqs) in constraints {
        if let Some(cand) = chosen.get(pkg) {
            for (from, req_str) in reqs {
                if !req_matches_all(req_str, &cand.version)? {
                    return Err(format!(
                        "version conflict for '{pkg}': selected {} but '{from}' requires '{req_str}'",
                        cand.version.format()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn detect_cycle(
    node: &str,
    chosen: &BTreeMap<String, CandidatePkg>,
    root_name: &str,
    root_deps: &BTreeMap<String, String>,
    visiting: &mut Vec<String>,
    visited: &mut BTreeMap<String, bool>,
) -> Result<(), String> {
    if visited.contains_key(node) {
        return Ok(());
    }
    if let Some(pos) = visiting.iter().position(|x| x == node) {
        let mut chain = visiting[pos..].to_vec();
        chain.push(node.to_string());
        return Err(format!("dependency cycle detected: {}", chain.join(" -> ")));
    }
    visiting.push(node.to_string());
    let deps_iter: Vec<String> = if node == root_name {
        root_deps.keys().cloned().collect()
    } else if let Some(cand) = chosen.get(node) {
        cand.deps.keys().cloned().collect()
    } else {
        Vec::new()
    };
    for dep in deps_iter {
        detect_cycle(&dep, chosen, root_name, root_deps, visiting, visited)?;
    }
    visiting.pop();
    visited.insert(node.to_string(), true);
    Ok(())
}

fn backtrack_resolve(
    root_name: &str,
    root_deps: &BTreeMap<String, String>,
    candidates: &BTreeMap<String, Vec<CandidatePkg>>,
    chosen: &mut BTreeMap<String, CandidatePkg>,
    constraints: &mut BTreeMap<String, Vec<(String, String)>>,
    last_err: &mut String,
) -> Result<bool, String> {
    // Collect next unresolved package name in deterministic sorted order.
    let mut next_pkg: Option<String> = None;
    for dep in constraints.keys() {
        if !chosen.contains_key(dep) {
            next_pkg = Some(dep.clone());
            break;
        }
    }
    let Some(pkg) = next_pkg else {
        let mut visiting = Vec::new();
        let mut visited = BTreeMap::new();
        if let Err(e) = detect_cycle(root_name, chosen, root_name, root_deps, &mut visiting, &mut visited) {
            *last_err = e;
            return Ok(false);
        }
        return Ok(true);
    };

    if pkg == root_name {
        *last_err = format!("dependency cycle detected: package '{root_name}' depends on itself");
        return Ok(false);
    }

    let Some(list) = candidates.get(&pkg) else {
        let froms = constraints
            .get(&pkg)
            .map(|v| {
                v.iter()
                    .map(|(f, r)| format!("{f} ({r})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        *last_err = format!("missing package '{pkg}' in registry (required by {froms})");
        return Ok(false);
    };

    let reqs_snapshot = constraints.get(&pkg).cloned().unwrap_or_default();
    let mut tried_any_match = false;
    for cand in list {
        let mut all_ok = true;
        for (_, req_str) in &reqs_snapshot {
            if !req_matches_all(req_str, &cand.version)? {
                all_ok = false;
                break;
            }
        }
        if !all_ok {
            continue;
        }
        tried_any_match = true;
        // Tentatively select candidate and push its transitive constraints.
        chosen.insert(pkg.clone(), cand.clone());
        for (sub_dep, sub_req) in &cand.deps {
            constraints
                .entry(sub_dep.clone())
                .or_default()
                .push((format!("{pkg}@{}", cand.version.format()), sub_req.clone()));
        }

        let compatible = verify_constraints(chosen, constraints);
        if compatible.is_ok()
            && backtrack_resolve(root_name, root_deps, candidates, chosen, constraints, last_err)?
        {
            return Ok(true);
        }
        if let Err(e) = compatible {
            *last_err = e;
        }

        // Undo tentative choice and constraints.
        for (sub_dep, _) in &cand.deps {
            if let Some(v) = constraints.get_mut(sub_dep) {
                v.pop();
                if v.is_empty() {
                    constraints.remove(sub_dep);
                }
            }
        }
        chosen.remove(&pkg);
    }

    if !tried_any_match {
        let req_desc = reqs_snapshot
            .iter()
            .map(|(f, r)| format!("{f} requires '{r}'"))
            .collect::<Vec<_>>()
            .join("; ");
        *last_err = format!("no version of '{pkg}' satisfies constraints: {req_desc}");
    }
    Ok(false)
}

fn render_resolved_lock(graph: &ResolvedGraph) -> String {
    let mut body = String::new();
    body.push_str("lock_version = 3\n");
    body.push_str(&format!("root_name = \"{}\"\n", graph.root_name));
    body.push_str(&format!("root_version = \"{}\"\n", graph.root_version.format()));
    for (dep, req) in &graph.root_deps {
        body.push_str(&format!(
            "\n[[root_dependency]]\nname = \"{dep}\"\nreq = \"{req}\"\n"
        ));
    }
    for pkg in graph.packages.values() {
        body.push_str(&format!(
            "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\nlock_fnv64 = \"{}\"\nfiles = {}\n",
            pkg.name,
            pkg.version.format(),
            pkg.lock_fnv64,
            pkg.files
        ));
        for (dname, dreq) in &pkg.deps {
            body.push_str(&format!("dep = \"{dname}:{dreq}\"\n"));
        }
    }
    let hash = fnv1a64(body.as_bytes());
    format!("resolved_fnv64 = \"{hash:016x}\"\n{body}")
}

fn resolve_dependencies(dir: &Path, registry: &Path) -> Result<(ResolvedGraph, BTreeMap<String, CandidatePkg>), String> {
    let manifest_path = dir.join("Phase.toml");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let manifest = parse_manifest(&raw);
    let root_name = manifest
        .pkg_kv
        .get("name")
        .ok_or_else(|| "Phase.toml missing required 'name'".to_string())?
        .clone();
    if !pkg_name_valid(&root_name) {
        return Err(format!("invalid package name '{root_name}'"));
    }
    let root_ver_str = manifest
        .pkg_kv
        .get("version")
        .map(|s| s.as_str())
        .unwrap_or("0.1.0");
    let root_version = SemVer::parse(root_ver_str)?;

    for (dep_name, dep_req) in &manifest.deps {
        if !pkg_name_valid(dep_name) {
            return Err(format!("invalid dependency name '{dep_name}'"));
        }
        req_matches_all(dep_req, &root_version).map_err(|e| {
            format!("invalid version requirement '{dep_req}' for '{dep_name}': {e}")
        })?;
    }

    let candidates = load_registry_candidates(registry)?;
    let mut chosen = BTreeMap::new();
    let mut constraints: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (dep, req) in &manifest.deps {
        constraints
            .entry(dep.clone())
            .or_default()
            .push((format!("{root_name}@{}", root_version.format()), req.clone()));
    }

    let mut last_err = String::new();
    let ok = backtrack_resolve(
        &root_name,
        &manifest.deps,
        &candidates,
        &mut chosen,
        &mut constraints,
        &mut last_err,
    )?;
    if !ok {
        return Err(if last_err.is_empty() {
            "failed to resolve dependency graph".to_string()
        } else {
            last_err
        });
    }

    let mut packages = BTreeMap::new();
    for (name, cand) in &chosen {
        packages.insert(
            name.clone(),
            ResolvedPkg {
                name: cand.name.clone(),
                version: cand.version.clone(),
                lock_fnv64: cand.lock_fnv64.clone(),
                deps: cand.deps.clone(),
                files: cand.files,
            },
        );
    }
    let mut graph = ResolvedGraph {
        root_name,
        root_version,
        root_deps: manifest.deps,
        packages,
        graph_hash: 0,
    };
    let lock_body = render_resolved_lock(&graph);
    let body_only = lock_body
        .split_once('\n')
        .map(|(_, rest)| rest)
        .unwrap_or(&lock_body);
    graph.graph_hash = fnv1a64(body_only.as_bytes());
    Ok((graph, chosen))
}

fn verify_and_vendor_pkg(cand: &CandidatePkg, vendor_root: &Path) -> Result<PathBuf, String> {
    let reg_lock_path = cand.dir.join("phase.lock");
    let reg_lock = fs::read_to_string(&reg_lock_path)
        .map_err(|e| format!("failed to read {}: {e}", reg_lock_path.display()))?;
    let verified = build_lockfile_bundle(&cand.dir)?;
    if reg_lock != verified.text {
        return Err(format!(
            "registry snapshot tampered for {}@{}: phase.lock mismatch",
            cand.name,
            cand.version.format()
        ));
    }
    let verified_hash = format!("{:016x}", verified.lock_hash);
    if !cand.lock_fnv64.is_empty() && cand.lock_fnv64 != verified_hash {
        return Err(format!(
            "registry index hash mismatch for {}@{}: index={}, actual={}",
            cand.name,
            cand.version.format(),
            cand.lock_fnv64,
            verified_hash
        ));
    }

    let dest = vendor_root.join(format!("{}-{}", cand.name, cand.version.format()));
    if dest.exists() {
        fs::remove_dir_all(&dest)
            .map_err(|e| format!("failed to clean {}: {e}", dest.display()))?;
    }
    fs::create_dir_all(&dest)
        .map_err(|e| format!("failed to create {}: {e}", dest.display()))?;
    fs::copy(cand.dir.join("Phase.toml"), dest.join("Phase.toml"))
        .map_err(|e| format!("failed to copy Phase.toml: {e}"))?;
    fs::copy(&reg_lock_path, dest.join("phase.lock"))
        .map_err(|e| format!("failed to copy phase.lock: {e}"))?;
    for rel in verified.files.keys() {
        let target = dest.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::copy(cand.dir.join(rel), &target)
            .map_err(|e| format!("failed to copy {rel}: {e}"))?;
    }
    Ok(dest)
}

fn do_install(
    dir: &Path,
    registry: &Path,
    vendor: Option<&Path>,
) -> Result<(ResolvedGraph, PathBuf, PathBuf), String> {
    let (graph, chosen) = resolve_dependencies(dir, registry)?;
    let vendor_root = match vendor {
        Some(v) => v.to_path_buf(),
        None => dir.join(".phase").join("packages"),
    };
    fs::create_dir_all(&vendor_root)
        .map_err(|e| format!("failed to create vendor dir {}: {e}", vendor_root.display()))?;
    for cand in chosen.values() {
        verify_and_vendor_pkg(cand, &vendor_root)?;
    }
    let resolved_lock_path = dir.join("phase.resolved.lock");
    let lock_text = render_resolved_lock(&graph);
    fs::write(&resolved_lock_path, lock_text)
        .map_err(|e| format!("failed to write {}: {e}", resolved_lock_path.display()))?;
    Ok((graph, vendor_root, resolved_lock_path))
}

fn format_tree_lines(
    name: &str,
    graph: &ResolvedGraph,
    prefix: &str,
    out: &mut Vec<String>,
) {
    let deps: Vec<&String> = if name == graph.root_name {
        graph.root_deps.keys().collect()
    } else if let Some(pkg) = graph.packages.get(name) {
        pkg.deps.keys().collect()
    } else {
        Vec::new()
    };
    for (idx, dep) in deps.iter().enumerate() {
        let is_last = idx + 1 == deps.len();
        let branch = if is_last { "+-- " } else { "|-- " };
        let child_prefix = if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}|   ")
        };
        if let Some(pkg) = graph.packages.get(*dep) {
            out.push(format!(
                "{prefix}{branch}{} v{} (lock_fnv64={})",
                pkg.name,
                pkg.version.format(),
                pkg.lock_fnv64
            ));
            format_tree_lines(&pkg.name, graph, &child_prefix, out);
        }
    }
}

fn do_tree(dir: &Path, registry: &Path) -> Result<(ResolvedGraph, Vec<String>), String> {
    let (graph, _) = resolve_dependencies(dir, registry)?;
    let mut lines = Vec::new();
    lines.push(format!(
        "{} v{} (resolved_fnv64={:016x})",
        graph.root_name,
        graph.root_version.format(),
        graph.graph_hash
    ));
    format_tree_lines(&graph.root_name, &graph, "", &mut lines);
    Ok((graph, lines))
}

fn parse_toml_string_val(line: &str) -> Option<String> {
    let (_, rhs) = line.split_once('=')?;
    let v = rhs.trim();
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        Some(v[1..v.len() - 1].to_string())
    } else {
        None
    }
}

pub fn parse_resolved_lock(raw: &str) -> Result<ResolvedGraph, String> {
    let (first_line, body) = raw
        .split_once('\n')
        .ok_or_else(|| "phase.resolved.lock is empty or truncated".to_string())?;
    let trimmed_first = first_line.trim();
    if !trimmed_first.starts_with("resolved_fnv64") {
        return Err("phase.resolved.lock missing leading resolved_fnv64".to_string());
    }
    let expected_hex = parse_toml_string_val(trimmed_first)
        .ok_or_else(|| "invalid resolved_fnv64 line in phase.resolved.lock".to_string())?;
    let actual_hash = fnv1a64(body.as_bytes());
    let actual_hex = format!("{actual_hash:016x}");
    if expected_hex != actual_hex {
        return Err(format!(
            "phase.resolved.lock tampered: resolved_fnv64 mismatch (recorded={expected_hex}, actual={actual_hex})"
        ));
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Header,
        RootDep,
        Package,
    }

    let mut sec = Section::Header;
    let mut lock_version: Option<u32> = None;
    let mut root_name: Option<String> = None;
    let mut root_version: Option<SemVer> = None;
    let mut root_deps: BTreeMap<String, String> = BTreeMap::new();
    let mut packages: BTreeMap<String, ResolvedPkg> = BTreeMap::new();

    let mut cur_rdep_name: Option<String> = None;
    let mut cur_rdep_req: Option<String> = None;

    let mut cur_pkg_name: Option<String> = None;
    let mut cur_pkg_ver: Option<SemVer> = None;
    let mut cur_pkg_hash: Option<String> = None;
    let mut cur_pkg_files: Option<usize> = None;
    let mut cur_pkg_deps: BTreeMap<String, String> = BTreeMap::new();

    let flush_rdep = |name: &mut Option<String>,
                      req: &mut Option<String>,
                      out: &mut BTreeMap<String, String>|
     -> Result<(), String> {
        if let Some(n) = name.take() {
            let r = req
                .take()
                .ok_or_else(|| format!("root_dependency '{n}' missing req"))?;
            out.insert(n, r);
        }
        Ok(())
    };
    let flush_pkg = |name: &mut Option<String>,
                     ver: &mut Option<SemVer>,
                     hash: &mut Option<String>,
                     files: &mut Option<usize>,
                     deps: &mut BTreeMap<String, String>,
                     out: &mut BTreeMap<String, ResolvedPkg>|
     -> Result<(), String> {
        if let Some(n) = name.take() {
            let v = ver
                .take()
                .ok_or_else(|| format!("package '{n}' missing version"))?;
            let h = hash
                .take()
                .ok_or_else(|| format!("package '{n}' missing lock_fnv64"))?;
            let f = files
                .take()
                .ok_or_else(|| format!("package '{n}' missing files count"))?;
            let d = std::mem::take(deps);
            out.insert(
                n.clone(),
                ResolvedPkg {
                    name: n,
                    version: v,
                    lock_fnv64: h,
                    deps: d,
                    files: f,
                },
            );
        }
        Ok(())
    };

    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[root_dependency]]" {
            match sec {
                Section::RootDep => flush_rdep(&mut cur_rdep_name, &mut cur_rdep_req, &mut root_deps)?,
                Section::Package => flush_pkg(
                    &mut cur_pkg_name,
                    &mut cur_pkg_ver,
                    &mut cur_pkg_hash,
                    &mut cur_pkg_files,
                    &mut cur_pkg_deps,
                    &mut packages,
                )?,
                Section::Header => {}
            }
            sec = Section::RootDep;
            continue;
        }
        if line == "[[package]]" {
            match sec {
                Section::RootDep => flush_rdep(&mut cur_rdep_name, &mut cur_rdep_req, &mut root_deps)?,
                Section::Package => flush_pkg(
                    &mut cur_pkg_name,
                    &mut cur_pkg_ver,
                    &mut cur_pkg_hash,
                    &mut cur_pkg_files,
                    &mut cur_pkg_deps,
                    &mut packages,
                )?,
                Section::Header => {}
            }
            sec = Section::Package;
            continue;
        }
        match sec {
            Section::Header => {
                if let Some(rest) = line.strip_prefix("lock_version") {
                    if let Some((_, val)) = rest.split_once('=') {
                        lock_version = Some(
                            val.trim()
                                .parse::<u32>()
                                .map_err(|_| "invalid lock_version in phase.resolved.lock".to_string())?,
                        );
                    }
                } else if line.starts_with("root_name") {
                    root_name = parse_toml_string_val(line);
                } else if line.starts_with("root_version") {
                    if let Some(s) = parse_toml_string_val(line) {
                        root_version = Some(SemVer::parse(&s)?);
                    }
                }
            }
            Section::RootDep => {
                if line.starts_with("name") {
                    cur_rdep_name = parse_toml_string_val(line);
                } else if line.starts_with("req") {
                    cur_rdep_req = parse_toml_string_val(line);
                }
            }
            Section::Package => {
                if line.starts_with("name") {
                    cur_pkg_name = parse_toml_string_val(line);
                } else if line.starts_with("version") {
                    if let Some(s) = parse_toml_string_val(line) {
                        cur_pkg_ver = Some(SemVer::parse(&s)?);
                    }
                } else if line.starts_with("lock_fnv64") {
                    cur_pkg_hash = parse_toml_string_val(line);
                } else if let Some(rest) = line.strip_prefix("files") {
                    if let Some((_, val)) = rest.split_once('=') {
                        cur_pkg_files = Some(
                            val.trim()
                                .parse::<usize>()
                                .map_err(|_| "invalid files count in phase.resolved.lock".to_string())?,
                        );
                    }
                } else if line.starts_with("dep") {
                    if let Some(s) = parse_toml_string_val(line) {
                        if let Some((dn, dr)) = s.split_once(':') {
                            cur_pkg_deps.insert(dn.to_string(), dr.to_string());
                        }
                    }
                }
            }
        }
    }
    match sec {
        Section::RootDep => flush_rdep(&mut cur_rdep_name, &mut cur_rdep_req, &mut root_deps)?,
        Section::Package => flush_pkg(
            &mut cur_pkg_name,
            &mut cur_pkg_ver,
            &mut cur_pkg_hash,
            &mut cur_pkg_files,
            &mut cur_pkg_deps,
            &mut packages,
        )?,
        Section::Header => {}
    }

    if lock_version != Some(3) {
        return Err(format!(
            "unsupported phase.resolved.lock lock_version: {:?}",
            lock_version
        ));
    }
    Ok(ResolvedGraph {
        root_name: root_name.ok_or_else(|| "phase.resolved.lock missing root_name".to_string())?,
        root_version: root_version
            .ok_or_else(|| "phase.resolved.lock missing root_version".to_string())?,
        root_deps,
        packages,
        graph_hash: actual_hash,
    })
}

#[derive(Debug, Clone)]
pub struct AuditReport {
    pub root_name: String,
    pub root_version: String,
    pub resolved_fnv64: String,
    pub vendor_dir: PathBuf,
    pub packages_verified: usize,
    pub total_packages: usize,
    pub issues: Vec<String>,
    pub unlisted_vendor_dirs: Vec<String>,
}

fn do_audit(dir: &Path, vendor: Option<&Path>) -> Result<AuditReport, String> {
    let lock_path = dir.join("phase.resolved.lock");
    let raw_lock = fs::read_to_string(&lock_path)
        .map_err(|e| format!("failed to read {}: {e}", lock_path.display()))?;
    let graph = parse_resolved_lock(&raw_lock)?;

    let vendor_dir = match vendor {
        Some(v) => v.to_path_buf(),
        None => dir.join(".phase").join("packages"),
    };

    let mut issues = Vec::new();

    // Check manifest alignment against locked root_deps.
    let manifest_path = dir.join("Phase.toml");
    let raw_manifest = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let manifest = parse_manifest(&raw_manifest);
    if manifest.deps != graph.root_deps {
        issues.push(
            "Phase.toml [dependencies] drifted from phase.resolved.lock root_dependency entries"
                .to_string(),
        );
    }
    for (dep_name, dep_req) in &manifest.deps {
        match graph.packages.get(dep_name) {
            None => issues.push(format!("direct dependency '{dep_name}' missing from phase.resolved.lock")),
            Some(pkg) => {
                if !req_matches_all(dep_req, &pkg.version).unwrap_or(false) {
                    issues.push(format!(
                        "locked {dep_name}@{} does not satisfy manifest requirement '{dep_req}'",
                        pkg.version.format()
                    ));
                }
            }
        }
    }

    // Verify every vendored package snapshot byte-for-byte.
    let mut expected_dirs: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut packages_verified = 0usize;
    for pkg in graph.packages.values() {
        let dir_name = format!("{}-{}", pkg.name, pkg.version.format());
        expected_dirs.insert(dir_name.clone());
        let pkg_dir = vendor_dir.join(&dir_name);
        if !pkg_dir.is_dir() {
            issues.push(format!(
                "missing vendored package directory: {}",
                pkg_dir.display()
            ));
            continue;
        }
        let pkg_lock_path = pkg_dir.join("phase.lock");
        let pkg_lock = match fs::read_to_string(&pkg_lock_path) {
            Ok(s) => s,
            Err(e) => {
                issues.push(format!(
                    "missing or unreadable phase.lock for {}@{}: {e}",
                    pkg.name,
                    pkg.version.format()
                ));
                continue;
            }
        };
        let verified = match build_lockfile_bundle(&pkg_dir) {
            Ok(b) => b,
            Err(e) => {
                issues.push(format!(
                    "failed to verify vendored {}@{}: {e}",
                    pkg.name,
                    pkg.version.format()
                ));
                continue;
            }
        };
        let verified_hash = format!("{:016x}", verified.lock_hash);
        if pkg_lock != verified.text {
            issues.push(format!(
                "vendored package tampered for {}@{}: phase.lock mismatch",
                pkg.name,
                pkg.version.format()
            ));
        } else if verified_hash != pkg.lock_fnv64 {
            issues.push(format!(
                "vendored lock_fnv64 mismatch for {}@{}: locked={}, actual={}",
                pkg.name,
                pkg.version.format(),
                pkg.lock_fnv64,
                verified_hash
            ));
        } else if verified.files.len() != pkg.files {
            issues.push(format!(
                "vendored file count mismatch for {}@{}: locked={}, actual={}",
                pkg.name,
                pkg.version.format(),
                pkg.files,
                verified.files.len()
            ));
        } else {
            packages_verified += 1;
        }
    }

    let mut unlisted_vendor_dirs = Vec::new();
    if vendor_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&vendor_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                        if !expected_dirs.contains(name) {
                            unlisted_vendor_dirs.push(name.to_string());
                        }
                    }
                }
            }
        }
        unlisted_vendor_dirs.sort();
    }

    Ok(AuditReport {
        root_name: graph.root_name,
        root_version: graph.root_version.format(),
        resolved_fnv64: format!("{:016x}", graph.graph_hash),
        vendor_dir,
        packages_verified,
        total_packages: graph.packages.len(),
        issues,
        unlisted_vendor_dirs,
    })
}

#[derive(Debug, Clone)]
pub struct OutdatedEntry {
    pub name: String,
    pub direct: bool,
    pub req: String,
    pub current: String,
    pub latest_compatible: String,
    pub latest_available: String,
    pub status: String,
}

fn do_outdated(dir: &Path, registry: &Path) -> Result<Vec<OutdatedEntry>, String> {
    let lock_path = dir.join("phase.resolved.lock");
    let graph = if lock_path.is_file() {
        let raw = fs::read_to_string(&lock_path)
            .map_err(|e| format!("failed to read {}: {e}", lock_path.display()))?;
        parse_resolved_lock(&raw)?
    } else {
        resolve_dependencies(dir, registry)?.0
    };
    let candidates = load_registry_candidates(registry)?;
    let mut entries = Vec::new();
    for pkg in graph.packages.values() {
        let direct_req = graph.root_deps.get(&pkg.name);
        let direct = direct_req.is_some();
        let req_str = direct_req
            .cloned()
            .unwrap_or_else(|| format!("={}", pkg.version.format()));
        let list = candidates.get(&pkg.name);
        let latest_available = list
            .and_then(|v| v.first())
            .map(|c| c.version.clone())
            .unwrap_or_else(|| pkg.version.clone());
        let latest_compatible = if direct {
            list.and_then(|v| {
                v.iter()
                    .find(|c| req_matches_all(&req_str, &c.version).unwrap_or(false))
            })
            .map(|c| c.version.clone())
            .unwrap_or_else(|| pkg.version.clone())
        } else {
            pkg.version.clone()
        };
        let status = if latest_compatible > pkg.version {
            "compatible_update"
        } else if latest_available > pkg.version {
            "major_update"
        } else {
            "up_to_date"
        };
        entries.push(OutdatedEntry {
            name: pkg.name.clone(),
            direct,
            req: req_str,
            current: pkg.version.format(),
            latest_compatible: latest_compatible.format(),
            latest_available: latest_available.format(),
            status: status.to_string(),
        });
    }
    Ok(entries)
}

#[derive(Debug, Clone)]
pub struct UpdateChange {
    pub name: String,
    pub action: String,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateReport {
    pub root_name: String,
    pub root_version: String,
    pub old_resolved_fnv64: Option<String>,
    pub new_resolved_fnv64: String,
    pub dry_run: bool,
    pub changes: Vec<UpdateChange>,
    pub vendor_dir: Option<PathBuf>,
    pub lock_path: Option<PathBuf>,
}

fn do_update(
    dir: &Path,
    registry: &Path,
    vendor: Option<&Path>,
    dry_run: bool,
) -> Result<UpdateReport, String> {
    let lock_path = dir.join("phase.resolved.lock");
    let old_graph = if lock_path.is_file() {
        let raw = fs::read_to_string(&lock_path)
            .map_err(|e| format!("failed to read {}: {e}", lock_path.display()))?;
        Some(parse_resolved_lock(&raw)?)
    } else {
        None
    };
    let (new_graph, chosen) = resolve_dependencies(dir, registry)?;

    let mut all_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Some(og) = &old_graph {
        for k in og.packages.keys() {
            all_names.insert(k.clone());
        }
    }
    for k in new_graph.packages.keys() {
        all_names.insert(k.clone());
    }

    let mut changes = Vec::new();
    for name in all_names {
        let old_p = old_graph.as_ref().and_then(|g| g.packages.get(&name));
        let new_p = new_graph.packages.get(&name);
        match (old_p, new_p) {
            (None, Some(np)) => changes.push(UpdateChange {
                name,
                action: "added".to_string(),
                from: None,
                to: Some(np.version.format()),
            }),
            (Some(op), None) => changes.push(UpdateChange {
                name,
                action: "removed".to_string(),
                from: Some(op.version.format()),
                to: None,
            }),
            (Some(op), Some(np)) => {
                if np.version > op.version {
                    changes.push(UpdateChange {
                        name,
                        action: "upgraded".to_string(),
                        from: Some(op.version.format()),
                        to: Some(np.version.format()),
                    });
                } else if np.version < op.version {
                    changes.push(UpdateChange {
                        name,
                        action: "downgraded".to_string(),
                        from: Some(op.version.format()),
                        to: Some(np.version.format()),
                    });
                } else if np.lock_fnv64 != op.lock_fnv64 {
                    changes.push(UpdateChange {
                        name,
                        action: "hash_changed".to_string(),
                        from: Some(op.version.format()),
                        to: Some(np.version.format()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let (written_vendor, written_lock) = if dry_run {
        (None, None)
    } else {
        let vendor_root = match vendor {
            Some(v) => v.to_path_buf(),
            None => dir.join(".phase").join("packages"),
        };
        fs::create_dir_all(&vendor_root)
            .map_err(|e| format!("failed to create vendor dir {}: {e}", vendor_root.display()))?;
        for cand in chosen.values() {
            verify_and_vendor_pkg(cand, &vendor_root)?;
        }
        let lock_text = render_resolved_lock(&new_graph);
        fs::write(&lock_path, lock_text)
            .map_err(|e| format!("failed to write {}: {e}", lock_path.display()))?;
        (Some(vendor_root), Some(lock_path))
    };

    Ok(UpdateReport {
        root_name: new_graph.root_name,
        root_version: new_graph.root_version.format(),
        old_resolved_fnv64: old_graph.map(|g| format!("{:016x}", g.graph_hash)),
        new_resolved_fnv64: format!("{:016x}", new_graph.graph_hash),
        dry_run,
        changes,
        vendor_dir: written_vendor,
        lock_path: written_lock,
    })
}

fn do_set_yanked(
    registry: &Path,
    name: &str,
    version: &str,
    yanked: bool,
) -> Result<RegistryEntry, String> {
    if !pkg_name_valid(name) {
        return Err(format!("invalid package name: '{name}'"));
    }
    let ver = SemVer::parse(version)?;
    let ver_str = ver.format();
    let key = format!("{name}@{ver_str}");
    let mut index = load_registry_index(registry)?;
    let entry = index
        .get_mut(&key)
        .ok_or_else(|| format!("package version not found in registry: {key}"))?;
    entry.yanked = yanked;
    let updated = entry.clone();

    let entry_path = registry.join(name).join(&ver_str).join("index.entry.json");
    if entry_path.is_file() {
        let entry_json = serde_json::json!({
            "name": updated.name,
            "version": updated.version,
            "lock_fnv64": updated.lock_fnv64,
            "deps": updated.deps,
            "files": updated.files,
            "yanked": updated.yanked,
        });
        fs::write(
            &entry_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&entry_json)
                    .map_err(|e| format!("failed to serialize index.entry.json: {e}"))?
            ),
        )
        .map_err(|e| format!("failed to write {}: {e}", entry_path.display()))?;
    }
    save_registry_index(registry, &index)?;
    Ok(updated)
}

#[derive(Debug, Clone)]
pub struct PackageVersionInfo {
    pub name: String,
    pub version: String,
    pub lock_fnv64: String,
    pub deps: BTreeMap<String, String>,
    pub files: usize,
    pub yanked: bool,
    pub snapshot_dir: PathBuf,
}

fn do_info(
    registry: &Path,
    name: &str,
    version: Option<&str>,
) -> Result<Vec<PackageVersionInfo>, String> {
    if !pkg_name_valid(name) {
        return Err(format!("invalid package name: '{name}'"));
    }
    let filter_ver = match version {
        Some(v) => Some(SemVer::parse(v)?.format()),
        None => None,
    };
    let index = load_registry_index(registry)?;
    let mut items: Vec<(SemVer, PackageVersionInfo)> = Vec::new();
    for entry in index.into_values() {
        if entry.name != name {
            continue;
        }
        if let Some(ref fv) = filter_ver {
            if &entry.version != fv {
                continue;
            }
        }
        let ver = SemVer::parse(&entry.version)?;
        let snapshot_dir = registry.join(&entry.name).join(&entry.version);
        let manifest_path = snapshot_dir.join("Phase.toml");
        let deps = if manifest_path.is_file() {
            let raw = fs::read_to_string(&manifest_path)
                .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
            parse_manifest(&raw).deps
        } else {
            BTreeMap::new()
        };
        items.push((
            ver,
            PackageVersionInfo {
                name: entry.name,
                version: entry.version,
                lock_fnv64: entry.lock_fnv64,
                deps,
                files: entry.files,
                yanked: entry.yanked,
                snapshot_dir,
            },
        ));
    }
    if items.is_empty() {
        return match filter_ver {
            Some(fv) => Err(format!("package version not found in registry: {name}@{fv}")),
            None => Err(format!("package not found in registry: {name}")),
        };
    }
    items.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(items.into_iter().map(|(_, info)| info).collect())
}

#[derive(Debug, Clone)]
pub struct CleanReport {
    pub root_name: String,
    pub root_version: String,
    pub resolved_fnv64: String,
    pub vendor_dir: PathBuf,
    pub dry_run: bool,
    pub kept: Vec<String>,
    pub removed: Vec<String>,
}

fn do_clean(dir: &Path, vendor: Option<&Path>, dry_run: bool) -> Result<CleanReport, String> {
    let lock_path = dir.join("phase.resolved.lock");
    let raw = fs::read_to_string(&lock_path).map_err(|e| {
        format!(
            "failed to read {} (run `phasec pkg install` first): {e}",
            lock_path.display()
        )
    })?;
    let graph = parse_resolved_lock(&raw)?;
    let vendor_dir = match vendor {
        Some(v) => v.to_path_buf(),
        None => dir.join(".phase").join("packages"),
    };
    let mut expected: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for pkg in graph.packages.values() {
        expected.insert(format!("{}-{}", pkg.name, pkg.version.format()));
    }
    let mut kept = Vec::new();
    let mut removed = Vec::new();
    if vendor_dir.is_dir() {
        let mut dir_names = Vec::new();
        for ent in fs::read_dir(&vendor_dir)
            .map_err(|e| format!("failed to read vendor dir {}: {e}", vendor_dir.display()))?
        {
            let ent = ent.map_err(|e| format!("failed to read vendor entry: {e}"))?;
            let path = ent.path();
            if path.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    dir_names.push(name.to_string());
                }
            }
        }
        dir_names.sort();
        for name in dir_names {
            if expected.contains(&name) {
                kept.push(name);
            } else {
                let target = vendor_dir.join(&name);
                if !dry_run {
                    fs::remove_dir_all(&target).map_err(|e| {
                        format!("failed to remove orphaned vendor dir {}: {e}", target.display())
                    })?;
                }
                removed.push(name);
            }
        }
    }
    Ok(CleanReport {
        root_name: graph.root_name,
        root_version: graph.root_version.format(),
        resolved_fnv64: format!("{:016x}", graph.graph_hash),
        vendor_dir,
        dry_run,
        kept,
        removed,
    })
}

#[derive(Debug, Clone)]
pub struct WhyReport {
    pub root_name: String,
    pub root_version: String,
    pub resolved_fnv64: String,
    pub dep_name: String,
    pub dep_version: String,
    pub dep_lock_fnv64: String,
    pub direct: bool,
    pub chains: Vec<Vec<String>>,
    pub truncated: bool,
}

fn do_why(dir: &Path, dep: &str) -> Result<WhyReport, String> {
    if !pkg_name_valid(dep) {
        return Err(format!("invalid package name `{dep}`"));
    }
    let lock_path = dir.join("phase.resolved.lock");
    let raw = fs::read_to_string(&lock_path).map_err(|e| {
        format!(
            "failed to read {} (run `phasec pkg install` first): {e}",
            lock_path.display()
        )
    })?;
    let graph = parse_resolved_lock(&raw)?;
    let target = graph.packages.get(dep).ok_or_else(|| {
        format!(
            "package `{dep}` is not present in {} (root: {} v{})",
            lock_path.display(),
            graph.root_name,
            graph.root_version.format()
        )
    })?;

    // Build forward adjacency map with deterministic sorted edges: node -> Vec<(child, req)>
    let root_label = format!("{}@{}", graph.root_name, graph.root_version.format());
    let mut adj: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (dname, dreq) in &graph.root_deps {
        adj.entry(graph.root_name.clone())
            .or_default()
            .push((dname.clone(), dreq.clone()));
    }
    for pkg in graph.packages.values() {
        for (dname, dreq) in &pkg.deps {
            adj.entry(pkg.name.clone())
                .or_default()
                .push((dname.clone(), dreq.clone()));
        }
    }
    for edges in adj.values_mut() {
        edges.sort();
    }

    let direct = graph.root_deps.contains_key(dep);
    const MAX_CHAINS: usize = 64;
    let mut chains: Vec<Vec<String>> = Vec::new();
    let mut truncated = false;

    fn dfs_chains(
        current: &str,
        target: &str,
        graph: &ResolvedGraph,
        adj: &BTreeMap<String, Vec<(String, String)>>,
        visited: &mut std::collections::BTreeSet<String>,
        path: &mut Vec<String>,
        chains: &mut Vec<Vec<String>>,
        truncated: &mut bool,
        max_chains: usize,
    ) {
        if *truncated {
            return;
        }
        let Some(edges) = adj.get(current) else {
            return;
        };
        for (child, req) in edges {
            if visited.contains(child) {
                continue;
            }
            let child_ver = graph
                .packages
                .get(child)
                .map(|p| p.version.format())
                .unwrap_or_else(|| "?".to_string());
            let step = format!("{child}@{child_ver} ({req})");
            if child == target {
                if chains.len() >= max_chains {
                    *truncated = true;
                    return;
                }
                let mut full = path.clone();
                full.push(step);
                chains.push(full);
            } else {
                visited.insert(child.clone());
                path.push(step);
                dfs_chains(
                    child, target, graph, adj, visited, path, chains, truncated, max_chains,
                );
                path.pop();
                visited.remove(child);
            }
        }
    }

    let mut visited = std::collections::BTreeSet::new();
    visited.insert(graph.root_name.clone());
    let mut path = vec![root_label];
    dfs_chains(
        &graph.root_name,
        dep,
        &graph,
        &adj,
        &mut visited,
        &mut path,
        &mut chains,
        &mut truncated,
        MAX_CHAINS,
    );
    chains.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));

    Ok(WhyReport {
        root_name: graph.root_name,
        root_version: graph.root_version.format(),
        resolved_fnv64: format!("{:016x}", graph.graph_hash),
        dep_name: target.name.clone(),
        dep_version: target.version.format(),
        dep_lock_fnv64: target.lock_fnv64.clone(),
        direct,
        chains,
        truncated,
    })
}

#[derive(Debug, Clone)]
pub struct IndexCheckReport {
    pub registry: PathBuf,
    pub ok: bool,
    pub entries_checked: usize,
    pub entries_ok: usize,
    pub yanked_count: usize,
    pub orphaned_dirs: Vec<String>,
    pub issues: Vec<String>,
}

fn do_check_index(registry: &Path) -> Result<IndexCheckReport, String> {
    let idx_path = registry.join("index.json");
    let mut issues: Vec<String> = Vec::new();
    let mut orphaned_dirs: Vec<String> = Vec::new();
    let mut entries_checked: usize = 0;
    let mut entries_ok: usize = 0;
    let mut yanked_count: usize = 0;

    if !idx_path.is_file() {
        return Ok(IndexCheckReport {
            registry: registry.to_path_buf(),
            ok: false,
            entries_checked: 0,
            entries_ok: 0,
            yanked_count: 0,
            orphaned_dirs: Vec::new(),
            issues: vec![format!("missing registry index file {}", idx_path.display())],
        });
    }

    let entries = load_registry_index(registry)?;
    let mut indexed_keys: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for (key, entry) in &entries {
        entries_checked += 1;
        if entry.yanked {
            yanked_count += 1;
        }
        let mut entry_failed = false;

        if !pkg_name_valid(&entry.name) {
            issues.push(format!("{key}: invalid package name `{}`", entry.name));
            entry_failed = true;
        }
        if SemVer::parse(&entry.version).is_err() {
            issues.push(format!("{key}: invalid SemVer `{}`", entry.version));
            entry_failed = true;
        }
        indexed_keys.insert(format!("{}/{}", entry.name, entry.version));

        let snap_dir = registry.join(&entry.name).join(&entry.version);
        if !snap_dir.is_dir() {
            issues.push(format!(
                "{key}: missing snapshot directory {}",
                snap_dir.display()
            ));
            continue;
        }

        let entry_meta_path = snap_dir.join("index.entry.json");
        if !entry_meta_path.is_file() {
            issues.push(format!(
                "{key}: missing index.entry.json in {}",
                snap_dir.display()
            ));
            entry_failed = true;
        } else {
            match fs::read_to_string(&entry_meta_path)
                .map_err(|e| format!("read error: {e}"))
                .and_then(|s| {
                    serde_json::from_str::<serde_json::Value>(&s)
                        .map_err(|e| format!("invalid JSON: {e}"))
                }) {
                Ok(val) => {
                    let m_name = val.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let m_ver = val.get("version").and_then(|v| v.as_str()).unwrap_or("");
                    let m_hash = val.get("lock_fnv64").and_then(|v| v.as_str()).unwrap_or("");
                    let m_yanked = val.get("yanked").and_then(|v| v.as_bool()).unwrap_or(false);
                    if m_name != entry.name
                        || m_ver != entry.version
                        || m_hash != entry.lock_fnv64
                        || m_yanked != entry.yanked
                    {
                        issues.push(format!(
                            "{key}: index.entry.json drift (name={m_name}, version={m_ver}, lock_fnv64={m_hash}, yanked={m_yanked})"
                        ));
                        entry_failed = true;
                    }
                }
                Err(e) => {
                    issues.push(format!("{key}: bad index.entry.json: {e}"));
                    entry_failed = true;
                }
            }
        }

        match build_lockfile_bundle(&snap_dir) {
            Ok(bundle) => {
                if bundle.name != entry.name || bundle.ver.format() != entry.version {
                    issues.push(format!(
                        "{key}: snapshot manifest mismatch ({} v{})",
                        bundle.name, bundle.ver.format()
                    ));
                    entry_failed = true;
                }
                let actual_hash = format!("{:016x}", bundle.lock_hash);
                if actual_hash != entry.lock_fnv64 {
                    issues.push(format!(
                        "{key}: snapshot lock_fnv64 mismatch (expected {}, got {actual_hash})",
                        entry.lock_fnv64
                    ));
                    entry_failed = true;
                }
                if bundle.files.len() != entry.files {
                    issues.push(format!(
                        "{key}: snapshot file count mismatch (expected {}, got {})",
                        entry.files,
                        bundle.files.len()
                    ));
                    entry_failed = true;
                }
                let snap_lock_path = snap_dir.join("phase.lock");
                match fs::read_to_string(&snap_lock_path) {
                    Ok(disk_lock) => {
                        if disk_lock != bundle.text {
                            issues.push(format!(
                                "{key}: snapshot phase.lock differs from recomputed content"
                            ));
                            entry_failed = true;
                        }
                    }
                    Err(e) => {
                        issues.push(format!("{key}: missing/unreadable snapshot phase.lock: {e}"));
                        entry_failed = true;
                    }
                }
            }
            Err(e) => {
                issues.push(format!("{key}: snapshot verification failed: {e}"));
                entry_failed = true;
            }
        }

        if !entry_failed {
            entries_ok += 1;
        }
    }

    let pkgs_root = registry;
    if pkgs_root.is_dir() {
        let mut pkg_names = Vec::new();
        for ent in fs::read_dir(&pkgs_root)
            .map_err(|e| format!("failed to read {}: {e}", pkgs_root.display()))?
        {
            let ent = ent.map_err(|e| format!("failed to read package dir entry: {e}"))?;
            if ent.path().is_dir() {
                if let Some(n) = ent.file_name().to_str() {
                    pkg_names.push(n.to_string());
                }
            }
        }
        pkg_names.sort();
        for pkg_name in pkg_names {
            let pkg_dir = pkgs_root.join(&pkg_name);
            let mut vers = Vec::new();
            for vent in fs::read_dir(&pkg_dir)
                .map_err(|e| format!("failed to read {}: {e}", pkg_dir.display()))?
            {
                let vent = vent.map_err(|e| format!("failed to read version dir entry: {e}"))?;
                if vent.path().is_dir() {
                    if let Some(v) = vent.file_name().to_str() {
                        vers.push(v.to_string());
                    }
                }
            }
            vers.sort();
            for ver in vers {
                let rel = format!("{pkg_name}/{ver}");
                if !indexed_keys.contains(&rel) {
                    orphaned_dirs.push(rel.clone());
                    issues.push(format!("orphaned unindexed snapshot dir: {rel}"));
                }
            }
        }
    }

    let ok = issues.is_empty();
    Ok(IndexCheckReport {
        registry: registry.to_path_buf(),
        ok,
        entries_checked,
        entries_ok,
        yanked_count,
        orphaned_dirs,
        issues,
    })
}

#[derive(Debug, Clone)]
pub struct PackReport {
    pub name: String,
    pub version: String,
    pub lock_fnv64: String,
    pub archive_fnv64: String,
    pub archive_path: PathBuf,
    pub dry_run: bool,
    pub bytes: usize,
    pub files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UnpackReport {
    pub name: String,
    pub version: String,
    pub lock_fnv64: String,
    pub archive_fnv64: String,
    pub dest: PathBuf,
    pub bytes: usize,
    pub files: Vec<String>,
}

fn validate_archive_rel_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("archive contains an empty entry path".to_string());
    }
    if raw.contains('\0') {
        return Err(format!("archive entry path contains NUL byte: '{raw}'"));
    }
    if raw.starts_with('/') || raw.contains('\\') {
        return Err(format!("archive entry path must be relative POSIX path: '{raw}'"));
    }
    if raw.len() > 255 {
        return Err(format!("archive entry path exceeds 255-byte ustar limit: '{raw}'"));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("archive entry path rejected by traversal guard: '{raw}'"));
        }
    }
    Ok(raw.to_string())
}

fn split_ustar_path(rel_path: &str) -> Result<(String, String), String> {
    if rel_path.len() <= 100 {
        return Ok((String::new(), rel_path.to_string()));
    }
    if rel_path.len() > 255 {
        return Err(format!("path too long for POSIX ustar header: '{rel_path}'"));
    }
    let bytes = rel_path.as_bytes();
    let mut split_at = None;
    for i in (0..bytes.len()).rev() {
        if bytes[i] == b'/' && i <= 155 && (bytes.len() - i - 1) <= 100 && (bytes.len() - i - 1) > 0 {
            split_at = Some(i);
            break;
        }
    }
    match split_at {
        Some(idx) => Ok((rel_path[..idx].to_string(), rel_path[idx + 1..].to_string())),
        None => Err(format!("cannot split path '{rel_path}' into POSIX ustar prefix/name")),
    }
}

fn write_ustar_header(out: &mut Vec<u8>, rel_path: &str, data_len: usize) -> Result<(), String> {
    let valid = validate_archive_rel_path(rel_path)?;
    let (prefix, name) = split_ustar_path(&valid)?;
    let mut hdr = [0u8; 512];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{data_len:011o}\0");
    if size_oct.len() != 12 {
        return Err(format!("file too large for POSIX ustar size field: {data_len}"));
    }
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let chksum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let chk_field = format!("{chksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk_field.as_bytes());
    out.extend_from_slice(&hdr);
    Ok(())
}

fn read_cstr_field(slice: &[u8]) -> Result<String, String> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end])
        .map(|s| s.to_string())
        .map_err(|_| "invalid UTF-8 in ustar header field".to_string())
}

fn parse_octal_field(slice: &[u8], field: &str) -> Result<usize, String> {
    let s = read_cstr_field(slice)?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(trimmed, 8)
        .map_err(|_| format!("invalid octal {field} in ustar header: '{trimmed}'"))
}

fn parse_ustar_archive(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if bytes.is_empty() || bytes.len() % 512 != 0 {
        return Err(format!("invalid archive size {} (must be non-empty multiple of 512)", bytes.len()));
    }
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut offset = 0usize;
    let mut saw_eof = false;
    while offset + 512 <= bytes.len() {
        let hdr = &bytes[offset..offset + 512];
        if hdr.iter().all(|&b| b == 0) {
            saw_eof = true;
            break;
        }
        let magic = &hdr[257..263];
        if magic != b"ustar\0" && magic != b"ustar " {
            return Err(format!("invalid ustar magic at byte offset {offset}"));
        }
        let stored_sum = parse_octal_field(&hdr[148..156], "checksum")? as u32;
        let mut calc_sum = 0u32;
        for (i, &b) in hdr.iter().enumerate() {
            calc_sum += if (148..156).contains(&i) { b' ' as u32 } else { b as u32 };
        }
        if stored_sum != calc_sum {
            return Err(format!(
                "ustar header checksum mismatch at offset {offset}: stored={stored_sum:o} computed={calc_sum:o}"
            ));
        }
        let typeflag = hdr[156];
        if typeflag != b'0' && typeflag != 0 {
            return Err(format!(
                "unsupported non-regular ustar entry type '{typeflag}' at offset {offset}"
            ));
        }
        let name = read_cstr_field(&hdr[0..100])?;
        let prefix = read_cstr_field(&hdr[345..500])?;
        let joined = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let rel = validate_archive_rel_path(&joined)?;
        let size = parse_octal_field(&hdr[124..136], "size")?;
        let data_start = offset + 512;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| "archive entry size overflow".to_string())?;
        if data_end > bytes.len() {
            return Err(format!("truncated archive data for '{rel}'"));
        }
        let padded = (size + 511) & !511;
        let next_offset = data_start
            .checked_add(padded)
            .ok_or_else(|| "archive offset overflow".to_string())?;
        if next_offset > bytes.len() {
            return Err(format!("truncated archive padding for '{rel}'"));
        }
        if entries.contains_key(&rel) {
            return Err(format!("duplicate archive entry path: '{rel}'"));
        }
        entries.insert(rel, bytes[data_start..data_end].to_vec());
        offset = next_offset;
    }
    if !saw_eof {
        return Err("archive missing terminating zero EOF block".to_string());
    }
    Ok(entries)
}

fn do_pack(dir: &Path, out_opt: Option<&Path>, dry_run: bool) -> Result<PackReport, String> {
    let b = build_lockfile_bundle(dir)?;
    let lock_path = dir.join("phase.lock");
    let existing_lock = fs::read_to_string(&lock_path)
        .map_err(|_| format!("missing {} (run `phasec pkg lock` first)", lock_path.display()))?;
    if existing_lock != b.text {
        return Err(format!(
            "{} is stale or tampered (run `phasec pkg verify` to inspect)",
            lock_path.display()
        ));
    }

    let mut rel_files: Vec<String> = Vec::with_capacity(b.files.len() + 2);
    rel_files.push("Phase.toml".to_string());
    rel_files.push("phase.lock".to_string());
    for rel in b.files.keys() {
        rel_files.push(rel.clone());
    }
    rel_files.sort();
    rel_files.dedup();

    let mut tar_bytes: Vec<u8> = Vec::new();
    for rel in &rel_files {
        let full = dir.join(rel);
        let data = fs::read(&full)
            .map_err(|e| format!("failed to read {}: {e}", full.display()))?;
        write_ustar_header(&mut tar_bytes, rel, data.len())?;
        tar_bytes.extend_from_slice(&data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar_bytes.resize(tar_bytes.len() + (512 - rem), 0u8);
        }
    }
    tar_bytes.resize(tar_bytes.len() + 1024, 0u8);

    let archive_hash = format!("{:016x}", fnv1a64(&tar_bytes));
    let archive_path = match out_opt {
        Some(p) => p.to_path_buf(),
        None => dir.join(format!("{}-{}.phpkg.tar", b.name, b.ver.format())),
    };

    if !dry_run {
        if let Some(parent) = archive_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create parent dir {}: {e}", parent.display()))?;
            }
        }
        let tmp_path = archive_path.with_extension(format!("phpkg.tmp.{}", std::process::id()));
        fs::write(&tmp_path, &tar_bytes)
            .map_err(|e| format!("failed to write temp archive {}: {e}", tmp_path.display()))?;
        fs::rename(&tmp_path, &archive_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("failed to finalize archive {}: {e}", archive_path.display())
        })?;
    }

    Ok(PackReport {
        name: b.name,
        version: b.ver.format(),
        lock_fnv64: format!("{:016x}", b.lock_hash),
        archive_fnv64: archive_hash,
        archive_path,
        dry_run,
        bytes: tar_bytes.len(),
        files: rel_files,
    })
}

fn do_unpack(archive: &Path, dest: &Path, expected_fnv64: Option<&str>) -> Result<UnpackReport, String> {
    let bytes = fs::read(archive)
        .map_err(|e| format!("failed to read archive {}: {e}", archive.display()))?;
    let archive_hash = format!("{:016x}", fnv1a64(&bytes));
    if let Some(exp) = expected_fnv64 {
        let exp_norm = exp.trim().to_ascii_lowercase();
        if exp_norm != archive_hash {
            return Err(format!(
                "archive checksum mismatch: expected={exp_norm} computed={archive_hash}"
            ));
        }
    }

    let entries = parse_ustar_archive(&bytes)?;
    if !entries.contains_key("Phase.toml") || !entries.contains_key("phase.lock") {
        return Err("archive missing required Phase.toml or phase.lock".to_string());
    }

    let dest_existed = dest.exists();
    if dest_existed {
        if !dest.is_dir() {
            return Err(format!("destination {} exists and is not a directory", dest.display()));
        }
        let mut iter = fs::read_dir(dest)
            .map_err(|e| format!("failed to read destination {}: {e}", dest.display()))?;
        if iter.next().is_some() {
            return Err(format!("destination {} must be empty", dest.display()));
        }
    } else {
        fs::create_dir_all(dest)
            .map_err(|e| format!("failed to create destination {}: {e}", dest.display()))?;
    }

    let cleanup = |existed: bool, path: &Path| {
        if existed {
            if let Ok(rd) = fs::read_dir(path) {
                for entry in rd.flatten() {
                    let ep = entry.path();
                    if ep.is_dir() {
                        let _ = fs::remove_dir_all(ep);
                    } else {
                        let _ = fs::remove_file(ep);
                    }
                }
            }
        } else {
            let _ = fs::remove_dir_all(path);
        }
    };

    let mut file_list: Vec<String> = Vec::with_capacity(entries.len());
    for (rel, data) in &entries {
        let target = dest.join(rel);
        if let Some(parent) = target.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                cleanup(dest_existed, dest);
                return Err(format!("failed to create dir {}: {e}", parent.display()));
            }
        }
        if let Err(e) = fs::write(&target, data) {
            cleanup(dest_existed, dest);
            return Err(format!("failed to extract {}: {e}", target.display()));
        }
        file_list.push(rel.clone());
    }

    let bundle = match build_lockfile_bundle(dest) {
        Ok(b) => b,
        Err(e) => {
            cleanup(dest_existed, dest);
            return Err(format!("extracted package failed manifest check: {e}"));
        }
    };
    let extracted_lock = match fs::read_to_string(dest.join("phase.lock")) {
        Ok(s) => s,
        Err(e) => {
            cleanup(dest_existed, dest);
            return Err(format!("failed to read extracted phase.lock: {e}"));
        }
    };
    if extracted_lock != bundle.text {
        cleanup(dest_existed, dest);
        return Err("extracted phase.lock verification failed (checksum mismatch)".to_string());
    }

    Ok(UnpackReport {
        name: bundle.name,
        version: bundle.ver.format(),
        lock_fnv64: format!("{:016x}", bundle.lock_hash),
        archive_fnv64: archive_hash,
        dest: dest.to_path_buf(),
        bytes: bytes.len(),
        files: file_list,
    })
}

// Pure-Rust FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 (zero external dependencies)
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

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    bytes_to_hex(&sha256_bytes(data))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        block[..32].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ArchiveSignature {
    schema_version: u32,
    algorithm: String,
    key_id: String,
    archive_name: String,
    bytes: usize,
    archive_fnv64: String,
    archive_sha256: String,
    hmac_sha256: String,
}

#[derive(Debug, Clone)]
struct SignReport {
    sig_path: PathBuf,
    sig: ArchiveSignature,
}

#[derive(Debug, Clone)]
struct VerifySigReport {
    sig_path: PathBuf,
    archive_name: String,
    key_id: String,
    bytes: usize,
    archive_fnv64: String,
    archive_sha256: String,
}

fn default_sig_path(archive: &Path) -> PathBuf {
    let mut os = archive.as_os_str().to_os_string();
    os.push(".sig.json");
    PathBuf::from(os)
}

fn read_signing_key(key_file: &Path) -> Result<Vec<u8>, String> {
    let raw = fs::read(key_file)
        .map_err(|e| format!("failed to read signing key {}: {e}", key_file.display()))?;
    // Trim trailing CR/LF from text key files without altering binary keys
    let mut end = raw.len();
    while end > 0 && (raw[end - 1] == b'\n' || raw[end - 1] == b'\r') {
        end -= 1;
    }
    let key = raw[..end].to_vec();
    if key.is_empty() {
        return Err(format!("signing key file {} is empty", key_file.display()));
    }
    Ok(key)
}

fn build_signature_payload(archive_name: &str, bytes: usize, fnv64: &str, sha256: &str, key_id: &str) -> String {
    format!("phase-pkg-sig-v1\nkey_id={key_id}\nname={archive_name}\nbytes={bytes}\nfnv64={fnv64}\nsha256={sha256}\n")
}

fn do_sign(archive: &Path, key_file: &Path, key_id: &str, out_opt: Option<&Path>) -> Result<SignReport, String> {
    let key_id_trimmed = key_id.trim();
    if key_id_trimmed.is_empty() || key_id_trimmed.contains('\n') || key_id_trimmed.contains('\r') {
        return Err("invalid key_id (must be non-empty single-line string)".to_string());
    }
    let key = read_signing_key(key_file)?;
    let data = fs::read(archive)
        .map_err(|e| format!("failed to read archive {}: {e}", archive.display()))?;
    let archive_name = archive
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| archive.display().to_string());
    let fnv64 = format!("{:016x}", fnv1a64(&data));
    let sha256 = sha256_hex(&data);
    let payload = build_signature_payload(&archive_name, data.len(), &fnv64, &sha256, key_id_trimmed);
    let mac_hex = bytes_to_hex(&hmac_sha256(&key, payload.as_bytes()));

    let sig = ArchiveSignature {
        schema_version: 1,
        algorithm: "hmac-sha256".to_string(),
        key_id: key_id_trimmed.to_string(),
        archive_name,
        bytes: data.len(),
        archive_fnv64: fnv64,
        archive_sha256: sha256,
        hmac_sha256: mac_hex,
    };

    let sig_path = match out_opt {
        Some(p) => p.to_path_buf(),
        None => default_sig_path(archive),
    };
    if let Some(parent) = sig_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create parent dir {}: {e}", parent.display()))?;
        }
    }
    let json_text = serde_json::to_string_pretty(&sig)
        .map_err(|e| format!("failed to serialize signature: {e}"))?;
    let tmp_path = sig_path.with_extension(format!("sig.tmp.{}", std::process::id()));
    fs::write(&tmp_path, format!("{json_text}\n"))
        .map_err(|e| format!("failed to write temp signature {}: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, &sig_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to finalize signature {}: {e}", sig_path.display())
    })?;

    Ok(SignReport { sig_path, sig })
}

fn do_verify_sig(
    archive: &Path,
    sig_opt: Option<&Path>,
    key_file: &Path,
    expected_key_id: Option<&str>,
    expected_sha256: Option<&str>,
) -> Result<VerifySigReport, String> {
    let key = read_signing_key(key_file)?;
    let sig_path = match sig_opt {
        Some(p) => p.to_path_buf(),
        None => default_sig_path(archive),
    };
    let sig_text = fs::read_to_string(&sig_path)
        .map_err(|e| format!("failed to read signature {}: {e}", sig_path.display()))?;
    let sig: ArchiveSignature = serde_json::from_str(&sig_text)
        .map_err(|e| format!("invalid signature JSON {}: {e}", sig_path.display()))?;
    if sig.schema_version != 1 {
        return Err(format!("unsupported signature schema_version: {}", sig.schema_version));
    }
    if sig.algorithm != "hmac-sha256" {
        return Err(format!("unsupported signature algorithm: {}", sig.algorithm));
    }
    if let Some(exp_id) = expected_key_id {
        if sig.key_id != exp_id.trim() {
            return Err(format!(
                "signature key_id mismatch: expected={} actual={}",
                exp_id.trim(),
                sig.key_id
            ));
        }
    }

    let data = fs::read(archive)
        .map_err(|e| format!("failed to read archive {}: {e}", archive.display()))?;
    let computed_fnv64 = format!("{:016x}", fnv1a64(&data));
    let computed_sha256 = sha256_hex(&data);

    if let Some(exp_sha) = expected_sha256 {
        let exp_norm = exp_sha.trim().to_ascii_lowercase();
        if !ct_eq_bytes(exp_norm.as_bytes(), computed_sha256.as_bytes()) {
            return Err(format!(
                "archive sha256 mismatch: expected={exp_norm} computed={computed_sha256}"
            ));
        }
    }
    if data.len() != sig.bytes {
        return Err(format!(
            "archive byte length mismatch: signed={} computed={}",
            sig.bytes,
            data.len()
        ));
    }
    if !ct_eq_bytes(sig.archive_fnv64.to_ascii_lowercase().as_bytes(), computed_fnv64.as_bytes()) {
        return Err(format!(
            "archive fnv64 mismatch: signed={} computed={computed_fnv64}",
            sig.archive_fnv64
        ));
    }
    if !ct_eq_bytes(sig.archive_sha256.to_ascii_lowercase().as_bytes(), computed_sha256.as_bytes()) {
        return Err(format!(
            "archive sha256 mismatch: signed={} computed={computed_sha256}",
            sig.archive_sha256
        ));
    }

    let payload = build_signature_payload(
        &sig.archive_name,
        data.len(),
        &computed_fnv64,
        &computed_sha256,
        &sig.key_id,
    );
    let computed_mac_hex = bytes_to_hex(&hmac_sha256(&key, payload.as_bytes()));
    if !ct_eq_bytes(sig.hmac_sha256.to_ascii_lowercase().as_bytes(), computed_mac_hex.as_bytes()) {
        return Err("signature verification failed: HMAC-SHA256 mismatch".to_string());
    }

    Ok(VerifySigReport {
        sig_path,
        archive_name: sig.archive_name,
        key_id: sig.key_id,
        bytes: data.len(),
        archive_fnv64: computed_fnv64,
        archive_sha256: computed_sha256,
    })
}

pub fn cmd_pkg(sub: &PkgCmd) -> ExitCode {
    match sub {
        PkgCmd::Init {
            dir,
            name,
            version,
            json,
        } => match do_init(dir, name.as_deref(), version) {
            Ok(b) => {
                if *json {
                    println!(
                        "{{\"status\":\"ok\",\"cmd\":\"pkg_init\",\"name\":\"{}\",\"version\":\"{}\",\"deps\":{},\"files\":{},\"lock_fnv64\":\"{:016x}\",\"dir\":\"{}\"}}",
                        b.name,
                        b.ver.format(),
                        b.deps.len(),
                        b.files.len(),
                        b.lock_hash,
                        dir.display()
                    );
                } else {
                    println!(
                        "Initialized {} v{} in {} (files={}, lock_fnv64={:016x})",
                        b.name,
                        b.ver.format(),
                        dir.display(),
                        b.files.len(),
                        b.lock_hash
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_init", &e, *json),
        },
        PkgCmd::Add {
            dep,
            req,
            dir,
            json,
        } => match do_add(dir, dep, req) {
            Ok(b) => {
                if *json {
                    println!(
                        "{{\"status\":\"ok\",\"cmd\":\"pkg_add\",\"name\":\"{}\",\"version\":\"{}\",\"added\":\"{}\",\"req\":\"{}\",\"deps\":{},\"lock_fnv64\":\"{:016x}\"}}",
                        b.name,
                        b.ver.format(),
                        dep,
                        req.trim(),
                        b.deps.len(),
                        b.lock_hash
                    );
                } else {
                    println!(
                        "Added {dep} = \"{}\" to {} (deps={}, lock_fnv64={:016x})",
                        req.trim(),
                        b.name,
                        b.deps.len(),
                        b.lock_hash
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_add", &e, *json),
        },
        PkgCmd::Remove { dep, dir, json } => match do_remove(dir, dep) {
            Ok(b) => {
                if *json {
                    println!(
                        "{{\"status\":\"ok\",\"cmd\":\"pkg_remove\",\"name\":\"{}\",\"version\":\"{}\",\"removed\":\"{}\",\"deps\":{},\"lock_fnv64\":\"{:016x}\"}}",
                        b.name,
                        b.ver.format(),
                        dep,
                        b.deps.len(),
                        b.lock_hash
                    );
                } else {
                    println!(
                        "Removed {dep} from {} (deps={}, lock_fnv64={:016x})",
                        b.name,
                        b.deps.len(),
                        b.lock_hash
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_remove", &e, *json),
        },
        PkgCmd::Lock { dir, json } => match build_lockfile_bundle(dir) {
            Ok(b) => {
                let lock_path = dir.join("phase.lock");
                if let Err(e) = fs::write(&lock_path, &b.text) {
                    return emit_err("pkg_lock", &e.to_string(), *json);
                }
                if *json {
                    println!(
                        "{{\"status\":\"ok\",\"cmd\":\"pkg_lock\",\"name\":\"{}\",\"version\":\"{}\",\"deps\":{},\"files\":{},\"lock_fnv64\":\"{:016x}\",\"path\":\"{}\"}}",
                        b.name,
                        b.ver.format(),
                        b.deps.len(),
                        b.files.len(),
                        b.lock_hash,
                        lock_path.display()
                    );
                } else {
                    println!(
                        "Wrote {} (name={}, version={}, deps={}, files={}, lock_fnv64={:016x})",
                        lock_path.display(),
                        b.name,
                        b.ver.format(),
                        b.deps.len(),
                        b.files.len(),
                        b.lock_hash
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_lock", &e, *json),
        },
        PkgCmd::Verify { dir, json } => {
            let lock_path = dir.join("phase.lock");
            let existing = match fs::read_to_string(&lock_path) {
                Ok(s) => s,
                Err(e) => {
                    return emit_err(
                        "pkg_verify",
                        &format!("failed to read {}: {e}", lock_path.display()),
                        *json,
                    );
                }
            };
            match build_lockfile_bundle(dir) {
                Ok(b) => {
                    if existing == b.text {
                        if *json {
                            println!(
                                "{{\"status\":\"ok\",\"cmd\":\"pkg_verify\",\"name\":\"{}\",\"version\":\"{}\",\"deps\":{},\"files\":{},\"lock_fnv64\":\"{:016x}\"}}",
                                b.name,
                                b.ver.format(),
                                b.deps.len(),
                                b.files.len(),
                                b.lock_hash
                            );
                        } else {
                            println!(
                                "OK: {} verified (name={}, version={}, deps={}, files={}, lock_fnv64={:016x})",
                                lock_path.display(),
                                b.name,
                                b.ver.format(),
                                b.deps.len(),
                                b.files.len(),
                                b.lock_hash
                            );
                        }
                        ExitCode::SUCCESS
                    } else {
                        let msg =
                            "phase.lock mismatch (run `phasec pkg lock` to update)".to_string();
                        if *json {
                            println!(
                                "{{\"status\":\"mismatch\",\"cmd\":\"pkg_verify\",\"error\":\"{}\",\"expected_lock_fnv64\":\"{:016x}\"}}",
                                msg, b.lock_hash
                            );
                        } else {
                            eprintln!("FAIL: {msg}");
                        }
                        ExitCode::FAILURE
                    }
                }
                Err(e) => emit_err("pkg_verify", &e, *json),
            }
        }
        PkgCmd::List { dir, json } => match build_lockfile_bundle(dir) {
            Ok(b) => {
                if *json {
                    let deps_json =
                        serde_json::to_string(&b.deps).unwrap_or_else(|_| "{}".to_string());
                    let files_json =
                        serde_json::to_string(&b.files).unwrap_or_else(|_| "{}".to_string());
                    println!(
                        "{{\"status\":\"ok\",\"cmd\":\"pkg_list\",\"name\":\"{}\",\"version\":\"{}\",\"lock_fnv64\":\"{:016x}\",\"dependencies\":{},\"files\":{}}}",
                        b.name,
                        b.ver.format(),
                        b.lock_hash,
                        deps_json,
                        files_json
                    );
                } else {
                    println!(
                        "{} v{} (lock_fnv64={:016x})",
                        b.name,
                        b.ver.format(),
                        b.lock_hash
                    );
                    for (k, v) in &b.deps {
                        println!("  dep: {k} = {v}");
                    }
                    for (p, h) in &b.files {
                        println!("  file: {p} ({h})");
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_list", &e, *json),
        },
        PkgCmd::Publish {
            dir,
            registry,
            json,
        } => match do_publish(dir, registry) {
            Ok((b, dest)) => {
                if *json {
                    println!(
                        "{{\"status\":\"ok\",\"cmd\":\"pkg_publish\",\"name\":\"{}\",\"version\":\"{}\",\"deps\":{},\"files\":{},\"lock_fnv64\":\"{:016x}\",\"dest\":\"{}\"}}",
                        b.name,
                        b.ver.format(),
                        b.deps.len(),
                        b.files.len(),
                        b.lock_hash,
                        dest.display()
                    );
                } else {
                    println!(
                        "Published {} v{} to {} (files={}, lock_fnv64={:016x})",
                        b.name,
                        b.ver.format(),
                        dest.display(),
                        b.files.len(),
                        b.lock_hash
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_publish", &e, *json),
        },
        PkgCmd::Search {
            query,
            registry,
            json,
        } => match do_search(registry, query) {
            Ok(matches) => {
                if *json {
                    let arr: Vec<serde_json::Value> = matches
                        .iter()
                        .map(|e| {
                            serde_json::json!({
                                "name": e.name,
                                "version": e.version,
                                "lock_fnv64": e.lock_fnv64,
                                "deps": e.deps,
                                "files": e.files,
                                "yanked": e.yanked,
                            })
                        })
                        .collect();
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_search",
                        "query": query,
                        "count": matches.len(),
                        "matches": arr,
                    });
                    println!("{payload}");
                } else if matches.is_empty() {
                    println!("No packages matching '{query}'");
                } else {
                    for e in &matches {
                        println!(
                            "{} v{} (deps={}, files={}, lock_fnv64={})",
                            e.name, e.version, e.deps, e.files, e.lock_fnv64
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_search", &e, *json),
        },
        PkgCmd::Install {
            dir,
            registry,
            vendor,
            json,
        } => match do_install(dir, registry, vendor.as_deref()) {
            Ok((graph, vendor_root, lock_path)) => {
                if *json {
                    let pkgs: Vec<serde_json::Value> = graph
                        .packages
                        .values()
                        .map(|p| {
                            serde_json::json!({
                                "name": p.name,
                                "version": p.version.format(),
                                "lock_fnv64": p.lock_fnv64,
                                "files": p.files,
                                "deps": p.deps,
                            })
                        })
                        .collect();
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_install",
                        "name": graph.root_name,
                        "version": graph.root_version.format(),
                        "resolved_count": graph.packages.len(),
                        "resolved_fnv64": format!("{:016x}", graph.graph_hash),
                        "vendor_dir": vendor_root.display().to_string(),
                        "lock_path": lock_path.display().to_string(),
                        "packages": pkgs,
                    });
                    println!("{payload}");
                } else {
                    println!(
                        "Installed {} package(s) for {} v{} into {} (resolved_fnv64={:016x})",
                        graph.packages.len(),
                        graph.root_name,
                        graph.root_version.format(),
                        vendor_root.display(),
                        graph.graph_hash
                    );
                    for p in graph.packages.values() {
                        println!("  {} v{} ({})", p.name, p.version.format(), p.lock_fnv64);
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_install", &e, *json),
        },
        PkgCmd::Tree {
            dir,
            registry,
            json,
        } => match do_tree(dir, registry) {
            Ok((graph, lines)) => {
                if *json {
                    let pkgs: Vec<serde_json::Value> = graph
                        .packages
                        .values()
                        .map(|p| {
                            serde_json::json!({
                                "name": p.name,
                                "version": p.version.format(),
                                "lock_fnv64": p.lock_fnv64,
                                "deps": p.deps,
                            })
                        })
                        .collect();
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_tree",
                        "name": graph.root_name,
                        "version": graph.root_version.format(),
                        "resolved_count": graph.packages.len(),
                        "resolved_fnv64": format!("{:016x}", graph.graph_hash),
                        "lines": lines,
                        "packages": pkgs,
                    });
                    println!("{payload}");
                } else {
                    for line in &lines {
                        println!("{line}");
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_tree", &e, *json),
        },
        PkgCmd::Audit { dir, vendor, json } => match do_audit(dir, vendor.as_deref()) {
            Ok(rep) => {
                let ok = rep.issues.is_empty();
                if *json {
                    let payload = serde_json::json!({
                        "status": if ok { "ok" } else { "mismatch" },
                        "cmd": "pkg_audit",
                        "name": rep.root_name,
                        "version": rep.root_version,
                        "resolved_fnv64": rep.resolved_fnv64,
                        "vendor_dir": rep.vendor_dir.display().to_string(),
                        "packages_verified": rep.packages_verified,
                        "total_packages": rep.total_packages,
                        "issues": rep.issues,
                        "unlisted_vendor_dirs": rep.unlisted_vendor_dirs,
                    });
                    println!("{payload}");
                } else if ok {
                    println!(
                        "OK: audited {}/{} vendored package(s) for {} v{} (resolved_fnv64={})",
                        rep.packages_verified,
                        rep.total_packages,
                        rep.root_name,
                        rep.root_version,
                        rep.resolved_fnv64
                    );
                    if !rep.unlisted_vendor_dirs.is_empty() {
                        println!(
                            "  note: unlisted vendor dirs: {}",
                            rep.unlisted_vendor_dirs.join(", ")
                        );
                    }
                } else {
                    eprintln!(
                        "FAIL: audit found {} issue(s) ({}/{} verified):",
                        rep.issues.len(),
                        rep.packages_verified,
                        rep.total_packages
                    );
                    for iss in &rep.issues {
                        eprintln!("  - {iss}");
                    }
                }
                if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
            }
            Err(e) => emit_err("pkg_audit", &e, *json),
        },
        PkgCmd::Outdated {
            dir,
            registry,
            json,
        } => match do_outdated(dir, registry) {
            Ok(entries) => {
                let outdated_count = entries.iter().filter(|e| e.status != "up_to_date").count();
                if *json {
                    let arr: Vec<serde_json::Value> = entries
                        .iter()
                        .map(|e| {
                            serde_json::json!({
                                "name": e.name,
                                "direct": e.direct,
                                "req": e.req,
                                "current": e.current,
                                "latest_compatible": e.latest_compatible,
                                "latest_available": e.latest_available,
                                "status": e.status,
                            })
                        })
                        .collect();
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_outdated",
                        "total": entries.len(),
                        "outdated_count": outdated_count,
                        "packages": arr,
                    });
                    println!("{payload}");
                } else if entries.is_empty() {
                    println!("No resolved dependencies.");
                } else {
                    for e in &entries {
                        println!(
                            "{} current={} compatible={} latest={} status={}",
                            e.name, e.current, e.latest_compatible, e.latest_available, e.status
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_outdated", &e, *json),
        },
        PkgCmd::Update {
            dir,
            registry,
            vendor,
            dry_run,
            json,
        } => match do_update(dir, registry, vendor.as_deref(), *dry_run) {
            Ok(rep) => {
                if *json {
                    let arr: Vec<serde_json::Value> = rep
                        .changes
                        .iter()
                        .map(|c| {
                            serde_json::json!({
                                "name": c.name,
                                "action": c.action,
                                "from": c.from,
                                "to": c.to,
                            })
                        })
                        .collect();
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_update",
                        "name": rep.root_name,
                        "version": rep.root_version,
                        "dry_run": rep.dry_run,
                        "old_resolved_fnv64": rep.old_resolved_fnv64,
                        "new_resolved_fnv64": rep.new_resolved_fnv64,
                        "change_count": rep.changes.len(),
                        "changes": arr,
                        "vendor_dir": rep.vendor_dir.as_ref().map(|p| p.display().to_string()),
                        "lock_path": rep.lock_path.as_ref().map(|p| p.display().to_string()),
                    });
                    println!("{payload}");
                } else if rep.changes.is_empty() {
                    println!(
                        "No updates for {} v{} (resolved_fnv64={})",
                        rep.root_name, rep.root_version, rep.new_resolved_fnv64
                    );
                } else {
                    let verb = if rep.dry_run { "Would update" } else { "Updated" };
                    println!(
                        "{verb} {} package(s) for {} v{} (resolved_fnv64={})",
                        rep.changes.len(),
                        rep.root_name,
                        rep.root_version,
                        rep.new_resolved_fnv64
                    );
                    for c in &rep.changes {
                        println!(
                            "  {} {}: {} -> {}",
                            c.action,
                            c.name,
                            c.from.as_deref().unwrap_or("-"),
                            c.to.as_deref().unwrap_or("-")
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_update", &e, *json),
        },
        PkgCmd::Yank {
            name,
            version,
            registry,
            json,
        } => match do_set_yanked(registry, name, version, true) {
            Ok(entry) => {
                if *json {
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_yank",
                        "name": entry.name,
                        "version": entry.version,
                        "yanked": entry.yanked,
                        "lock_fnv64": entry.lock_fnv64,
                    });
                    println!("{payload}");
                } else {
                    println!("Yanked {} v{}", entry.name, entry.version);
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_yank", &e, *json),
        },
        PkgCmd::Unyank {
            name,
            version,
            registry,
            json,
        } => match do_set_yanked(registry, name, version, false) {
            Ok(entry) => {
                if *json {
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_unyank",
                        "name": entry.name,
                        "version": entry.version,
                        "yanked": entry.yanked,
                        "lock_fnv64": entry.lock_fnv64,
                    });
                    println!("{payload}");
                } else {
                    println!("Unyanked {} v{}", entry.name, entry.version);
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_unyank", &e, *json),
        },
        PkgCmd::Info {
            name,
            version,
            registry,
            json,
        } => match do_info(registry, name, version.as_deref()) {
            Ok(items) => {
                if *json {
                    let versions: Vec<serde_json::Value> = items
                        .iter()
                        .map(|i| {
                            serde_json::json!({
                                "name": i.name,
                                "version": i.version,
                                "lock_fnv64": i.lock_fnv64,
                                "files": i.files,
                                "yanked": i.yanked,
                                "deps": i.deps,
                                "snapshot_dir": i.snapshot_dir.display().to_string(),
                            })
                        })
                        .collect();
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_info",
                        "name": name,
                        "version_count": items.len(),
                        "versions": versions,
                    });
                    println!("{payload}");
                } else {
                    println!("Package {name} ({} version(s))", items.len());
                    for i in &items {
                        let flag = if i.yanked { " [yanked]" } else { "" };
                        println!(
                            "  v{}{flag} (files={}, deps={}, lock_fnv64={})",
                            i.version,
                            i.files,
                            i.deps.len(),
                            i.lock_fnv64
                        );
                        for (dk, dv) in &i.deps {
                            println!("    dep {dk} {dv}");
                        }
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_info", &e, *json),
        },
        PkgCmd::Clean {
            dir,
            vendor,
            dry_run,
            json,
        } => match do_clean(dir, vendor.as_deref(), *dry_run) {
            Ok(rep) => {
                if *json {
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_clean",
                        "name": rep.root_name,
                        "version": rep.root_version,
                        "resolved_fnv64": rep.resolved_fnv64,
                        "vendor_dir": rep.vendor_dir.display().to_string(),
                        "dry_run": rep.dry_run,
                        "kept": rep.kept,
                        "removed": rep.removed,
                        "removed_count": rep.removed.len(),
                    });
                    println!("{payload}");
                } else {
                    let verb = if rep.dry_run { "Would remove" } else { "Removed" };
                    println!(
                        "{verb} {} orphaned vendor dir(s) for {} v{} (kept={}, resolved_fnv64={})",
                        rep.removed.len(),
                        rep.root_name,
                        rep.root_version,
                        rep.kept.len(),
                        rep.resolved_fnv64
                    );
                    for name in &rep.removed {
                        println!("  - {name}");
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_clean", &e, *json),
        },
        PkgCmd::Why { dep, dir, json } => match do_why(dir, dep) {
            Ok(rep) => {
                if *json {
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_why",
                        "root_name": rep.root_name,
                        "root_version": rep.root_version,
                        "resolved_fnv64": rep.resolved_fnv64,
                        "dep_name": rep.dep_name,
                        "dep_version": rep.dep_version,
                        "dep_lock_fnv64": rep.dep_lock_fnv64,
                        "direct": rep.direct,
                        "chain_count": rep.chains.len(),
                        "truncated": rep.truncated,
                        "chains": rep.chains,
                    });
                    println!("{payload}");
                } else {
                    let kind = if rep.direct { "direct" } else { "transitive" };
                    println!(
                        "{} v{} ({kind}, lock_fnv64={}) in {} v{} (resolved_fnv64={}):",
                        rep.dep_name,
                        rep.dep_version,
                        rep.dep_lock_fnv64,
                        rep.root_name,
                        rep.root_version,
                        rep.resolved_fnv64
                    );
                    for chain in &rep.chains {
                        println!("  {}", chain.join(" -> "));
                    }
                    if rep.truncated {
                        println!("  ... (truncated at {} chains)", rep.chains.len());
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_why", &e, *json),
        },
        PkgCmd::CheckIndex { registry, json } => match do_check_index(registry) {
            Ok(rep) => {
                if *json {
                    let status = if rep.ok { "ok" } else { "error" };
                    let payload = serde_json::json!({
                        "status": status,
                        "cmd": "pkg_check_index",
                        "ok": rep.ok,
                        "registry": rep.registry.display().to_string(),
                        "entries_checked": rep.entries_checked,
                        "entries_ok": rep.entries_ok,
                        "yanked_count": rep.yanked_count,
                        "orphaned_dirs": rep.orphaned_dirs,
                        "issues": rep.issues,
                    });
                    println!("{payload}");
                } else if rep.ok {
                    println!(
                        "Registry OK: {} ({}/{} verified, yanked=0 issues, yanked_count={})",
                        rep.registry.display(),
                        rep.entries_ok,
                        rep.entries_checked,
                        rep.yanked_count
                    );
                } else {
                    println!(
                        "Registry FAILED: {} ({}/{} verified, {} issue(s))",
                        rep.registry.display(),
                        rep.entries_ok,
                        rep.entries_checked,
                        rep.issues.len()
                    );
                    for issue in &rep.issues {
                        println!("  - {issue}");
                    }
                }
                if rep.ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(e) => emit_err("pkg_check_index", &e, *json),
        },
        PkgCmd::Pack {
            dir,
            out,
            dry_run,
            json,
        } => match do_pack(dir, out.as_deref(), *dry_run) {
            Ok(rep) => {
                if *json {
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_pack",
                        "name": rep.name,
                        "version": rep.version,
                        "lock_fnv64": rep.lock_fnv64,
                        "archive_fnv64": rep.archive_fnv64,
                        "archive_path": rep.archive_path.display().to_string(),
                        "dry_run": rep.dry_run,
                        "file_count": rep.files.len(),
                        "bytes": rep.bytes,
                        "files": rep.files,
                    });
                    println!("{payload}");
                } else {
                    let verb = if rep.dry_run { "Would pack" } else { "Packed" };
                    println!(
                        "{verb} {} v{} -> {} ({} file(s), {} B, lock_fnv64={}, archive_fnv64={})",
                        rep.name,
                        rep.version,
                        rep.archive_path.display(),
                        rep.files.len(),
                        rep.bytes,
                        rep.lock_fnv64,
                        rep.archive_fnv64
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_pack", &e, *json),
        },
        PkgCmd::Unpack {
            archive,
            dest,
            expected_fnv64,
            json,
        } => match do_unpack(archive, dest, expected_fnv64.as_deref()) {
            Ok(rep) => {
                if *json {
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_unpack",
                        "name": rep.name,
                        "version": rep.version,
                        "lock_fnv64": rep.lock_fnv64,
                        "archive_fnv64": rep.archive_fnv64,
                        "dest": rep.dest.display().to_string(),
                        "file_count": rep.files.len(),
                        "bytes": rep.bytes,
                        "files": rep.files,
                    });
                    println!("{payload}");
                } else {
                    println!(
                        "Unpacked {} v{} -> {} ({} file(s), {} B, lock_fnv64={}, archive_fnv64={})",
                        rep.name,
                        rep.version,
                        rep.dest.display(),
                        rep.files.len(),
                        rep.bytes,
                        rep.lock_fnv64,
                        rep.archive_fnv64
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_unpack", &e, *json),
        },
        PkgCmd::Sign {
            archive,
            key_file,
            key_id,
            out,
            json,
        } => match do_sign(archive, key_file, key_id, out.as_deref()) {
            Ok(rep) => {
                if *json {
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_sign",
                        "sig_path": rep.sig_path.display().to_string(),
                        "algorithm": rep.sig.algorithm,
                        "key_id": rep.sig.key_id,
                        "archive_name": rep.sig.archive_name,
                        "bytes": rep.sig.bytes,
                        "archive_fnv64": rep.sig.archive_fnv64,
                        "archive_sha256": rep.sig.archive_sha256,
                        "hmac_sha256": rep.sig.hmac_sha256,
                    });
                    println!("{payload}");
                } else {
                    println!(
                        "Signed {} -> {} (key_id={}, bytes={}, sha256={}, hmac_sha256={})",
                        rep.sig.archive_name,
                        rep.sig_path.display(),
                        rep.sig.key_id,
                        rep.sig.bytes,
                        rep.sig.archive_sha256,
                        rep.sig.hmac_sha256
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_sign", &e, *json),
        },
        PkgCmd::VerifySig {
            archive,
            sig,
            key_file,
            expected_key_id,
            expected_sha256,
            json,
        } => match do_verify_sig(
            archive,
            sig.as_deref(),
            key_file,
            expected_key_id.as_deref(),
            expected_sha256.as_deref(),
        ) {
            Ok(rep) => {
                if *json {
                    let payload = serde_json::json!({
                        "status": "ok",
                        "cmd": "pkg_verify_sig",
                        "verified": true,
                        "sig_path": rep.sig_path.display().to_string(),
                        "archive_name": rep.archive_name,
                        "key_id": rep.key_id,
                        "bytes": rep.bytes,
                        "archive_fnv64": rep.archive_fnv64,
                        "archive_sha256": rep.archive_sha256,
                    });
                    println!("{payload}");
                } else {
                    println!(
                        "Verified signature for {} (key_id={}, bytes={}, sha256={})",
                        rep.archive_name, rep.key_id, rep.bytes, rep.archive_sha256
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_err("pkg_verify_sig", &e, *json),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pkg_name_validation() {
        assert!(pkg_name_valid("phase-core"));
        assert!(pkg_name_valid("std_io2"));
        assert!(!pkg_name_valid(""));
        assert!(!pkg_name_valid("../evil"));
        assert!(!pkg_name_valid("Upper"));
        assert!(!pkg_name_valid("-bad"));
    }

    #[test]
    fn test_semver_parse() {
        let v = SemVer::parse("1.2.3").unwrap();
        assert_eq!((v.major, v.minor, v.patch), (1, 2, 3));
        assert!(SemVer::parse("1.2").is_err());
        assert!(SemVer::parse("1.2.3.4").is_err());
        assert!(SemVer::parse("bad.0.0").is_err());
    }

    #[test]
    fn test_semver_req_matching() {
        let v123 = SemVer::parse("1.2.3").unwrap();
        let v190 = SemVer::parse("1.9.0").unwrap();
        let v200 = SemVer::parse("2.0.0").unwrap();
        let v023 = SemVer::parse("0.2.3").unwrap();
        assert!(SemVerReq::parse("^0.2.3").unwrap().matches(&v023));
        let v029 = SemVer::parse("0.2.9").unwrap();
        let v030 = SemVer::parse("0.3.0").unwrap();
        let v003 = SemVer::parse("0.0.3").unwrap();
        let v004 = SemVer::parse("0.0.4").unwrap();

        assert!(SemVerReq::parse("*").unwrap().matches(&v200));
        assert!(SemVerReq::parse("=1.2.3").unwrap().matches(&v123));
        assert!(!SemVerReq::parse("=1.2.3").unwrap().matches(&v190));
        assert!(SemVerReq::parse("^1.2.3").unwrap().matches(&v190));
        assert!(!SemVerReq::parse("^1.2.3").unwrap().matches(&v200));
        assert!(SemVerReq::parse("^0.2.3").unwrap().matches(&v029));
        assert!(!SemVerReq::parse("^0.2.3").unwrap().matches(&v030));
        assert!(SemVerReq::parse("^0.0.3").unwrap().matches(&v003));
        assert!(!SemVerReq::parse("^0.0.3").unwrap().matches(&v004));
        assert!(SemVerReq::parse("~1.2.3").unwrap().matches(&SemVer::parse("1.2.9").unwrap()));
        assert!(!SemVerReq::parse("~1.2.3").unwrap().matches(&v190));
        assert!(SemVerReq::parse(">=1.2.3").unwrap().matches(&v200));
        assert!(SemVerReq::parse(">1.2.3").unwrap().matches(&v190));
        assert!(SemVerReq::parse("<=1.2.3").unwrap().matches(&v123));
        assert!(SemVerReq::parse("<1.2.3").unwrap().matches(&v029));
        assert!(SemVerReq::parse("").is_err());
        assert!(SemVerReq::parse("^bad").is_err());
    }

    #[test]
    fn test_deterministic_lockfile_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("Phase.toml"),
            "[package]\nname = \"demo-pkg\"\nversion = \"0.2.1\"\n",
        )
        .unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("main.ph"), "fn main() -> i64 { return 0 }\n").unwrap();
        let b1 = build_lockfile_bundle(tmp.path()).unwrap();
        let b2 = build_lockfile_bundle(tmp.path()).unwrap();
        assert_eq!(b1.name, "demo-pkg");
        assert_eq!(b1.ver.format(), "0.2.1");
        assert_eq!(b1.files.len(), 1);
        assert_eq!(b1.lock_hash, b2.lock_hash);
        assert_eq!(b1.text, b2.text);
        assert!(b1.text.contains("src/main.ph"));
    }

    #[test]
    fn test_dependencies_parsed_sorted() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("Phase.toml"),
            "[package]\nname = \"app\"\nversion = \"1.0.0\"\n\n[dependencies]\nzlib-ph = \"1.2.0\"\nalpha = \"0.1.0\"\n",
        )
        .unwrap();
        let b = build_lockfile_bundle(tmp.path()).unwrap();
        let keys: Vec<&String> = b.deps.keys().collect();
        assert_eq!(keys, vec!["alpha", "zlib-ph"]);
        assert!(b.text.find("alpha").unwrap() < b.text.find("zlib-ph").unwrap());
    }

    #[test]
    fn test_tests_dir_tamper_detected() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("Phase.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let tests = tmp.path().join("tests");
        fs::create_dir_all(&tests).unwrap();
        fs::write(tests.join("basic.ph"), "fn test_ok() -> i64 { return 0 }\n").unwrap();
        let b1 = build_lockfile_bundle(tmp.path()).unwrap();
        assert!(b1.files.contains_key("tests/basic.ph"));
        fs::write(tests.join("basic.ph"), "fn test_ok() -> i64 { return 1 }\n").unwrap();
        let b2 = build_lockfile_bundle(tmp.path()).unwrap();
        assert_ne!(b1.lock_hash, b2.lock_hash);
    }

    #[test]
    fn test_init_add_remove_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = tmp.path().join("my_lib");
        let b0 = do_init(&pkg_dir, Some("my-lib"), "0.3.0").unwrap();
        assert_eq!(b0.name, "my-lib");
        assert_eq!(b0.files.len(), 2);
        assert!(do_init(&pkg_dir, Some("my-lib"), "0.3.0").is_err());

        let b1 = do_add(&pkg_dir, "zeta-math", "^1.2.0").unwrap();
        let b2 = do_add(&pkg_dir, "alpha-core", ">=0.1.0").unwrap();
        assert_eq!(b2.deps.len(), 2);
        assert_ne!(b1.lock_hash, b2.lock_hash);
        assert!(do_add(&pkg_dir, "bad-dep", "not-a-ver").is_err());

        let manifest_raw = fs::read_to_string(pkg_dir.join("Phase.toml")).unwrap();
        assert!(manifest_raw.find("alpha-core").unwrap() < manifest_raw.find("zeta-math").unwrap());

        let b3 = do_remove(&pkg_dir, "alpha-core").unwrap();
        assert_eq!(b3.deps.len(), 1);
        assert!(do_remove(&pkg_dir, "missing-dep").is_err());
    }

    #[test]
    fn test_publish_and_search_immutable_registry() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = tmp.path().join("net-fast");
        let reg_dir = tmp.path().join("registry");
        do_init(&pkg_dir, Some("net-fast"), "1.0.0").unwrap();
        do_add(&pkg_dir, "phase-bytes", "^0.4.0").unwrap();

        let (published, dest) = do_publish(&pkg_dir, &reg_dir).unwrap();
        assert!(dest.join("Phase.toml").is_file());
        assert!(dest.join("phase.lock").is_file());
        assert!(dest.join("src/main.ph").is_file());
        assert!(dest.join("index.entry.json").is_file());

        // Reject duplicate immutable version
        assert!(do_publish(&pkg_dir, &reg_dir).is_err());

        // Search finds published package case-insensitively
        let hits = do_search(&reg_dir, "NET").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, published.name);
        assert_eq!(hits[0].version, "1.0.0");
        assert!(do_search(&reg_dir, "nonexistent").unwrap().is_empty());

        // Reject tampered source when publishing a new version
        fs::write(pkg_dir.join("src/main.ph"), "fn main() -> i64 { return 99; }\n").unwrap();
        assert!(do_publish(&pkg_dir, &reg_dir).is_err());
    }

    #[test]
    fn test_resolve_transitive_and_backtracking() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");

        // Publish c@1.0.0 and c@2.0.0
        for ver in ["1.0.0", "2.0.0"] {
            let d = tmp.path().join(format!("c-{ver}"));
            do_init(&d, Some("c"), ver).unwrap();
            do_publish(&d, &reg).unwrap();
        }
        // Publish a@1.0.0 (needs c ^1.0.0) and a@1.1.0 (needs c ^2.0.0)
        let a10 = tmp.path().join("a-1.0.0");
        do_init(&a10, Some("a"), "1.0.0").unwrap();
        do_add(&a10, "c", "^1.0.0").unwrap();
        do_publish(&a10, &reg).unwrap();

        let a11 = tmp.path().join("a-1.1.0");
        do_init(&a11, Some("a"), "1.1.0").unwrap();
        do_add(&a11, "c", "^2.0.0").unwrap();
        do_publish(&a11, &reg).unwrap();

        // Publish b@1.0.0 (needs c >=1.0.0, <2.0.0)
        let b10 = tmp.path().join("b-1.0.0");
        do_init(&b10, Some("b"), "1.0.0").unwrap();
        do_add(&b10, "c", ">=1.0.0, <2.0.0").unwrap();
        do_publish(&b10, &reg).unwrap();

        // App depends on a ^1.0.0 and b ^1.0.0 -> must backtrack a from 1.1.0 to 1.0.0 and pick c@1.0.0
        let app = tmp.path().join("app");
        do_init(&app, Some("app"), "0.1.0").unwrap();
        do_add(&app, "a", "^1.0.0").unwrap();
        do_add(&app, "b", "^1.0.0").unwrap();

        let (graph, _) = resolve_dependencies(&app, &reg).unwrap();
        assert_eq!(graph.packages.len(), 3);
        assert_eq!(graph.packages["a"].version.format(), "1.0.0");
        assert_eq!(graph.packages["b"].version.format(), "1.0.0");
        assert_eq!(graph.packages["c"].version.format(), "1.0.0");
    }

    #[test]
    fn test_resolve_conflict_and_cycle_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");

        let c1 = tmp.path().join("c-1.0.0");
        do_init(&c1, Some("c"), "1.0.0").unwrap();
        do_publish(&c1, &reg).unwrap();
        let c2 = tmp.path().join("c-2.0.0");
        do_init(&c2, Some("c"), "2.0.0").unwrap();
        do_publish(&c2, &reg).unwrap();

        let x = tmp.path().join("x-1.0.0");
        do_init(&x, Some("x"), "1.0.0").unwrap();
        do_add(&x, "c", "^1.0.0").unwrap();
        do_publish(&x, &reg).unwrap();

        let y = tmp.path().join("y-1.0.0");
        do_init(&y, Some("y"), "1.0.0").unwrap();
        do_add(&y, "c", "^2.0.0").unwrap();
        do_publish(&y, &reg).unwrap();

        let bad_app = tmp.path().join("bad_app");
        do_init(&bad_app, Some("bad-app"), "0.1.0").unwrap();
        do_add(&bad_app, "x", "^1.0.0").unwrap();
        do_add(&bad_app, "y", "^1.0.0").unwrap();
        let err = resolve_dependencies(&bad_app, &reg).unwrap_err();
        assert!(err.contains("c") && (err.contains("conflict") || err.contains("no version")));

        // Cycle: p -> q -> p
        let reg_cyc = tmp.path().join("reg_cyc");
        let p_dir = tmp.path().join("p-1.0.0");
        do_init(&p_dir, Some("p"), "1.0.0").unwrap();
        do_add(&p_dir, "q", "^1.0.0").unwrap();
        do_publish(&p_dir, &reg_cyc).unwrap();
        let q_dir = tmp.path().join("q-1.0.0");
        do_init(&q_dir, Some("q"), "1.0.0").unwrap();
        do_add(&q_dir, "p", "^1.0.0").unwrap();
        do_publish(&q_dir, &reg_cyc).unwrap();

        let cyc_app = tmp.path().join("cyc_app");
        do_init(&cyc_app, Some("cyc-app"), "0.1.0").unwrap();
        do_add(&cyc_app, "p", "^1.0.0").unwrap();
        let cyc_err = resolve_dependencies(&cyc_app, &reg_cyc).unwrap_err();
        assert!(cyc_err.contains("cycle"), "expected cycle error, got: {cyc_err}");
    }

    #[test]
    fn test_install_and_tree_verified_vendor_and_tamper_reject() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");

        let core = tmp.path().join("core");
        do_init(&core, Some("phase-core"), "1.2.0").unwrap();
        do_publish(&core, &reg).unwrap();

        let math = tmp.path().join("math");
        do_init(&math, Some("phase-math"), "0.5.0").unwrap();
        do_add(&math, "phase-core", "^1.0.0").unwrap();
        do_publish(&math, &reg).unwrap();

        let app = tmp.path().join("app");
        do_init(&app, Some("demo-app"), "0.1.0").unwrap();
        do_add(&app, "phase-math", "^0.5.0").unwrap();

        let (graph, vendor_dir, lock_path) = do_install(&app, &reg, None).unwrap();
        assert_eq!(graph.packages.len(), 2);
        assert!(lock_path.is_file());
        assert!(vendor_dir.join("phase-core-1.2.0/src/main.ph").is_file());
        assert!(vendor_dir.join("phase-math-0.5.0/src/main.ph").is_file());

        let (tree_graph, lines) = do_tree(&app, &reg).unwrap();
        assert_eq!(tree_graph.graph_hash, graph.graph_hash);
        assert!(lines.iter().any(|l| l.contains("phase-math v0.5.0")));
        assert!(lines.iter().any(|l| l.contains("phase-core v1.2.0")));

        // Deterministic lock text across repeated installs
        let lock1 = fs::read_to_string(&lock_path).unwrap();
        let _ = do_install(&app, &reg, None).unwrap();
        let lock2 = fs::read_to_string(&lock_path).unwrap();
        assert_eq!(lock1, lock2);

        // Tamper registry snapshot -> install must reject
        fs::write(
            reg.join("phase-core/1.2.0/src/main.ph"),
            "fn main() -> i64 { return 666; }\n",
        )
        .unwrap();
        let err = do_install(&app, &reg, None).unwrap_err();
        assert!(err.contains("tampered"), "expected tamper error, got: {err}");
    }

    #[test]
    fn test_audit_verifies_clean_and_detects_lock_and_vendor_tamper() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");

        let core = tmp.path().join("core");
        do_init(&core, Some("phase-core"), "1.0.0").unwrap();
        do_publish(&core, &reg).unwrap();

        let app = tmp.path().join("app");
        do_init(&app, Some("audit-app"), "0.1.0").unwrap();
        do_add(&app, "phase-core", "^1.0.0").unwrap();
        let (_, vendor_dir, lock_path) = do_install(&app, &reg, None).unwrap();

        let clean = do_audit(&app, None).unwrap();
        assert!(clean.issues.is_empty(), "unexpected issues: {:?}", clean.issues);
        assert_eq!(clean.packages_verified, 1);
        assert_eq!(clean.total_packages, 1);

        // Tamper vendored source file -> audit flags mismatch.
        let vendored_main = vendor_dir.join("phase-core-1.0.0/src/main.ph");
        let orig_main = fs::read_to_string(&vendored_main).unwrap();
        fs::write(&vendored_main, "fn main() -> i64 { return 99; }\n").unwrap();
        let tampered_vendor = do_audit(&app, None).unwrap();
        assert!(!tampered_vendor.issues.is_empty());
        assert!(tampered_vendor.issues.iter().any(|i| i.contains("tampered")));
        fs::write(&vendored_main, orig_main).unwrap();

        // Tamper phase.resolved.lock -> parse_resolved_lock rejects hash mismatch.
        let orig_lock = fs::read_to_string(&lock_path).unwrap();
        fs::write(&lock_path, orig_lock.replace("files = 2", "files = 9")).unwrap();
        let err = do_audit(&app, None).unwrap_err();
        assert!(err.contains("tampered"), "expected lock tamper error, got: {err}");
        fs::write(&lock_path, orig_lock).unwrap();

        // Manifest drift -> audit flags drift.
        do_add(&app, "phase-core", "^2.0.0").unwrap();
        let drifted = do_audit(&app, None).unwrap();
        assert!(drifted.issues.iter().any(|i| i.contains("drifted")));
    }

    #[test]
    fn test_outdated_reports_compatible_and_major_updates() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");

        let m1 = tmp.path().join("m1");
        do_init(&m1, Some("phase-math"), "1.0.0").unwrap();
        do_publish(&m1, &reg).unwrap();

        let app = tmp.path().join("app");
        do_init(&app, Some("out-app"), "0.1.0").unwrap();
        do_add(&app, "phase-math", "^1.0.0").unwrap();
        do_install(&app, &reg, None).unwrap();

        // Initially up to date.
        let o0 = do_outdated(&app, &reg).unwrap();
        assert_eq!(o0.len(), 1);
        assert_eq!(o0[0].status, "up_to_date");

        // Publish 1.2.0 (compatible) and 2.0.0 (major).
        let m12 = tmp.path().join("m12");
        do_init(&m12, Some("phase-math"), "1.2.0").unwrap();
        do_publish(&m12, &reg).unwrap();
        let m20 = tmp.path().join("m20");
        do_init(&m20, Some("phase-math"), "2.0.0").unwrap();
        do_publish(&m20, &reg).unwrap();

        let o1 = do_outdated(&app, &reg).unwrap();
        assert_eq!(o1[0].current, "1.0.0");
        assert_eq!(o1[0].latest_compatible, "1.2.0");
        assert_eq!(o1[0].latest_available, "2.0.0");
        assert_eq!(o1[0].status, "compatible_update");

        // After updating to 1.2.0, only major 2.0.0 remains.
        let _ = do_update(&app, &reg, None, false).unwrap();
        let o2 = do_outdated(&app, &reg).unwrap();
        assert_eq!(o2[0].current, "1.2.0");
        assert_eq!(o2[0].status, "major_update");
    }

    #[test]
    fn test_update_dry_run_and_apply_diff() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");

        let p1 = tmp.path().join("p1");
        do_init(&p1, Some("phase-io"), "1.0.0").unwrap();
        do_publish(&p1, &reg).unwrap();

        let app = tmp.path().join("app");
        do_init(&app, Some("upd-app"), "0.1.0").unwrap();
        do_add(&app, "phase-io", "^1.0.0").unwrap();
        let (_, vendor_dir, lock_path) = do_install(&app, &reg, None).unwrap();
        let lock_before = fs::read_to_string(&lock_path).unwrap();

        let p13 = tmp.path().join("p13");
        do_init(&p13, Some("phase-io"), "1.3.0").unwrap();
        do_publish(&p13, &reg).unwrap();

        // Dry run previews upgrade without touching lock or vendor.
        let dry = do_update(&app, &reg, None, true).unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.changes.len(), 1);
        assert_eq!(dry.changes[0].action, "upgraded");
        assert_eq!(dry.changes[0].from.as_deref(), Some("1.0.0"));
        assert_eq!(dry.changes[0].to.as_deref(), Some("1.3.0"));
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), lock_before);
        assert!(!vendor_dir.join("phase-io-1.3.0").exists());

        // Real update writes lock, vendors 1.3.0, and passes offline audit.
        let applied = do_update(&app, &reg, None, false).unwrap();
        assert!(!applied.dry_run);
        assert_eq!(applied.changes.len(), 1);
        assert!(vendor_dir.join("phase-io-1.3.0/src/main.ph").is_file());
        let audit = do_audit(&app, None).unwrap();
        assert!(audit.issues.is_empty(), "audit failed after update: {:?}", audit.issues);
    }

    #[test]
    fn test_yank_unyank_skips_in_resolver_and_preserves_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");
        let lib1 = tmp.path().join("lib1");
        let lib2 = tmp.path().join("lib2");
        let app = tmp.path().join("app");

        do_init(&lib1, Some("mathlib"), "1.0.0").unwrap();
        do_publish(&lib1, &reg).unwrap();
        do_init(&lib2, Some("mathlib"), "1.1.0").unwrap();
        do_publish(&lib2, &reg).unwrap();

        do_init(&app, Some("app"), "0.1.0").unwrap();
        do_add(&app, "mathlib", "^1.0.0").unwrap();

        // Initially resolves 1.1.0
        let (g0, _) = resolve_dependencies(&app, &reg).unwrap();
        assert_eq!(g0.packages.get("mathlib").unwrap().version.format(), "1.1.0");

        // Yank 1.1.0 -> resolver falls back to 1.0.0, snapshot remains on disk
        let yanked = do_set_yanked(&reg, "mathlib", "1.1.0", true).unwrap();
        assert!(yanked.yanked);
        assert!(reg.join("mathlib/1.1.0/phase.lock").is_file());
        let (g1, _) = resolve_dependencies(&app, &reg).unwrap();
        assert_eq!(g1.packages.get("mathlib").unwrap().version.format(), "1.0.0");

        // Unyank 1.1.0 -> resolver picks 1.1.0 again
        let unyanked = do_set_yanked(&reg, "mathlib", "1.1.0", false).unwrap();
        assert!(!unyanked.yanked);
        let (g2, _) = resolve_dependencies(&app, &reg).unwrap();
        assert_eq!(g2.packages.get("mathlib").unwrap().version.format(), "1.1.0");
    }

    #[test]
    fn test_info_reports_versions_deps_and_yanked_status() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");
        let base = tmp.path().join("base");
        let top1 = tmp.path().join("top1");
        let top2 = tmp.path().join("top2");

        do_init(&base, Some("core"), "1.0.0").unwrap();
        do_publish(&base, &reg).unwrap();
        do_init(&top1, Some("net"), "1.0.0").unwrap();
        do_add(&top1, "core", "^1.0.0").unwrap();
        do_publish(&top1, &reg).unwrap();
        do_init(&top2, Some("net"), "2.0.0").unwrap();
        do_add(&top2, "core", "^1.0.0").unwrap();
        do_publish(&top2, &reg).unwrap();
        do_set_yanked(&reg, "net", "2.0.0", true).unwrap();

        let all = do_info(&reg, "net", None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].version, "2.0.0");
        assert!(all[0].yanked);
        assert_eq!(all[0].deps.get("core").map(String::as_str), Some("^1.0.0"));
        assert_eq!(all[1].version, "1.0.0");
        assert!(!all[1].yanked);

        let one = do_info(&reg, "net", Some("1.0.0")).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].version, "1.0.0");
        assert!(do_info(&reg, "missing", None).is_err());
    }

    #[test]
    fn test_clean_dry_run_and_removes_unlisted_vendor_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");
        let lib = tmp.path().join("lib");
        let app = tmp.path().join("app");

        do_init(&lib, Some("util"), "1.0.0").unwrap();
        do_publish(&lib, &reg).unwrap();
        do_init(&app, Some("app"), "0.1.0").unwrap();
        do_add(&app, "util", "^1.0.0").unwrap();
        let (_, vendor_dir, _) = do_install(&app, &reg, None).unwrap();

        // Inject an orphaned vendor dir
        let stale = vendor_dir.join("stale-0.9.9");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("phase.lock"), "stale").unwrap();

        // Dry run previews removal without deleting
        let dry = do_clean(&app, None, true).unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.kept, vec!["util-1.0.0"]);
        assert_eq!(dry.removed, vec!["stale-0.9.9"]);
        assert!(stale.is_dir());

        // Real clean deletes stale dir and preserves util-1.0.0
        let real = do_clean(&app, None, false).unwrap();
        assert!(!real.dry_run);
        assert_eq!(real.removed, vec!["stale-0.9.9"]);
        assert!(!stale.exists());
        assert!(vendor_dir.join("util-1.0.0").is_dir());
    }

    #[test]
    fn test_why_explains_direct_and_transitive_chains() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");
        let core = tmp.path().join("core");
        let alpha = tmp.path().join("alpha");
        let beta = tmp.path().join("beta");
        let app = tmp.path().join("app");

        do_init(&core, Some("core"), "1.2.0").unwrap();
        do_publish(&core, &reg).unwrap();
        do_init(&alpha, Some("alpha"), "1.0.0").unwrap();
        do_add(&alpha, "core", "^1.0.0").unwrap();
        do_publish(&alpha, &reg).unwrap();
        do_init(&beta, Some("beta"), "1.0.0").unwrap();
        do_add(&beta, "core", "^1.0.0").unwrap();
        do_publish(&beta, &reg).unwrap();

        do_init(&app, Some("app"), "0.1.0").unwrap();
        do_add(&app, "alpha", "^1.0.0").unwrap();
        do_add(&app, "beta", "^1.0.0").unwrap();
        do_install(&app, &reg, None).unwrap();

        let trans = do_why(&app, "core").unwrap();
        assert!(!trans.direct);
        assert_eq!(trans.dep_version, "1.2.0");
        assert_eq!(trans.chains.len(), 2);
        assert_eq!(trans.chains[0][0], "app@0.1.0");
        assert!(trans.chains[0][1].starts_with("alpha@1.0.0"));
        assert!(trans.chains[0][2].starts_with("core@1.2.0"));
        assert!(trans.chains[1][1].starts_with("beta@1.0.0"));

        do_add(&app, "core", "=1.2.0").unwrap();
        do_install(&app, &reg, None).unwrap();
        let direct = do_why(&app, "core").unwrap();
        assert!(direct.direct);
        assert_eq!(direct.chains.len(), 3);
        assert_eq!(direct.chains[0].len(), 2);
        assert!(direct.chains[0][1].starts_with("core@1.2.0 (=1.2.0)"));

        assert!(do_why(&app, "nonexistent").is_err());
    }

    #[test]
    fn test_check_index_verifies_clean_and_flags_tamper_and_orphans() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("reg");
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");

        do_init(&a, Some("pkg-a"), "1.0.0").unwrap();
        do_publish(&a, &reg).unwrap();
        do_init(&b, Some("pkg-b"), "2.0.0").unwrap();
        do_publish(&b, &reg).unwrap();
        do_set_yanked(&reg, "pkg-b", "2.0.0", true).unwrap();

        let clean = do_check_index(&reg).unwrap();
        assert!(clean.ok, "issues: {:?}", clean.issues);
        assert_eq!(clean.entries_checked, 2);
        assert_eq!(clean.entries_ok, 2);
        assert_eq!(clean.yanked_count, 1);
        assert!(clean.orphaned_dirs.is_empty());

        // Tamper snapshot phase.lock and flip index.entry.json yanked flag, plus orphan dir
        let snap_a_lock = reg.join("pkg-a").join("1.0.0").join("phase.lock");
        fs::write(&snap_a_lock, "tampered").unwrap();

        let entry_b_path = reg
            .join("pkg-b")
            .join("2.0.0")
            .join("index.entry.json");
        let mut entry_b: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&entry_b_path).unwrap()).unwrap();
        entry_b["yanked"] = serde_json::Value::Bool(false);
        fs::write(&entry_b_path, serde_json::to_string_pretty(&entry_b).unwrap()).unwrap();

        let orphan = reg.join("ghost").join("0.0.1");
        fs::create_dir_all(&orphan).unwrap();

        let bad = do_check_index(&reg).unwrap();
        assert!(!bad.ok);
        assert_eq!(bad.entries_checked, 2);
        assert_eq!(bad.entries_ok, 0);
        assert_eq!(bad.orphaned_dirs, vec!["ghost/0.0.1"]);
        assert!(bad.issues.iter().any(|s| s.contains("phase.lock")));
        assert!(bad.issues.iter().any(|s| s.contains("index.entry.json drift")));
        assert!(bad.issues.iter().any(|s| s.contains("orphaned unindexed")));
    }

    #[test]
    fn test_check_index_missing_index_json_reports_issue() {
        let tmp = tempfile::tempdir().unwrap();
        let rep = do_check_index(tmp.path()).unwrap();
        assert!(!rep.ok);
        assert_eq!(rep.entries_checked, 0);
        assert!(rep.issues[0].contains("missing registry index file"));
    }

    #[test]
    fn test_pack_and_unpack_roundtrip_deterministic() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("demo");
        do_init(&proj, Some("demo-pkg"), "1.2.3").unwrap();

        let dry_out = tmp.path().join("dry.phpkg.tar");
        let dry = do_pack(&proj, Some(&dry_out), true).unwrap();
        assert!(dry.dry_run);
        assert!(!dry_out.exists());
        assert!(dry.files.contains(&"Phase.toml".to_string()));
        assert!(dry.files.contains(&"phase.lock".to_string()));
        assert!(dry.files.contains(&"src/main.ph".to_string()));

        let out_a = tmp.path().join("a.phpkg.tar");
        let out_b = tmp.path().join("b.phpkg.tar");
        let rep_a = do_pack(&proj, Some(&out_a), false).unwrap();
        let rep_b = do_pack(&proj, Some(&out_b), false).unwrap();
        assert_eq!(rep_a.archive_fnv64, rep_b.archive_fnv64);
        assert_eq!(rep_a.archive_fnv64, dry.archive_fnv64);
        assert_eq!(fs::read(&out_a).unwrap(), fs::read(&out_b).unwrap());

        let dest = tmp.path().join("extracted");
        let unp = do_unpack(&out_a, &dest, Some(&rep_a.archive_fnv64)).unwrap();
        assert_eq!(unp.name, "demo-pkg");
        assert_eq!(unp.version, "1.2.3");
        assert_eq!(unp.lock_fnv64, rep_a.lock_fnv64);
        assert_eq!(unp.archive_fnv64, rep_a.archive_fnv64);
        assert_eq!(
            fs::read_to_string(dest.join("src/main.ph")).unwrap(),
            fs::read_to_string(proj.join("src/main.ph")).unwrap()
        );
    }

    #[test]
    fn test_unpack_rejects_bad_checksum_and_tampered_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        do_init(&proj, Some("guard-pkg"), "0.1.0").unwrap();
        let out = tmp.path().join("guard.phpkg.tar");
        do_pack(&proj, Some(&out), false).unwrap();

        let dest_bad_chk = tmp.path().join("bad_chk");
        let err = do_unpack(&out, &dest_bad_chk, Some("0000000000000000")).unwrap_err();
        assert!(err.contains("checksum mismatch"));
        assert!(!dest_bad_chk.exists());

        // Craft archive with valid ustar headers but tampered phase.lock content.
        let mut tar = Vec::new();
        let manifest = fs::read(proj.join("Phase.toml")).unwrap();
        let bad_lock = b"lock_version = 1\nlock_fnv64 = \"deadbeefdeadbeef\"\n".to_vec();
        write_ustar_header(&mut tar, "Phase.toml", manifest.len()).unwrap();
        tar.extend_from_slice(&manifest);
        let rem1 = manifest.len() % 512;
        if rem1 != 0 {
            tar.resize(tar.len() + (512 - rem1), 0u8);
        }
        write_ustar_header(&mut tar, "phase.lock", bad_lock.len()).unwrap();
        tar.extend_from_slice(&bad_lock);
        let rem2 = bad_lock.len() % 512;
        if rem2 != 0 {
            tar.resize(tar.len() + (512 - rem2), 0u8);
        }
        tar.resize(tar.len() + 1024, 0u8);
        let bad_tar = tmp.path().join("tampered_lock.phpkg.tar");
        fs::write(&bad_tar, &tar).unwrap();

        let dest_tamper = tmp.path().join("tampered_out");
        let err2 = do_unpack(&bad_tar, &dest_tamper, None).unwrap_err();
        assert!(err2.contains("phase.lock verification failed"));
        assert!(!dest_tamper.exists());
    }

    #[test]
    fn test_unpack_rejects_path_traversal_and_symlinks() {
        let make_raw = |name: &str, typeflag: u8| -> Vec<u8> {
            let mut tar = vec![0u8; 512 + 1024];
            tar[0..name.len()].copy_from_slice(name.as_bytes());
            tar[100..108].copy_from_slice(b"0000644\0");
            tar[108..116].copy_from_slice(b"0000000\0");
            tar[116..124].copy_from_slice(b"0000000\0");
            tar[124..136].copy_from_slice(b"00000000000\0");
            tar[136..148].copy_from_slice(b"00000000000\0");
            tar[148..156].copy_from_slice(b"        ");
            tar[156] = typeflag;
            tar[257..263].copy_from_slice(b"ustar\0");
            tar[263..265].copy_from_slice(b"00");
            let sum: u32 = tar[0..512].iter().map(|&b| b as u32).sum();
            tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            tar
        };

        assert!(parse_ustar_archive(&make_raw("../escape.ph", b'0'))
            .unwrap_err()
            .contains("traversal guard"));
        assert!(parse_ustar_archive(&make_raw("/etc/passwd", b'0'))
            .unwrap_err()
            .contains("relative POSIX"));
        assert!(parse_ustar_archive(&make_raw("link.ph", b'2'))
            .unwrap_err()
            .contains("non-regular ustar entry"));
    }

    #[test]
    fn test_sha256_and_hmac_sha256_standard_vectors() {
        // FIPS 180-4 SHA-256 test vectors
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // RFC 4231 HMAC-SHA256 Test Case 1 & 2
        let key1 = [0x0bu8; 20];
        assert_eq!(
            bytes_to_hex(&hmac_sha256(&key1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            bytes_to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn test_sign_and_verify_sig_roundtrip_and_tamper_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("pkg_sig_demo");
        do_init(&proj, Some("sig-demo"), "0.1.0").unwrap();
        let packed = do_pack(&proj, None, false).unwrap();

        let key_path = tmp.path().join("release.key");
        fs::write(&key_path, "phase-secret-key-2026
").unwrap();
        let wrong_key = tmp.path().join("wrong.key");
        fs::write(&wrong_key, "wrong-secret-key
").unwrap();
        let empty_key = tmp.path().join("empty.key");
        fs::write(&empty_key, "
").unwrap();

        let signed = do_sign(&packed.archive_path, &key_path, "rel-2026", None).unwrap();
        assert_eq!(signed.sig.algorithm, "hmac-sha256");
        assert_eq!(signed.sig.key_id, "rel-2026");
        assert_eq!(signed.sig.archive_fnv64, packed.archive_fnv64);
        assert!(signed.sig_path.exists());

        // Valid verification
        let verified = do_verify_sig(
            &packed.archive_path,
            Some(&signed.sig_path),
            &key_path,
            Some("rel-2026"),
            Some(&signed.sig.archive_sha256),
        )
        .unwrap();
        assert_eq!(verified.archive_sha256, signed.sig.archive_sha256);

        // Wrong key rejected
        assert!(do_verify_sig(&packed.archive_path, None, &wrong_key, None, None)
            .unwrap_err()
            .contains("HMAC-SHA256 mismatch"));
        // Wrong expected key_id rejected
        assert!(do_verify_sig(&packed.archive_path, None, &key_path, Some("other"), None)
            .unwrap_err()
            .contains("key_id mismatch"));
        // Wrong expected sha256 rejected
        assert!(do_verify_sig(&packed.archive_path, None, &key_path, None, Some("0000"))
            .unwrap_err()
            .contains("sha256 mismatch"));
        // Empty key rejected
        assert!(do_sign(&packed.archive_path, &empty_key, "k", None)
            .unwrap_err()
            .contains("is empty"));

        // Tampered archive byte rejected
        let mut tampered = fs::read(&packed.archive_path).unwrap();
        tampered[0] ^= 0x01;
        let tampered_path = tmp.path().join("tampered.phpkg.tar");
        fs::write(&tampered_path, &tampered).unwrap();
        assert!(do_verify_sig(&tampered_path, Some(&signed.sig_path), &key_path, None, None)
            .unwrap_err()
            .contains("mismatch"));
    }
}
