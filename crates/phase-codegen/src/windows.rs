//! Building programs for Windows, on Windows or from a Mac or Linux.
//!
//! Phase programs ask the system for things by their Linux names. `std/core/win_abi.ph` answers
//! those calls in Phase, so every module of a program has its calls to `open` sent to
//! `phase_win_open`, and so on. The C compiler is clang with the MinGW libraries (LLVM-MinGW on
//! Windows), and the finished program needs nothing that Windows doesn't bring.

use super::*;
use std::collections::HashSet;

const PREFIX: &str = "phase_win_";

/// Room for a typed line that was only partly read, see `read_typed` in `win_abi.ph`.
const TYPED_ROOM: &str = "@phase_win_typed_room = internal global [16384 x i8] zeroinitializer, align 16\n\
define internal ptr @phase_win_typed() {\n  ret ptr @phase_win_typed_room\n}\n";

/// The four memory calls of C. The linker sends them from every linked C file and ready-made library
/// to the answers in `win_abi.ph`, which also know memory that is lined up to more than 16 bytes.
const C_MEMORY: [(&str, &str); 4] =
    [("malloc", "ptr (i64)"), ("calloc", "ptr (i64, i64)"), ("realloc", "ptr (ptr, i64)"), ("free", "void (ptr)")];

/// What `runtime/phase_rt.c` and its neighbours expect of a C library and MinGW doesn't have. Memory
/// goes to the same six answers in `win_abi.ph` that Phase code gets, so either side can free it.
const C_NAMES: &str = "#include <malloc.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n\
long long phase_win_sysconf(int);\n\
#define _SC_NPROCESSORS_ONLN 84\n#define sysconf(name) ((long)phase_win_sysconf(name))\n\
void *phase_win_malloc(size_t);\nvoid *phase_win_calloc(size_t, size_t);\nvoid *phase_win_realloc(void *, size_t);\n\
void *phase_win_aligned_alloc(size_t, size_t);\nint phase_win_posix_memalign(void *, size_t, size_t);\nvoid phase_win_free(void *);\n\
#define malloc phase_win_malloc\n#define calloc phase_win_calloc\n#define realloc phase_win_realloc\n\
#define aligned_alloc phase_win_aligned_alloc\n#define posix_memalign phase_win_posix_memalign\n#define free phase_win_free\n\
#define ftrylockfile(f) ((void)(f), 0)\n#define funlockfile(f) ((void)(f))\n";

/// Stands in for `sys/mman.h` and for the few file calls of `phase_llm_kv_mtp.c`, the part that
/// keeps files mapped into memory. `phase_win_fstat` fills in what Linux on Intel does: 144 bytes,
/// the kind of file in the seventh number of 4 bytes and the size in the seventh of 8.
const C_MAPS: &str = "#pragma once\n#include <fcntl.h>\n#include <sys/stat.h>\n#include <unistd.h>\n\
int phase_win_open(const char *, int);\nint phase_win_close(int);\nint phase_win_fstat(int, void *);\n\
void *phase_win_mmap(void *, size_t, int, int, int, long long);\nint phase_win_munmap(void *, size_t);\n\
static inline int phase_win_facts(int fd, struct stat *st) {\n\
  long long all[18];\n  if (phase_win_fstat(fd, all) != 0) return -1;\n\
  st->st_mode = (unsigned short)((unsigned *)all)[6];\n  st->st_size = all[6];\n  return 0;\n}\n\
#define PROT_READ 1\n#define PROT_WRITE 2\n#define MAP_SHARED 1\n#define MAP_PRIVATE 2\n#define MAP_FAILED ((void *)-1)\n\
#define mmap phase_win_mmap\n#define munmap phase_win_munmap\n#define open phase_win_open\n\
#define close phase_win_close\n#define fstat phase_win_facts\n";

/// Said when there's no clang, instead of the system's "file not found".
#[cfg(windows)]
pub(crate) const NO_CLANG: &str = "Phase needs clang to finish a program, and there is none on this computer.\n\
  Put it there:  winget install MartinStorsjo.LLVM-MinGW.UCRT\n\
  Then open a new PowerShell window and try again.";

pub(crate) fn is_windows(target: Target) -> bool {
    matches!(target, Target::WindowsX86_64 | Target::WindowsArm64)
}

/// Whether this makes a whole program and not only an object file. Away from Windows the name has
/// to end in `.exe`, because `--target windows` alone has always meant an object there.
pub(crate) fn makes_program(opts: &CompileOptions, out: &Path) -> bool {
    is_windows(opts.target)
        && !opts.emit_obj
        && (opts.target == Target::host()
            || out.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")))
}

/// The file a program for `target` really ends up in: Windows only runs what ends in `.exe`.
pub fn program_path(target: Target, out: &Path) -> PathBuf {
    if target == Target::host() && is_windows(target) && out.extension().is_none() {
        out.with_extension("exe")
    } else {
        out.to_path_buf()
    }
}

/// The first run of letters, digits and `_` after each `@`.
fn name_at(rest: &str) -> &str {
    let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(rest.len());
    &rest[..end]
}

fn names_after<'a>(ir: &'a str, keyword: &str) -> HashSet<&'a str> {
    ir.lines()
        .filter(|l| l.starts_with(keyword))
        .filter_map(|l| l.split_once('@').map(|(_, rest)| name_at(rest)))
        .collect()
}

/// Windows writes `-nan(ind)` for what isn't a number. MinGW brings a `snprintf` that writes `nan`,
/// as a Mac does.
const EXACT_NUMBERS: (&str, &str) = ("snprintf", "__mingw_");

/// Sends every call to `open` that this module doesn't answer itself to `phase_win_open`, and the
/// same for each other name in `answered`.
fn send_to_windows(ir: &str, answered: &HashSet<&str>) -> String {
    let own = names_after(ir, "define ");
    let away: HashSet<&str> = names_after(ir, "declare ")
        .into_iter()
        .filter(|n| (answered.contains(n) || *n == EXACT_NUMBERS.0) && !own.contains(n))
        .collect();
    let mut out = String::with_capacity(ir.len() + 1024);
    let mut rest = ir;
    while let Some(at) = rest.find('@') {
        out.push_str(&rest[..=at]);
        rest = &rest[at + 1..];
        let name = name_at(rest);
        let whole = !rest[name.len()..].starts_with(['.', '$']);
        // A text in the program is written `c"mail @open"`. A quote inside one is written `\22`, so an
        // odd number of quotes since the line began means this `@` is part of a text.
        let in_text = || out[out.rfind('\n').unwrap_or(0)..].bytes().filter(|b| *b == b'"').count() % 2 == 1;
        if whole && away.contains(name) && !in_text() {
            out.push_str(if name == EXACT_NUMBERS.0 { EXACT_NUMBERS.1 } else { PREFIX });
        }
    }
    out.push_str(rest);
    out
}

/// Turns the linker's list of missing names into something a person can use.
fn explain(stderr: &str) -> CodegenError {
    let mut missing: Vec<&str> = stderr
        .lines()
        .filter_map(|l| l.split_once("undefined symbol: ").map(|(_, n)| n.trim()))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    if missing.contains(&"WinMain") {
        return CodegenError::Plain("this file has no `main`, so there is no program in it to build".to_string());
    }
    if missing.is_empty() {
        return CodegenError::ClangFailed(stderr.trim().to_string());
    }
    CodegenError::Plain(format!("this program uses something Phase can't do on Windows yet: {}", missing.join(", ")))
}

pub(crate) fn build_program(
    ll_ir: &str,
    opts: &CompileOptions,
    out_path: &Path,
    dylib: bool,
    cache: Option<&dyn BuildCache>,
    keep_program: bool,
) -> Result<(), CodegenError> {
    let uses = |prefix: &str| ir_references_symbol(ll_ir, prefix);
    for (prefix, what) in [
        ("@phase_metal_", "the GPU"),
        ("@phase_gpu_", "the GPU"),
        ("@phase_gfx_", "the GPU"),
        ("@phase_hotreload_", "swapping code while it runs"),
    ] {
        if uses(prefix) {
            return Err(CodegenError::Plain(format!("Phase can't do {what} on Windows yet")));
        }
    }

    let tmp = tempfile::tempdir()?;
    let find = |file: &str| {
        locate_core_ph(opts.runtime_c_path.as_deref(), file)
            .ok_or_else(|| CodegenError::RuntimeNotFound(format!("std/core/{file}")))
    };
    let mut win_ir = runtime_part_ir(&find("win_abi.ph")?, TYPED_ROOM, false, false, opts)?;
    if !opts.extra_c_sources.is_empty() {
        for (name, kind) in C_MEMORY {
            win_ir += &format!("@__wrap_{name} = alias {kind}, ptr @{PREFIX}{name}\n");
        }
    }
    let answered: HashSet<&str> =
        names_after(&win_ir, "define ").into_iter().filter_map(|n| n.strip_prefix(PREFIX)).collect();
    // A library has no input of its own to read ahead.
    let ahead = !dylib && may_read_stdin_ahead(ll_ir);
    let rt_ir = send_to_windows(&runtime_part_ir(&find("rt_abi.ph")?, "", false, ahead, opts)?, &answered);

    let triple = if opts.target == Target::WindowsArm64 { "aarch64-w64-windows-gnu" } else { "x86_64-w64-windows-gnu" };
    // Level 0 would keep calls that nothing reaches, some of them to things only a Mac has.
    let level = if opts.opt_level == OPT_SMALL { "-Oz".to_string() } else { format!("-O{}", opts.opt_level.clamp(1, 3)) };
    let clang = || {
        let mut cmd = Command::new("clang");
        cmd.arg(format!("--target={triple}")).args(EXACT_C_MATH).arg(&level);
        if opts.target == Target::host() && opts.opt_level >= 2 && opts.opt_level != OPT_SMALL {
            cmd.arg(if cfg!(target_arch = "aarch64") { "-mcpu=native" } else { "-march=native" });
        }
        cmd.args(["-ffunction-sections", "-fdata-sections", "-Wno-override-module"]);
        cmd
    };

    let mut link = clang();
    link.args(["-static", "-fuse-ld=lld", "-Wl,--gc-sections", "-s"]);
    // As much room for nested calls as Linux and a Mac give. Windows gives an eighth of it.
    link.arg(if dylib { "-shared" } else { "-Wl,--stack,8388608" });
    let rt_names = names_after(&rt_ir, "define ");
    let mut parts = Vec::new();
    for (file, ir) in [("win_abi", &win_ir), ("rt_abi", &rt_ir)] {
        let (ll_path, out_obj) = (tmp.path().join(format!("{file}.ll")), tmp.path().join(format!("{file}.o")));
        let mut cmd = clang();
        cmd.args(["-c", "-x", "ir"]).arg(&ll_path).arg("-o").arg(&out_obj);
        link.arg(&out_obj);
        parts.push(PhaseRuntimePart { ir: ir.clone(), cmd, ll_path, out_obj, sanitize: false });
    }

    let needs_c = names_used(ll_ir).iter().any(|n| n.starts_with("phase_") && !rt_names.contains(n));
    if needs_c {
        let rt_c = locate_runtime_c(opts.runtime_c_path.as_deref())?;
        let names = tmp.path().join("windows_names.h");
        // The runtime in Phase goes first: the C copies of the same functions step aside.
        let aside: String = rt_names
            .iter()
            .filter(|n| n.starts_with("phase_"))
            .map(|n| format!("#define {n} phase_c_{n}\n"))
            .collect();
        fs::write(&names, format!("{C_NAMES}{aside}"))?;
        fs::create_dir_all(tmp.path().join("sys"))?;
        fs::write(tmp.path().join("sys/mman.h"), C_MAPS)?;
        let mut files = vec![rt_c.clone()];
        for (prefixes, file) in [
            (&["@phase_tensor_", "@phase_mps_", "@phase_mpo_", "@phase_plan_contraction"][..], "phase_tensor_rt.c"),
            (&["@phase_sme2_", "@phase_tensor_"], "phase_sme2.c"),
            (&["@phase_qreg_", "@phase_sv_", "@phase_wv_", "@phase_clifford_"], "phase_quantum_rt.c"),
            (&["@phase_mmap_"], "phase_llm_kv_mtp.c"),
            (&["@phase_bitnet_cpu_"], "phase_bitnet.c"),
            (&["@phase_sb_cpu_"], "phase_sb.c"),
            (&["@phase_qtt_cpu_"], "phase_qtt.c"),
        ] {
            if prefixes.iter().any(|p| uses(p)) {
                files.push(locate_runtime_sibling(&rt_c, file)?);
            }
        }
        for (i, src) in files.iter().enumerate() {
            let obj = tmp.path().join(format!("c{i}.o"));
            let mut cmd = clang();
            cmd.args(["-w", "-D_FILE_OFFSET_BITS=64", "-include"]).arg(&names).arg("-I").arg(tmp.path());
            if let Some(dir) = rt_c.parent() {
                cmd.arg("-I").arg(dir);
            }
            run(cmd.arg("-c").arg(src).arg("-o").arg(&obj))?;
            link.arg(obj);
        }
    }
    if !opts.extra_c_sources.is_empty() {
        link.args(C_MEMORY.map(|(name, _)| format!("-Wl,--wrap={name}")));
    }
    for extra in &opts.extra_c_sources {
        link.arg(extra);
    }

    let program = tmp.path().join("program.ll");
    link.args(["-x", "ir"]).arg(&program).args(["-x", "none", "-lwinpthread"]);
    link.arg("-o").arg(out_path);

    // A program that is only run and thrown away is kept, so running it again doesn't build it.
    let part_objs: Vec<PathBuf> = parts.iter().map(|p| p.out_obj.clone()).collect();
    let covered: Vec<&Path> = part_objs.iter().chain([&program]).map(PathBuf::as_path).collect();
    let cache_it = keep_program && !needs_c && opts.extra_c_sources.is_empty();
    let mut kept = None;
    if let Some(cache) = cache.filter(|_| cache_it) {
        if let Some(wanted) = program_key(ll_ir, &parts, &link, tmp.path(), out_path, &covered)? {
            if cache.restore(&wanted, out_path) {
                return Ok(());
            }
            kept = Some((cache, wanted));
        }
    }

    let ir = send_to_windows(ll_ir, &answered);
    fs::write(&program, clang_compat::sanitize_ir_for_clang(&ir, clang_compat::clang_supports_gep_nuw()).as_ref())?;
    for part in &mut parts {
        part.build(cache)?;
    }
    run(&mut link)?;
    if let Some((cache, wanted)) = &kept {
        if build_cache::still_holds(wanted, &link, tmp.path(), out_path, &covered) {
            cache.store(wanted, out_path);
        }
    }
    Ok(())
}

/// C names that MinGW's own libraries have on every Windows.
const FROM_MINGW: &[&str] = &[
    "abort", "abs", "atexit", "exit", "memcmp", "memcpy", "memmove", "memset", "snprintf", "strerror", "strftime", "strlen", "strtol",
    "toupper", "acos", "asin", "atan", "atan2", "cbrt", "ceil", "cos", "cosh", "exp", "exp2", "expf", "floor", "fmod",
    "hypot", "ldexp", "ldexpf", "log", "log10", "log1p", "log2", "pow", "round", "sin", "sinh", "sqrt", "sqrtf", "tan",
    "tanh", "trunc", "pthread_atfork", "pthread_create", "pthread_detach", "pthread_join", "pthread_mutex_lock",
    "pthread_mutex_trylock", "pthread_mutex_unlock", "sem_init", "sem_post", "sem_trywait", "sem_wait",
];

/// Every name that `std/core/win_abi.ph` answers for. It needs no Windows and no MinGW, so a test on
/// a Mac or Linux can tell when a change asks the system for something that Windows has no answer to.
pub struct WindowsAnswers {
    names: HashSet<String>,
    core: PathBuf,
    opts: CompileOptions,
}

impl WindowsAnswers {
    pub fn read(core: &Path) -> Result<Self, CodegenError> {
        let opts = CompileOptions { target: Target::WindowsX86_64, ..CompileOptions::default() };
        let ir = runtime_part_ir(&core.join("win_abi.ph"), TYPED_ROOM, false, false, &opts)?;
        let names = names_after(&ir, "define ").into_iter().filter_map(|n| n.strip_prefix(PREFIX)).map(str::to_string);
        Ok(Self { names: names.collect(), core: core.to_path_buf(), opts })
    }

    /// What a part of the library, such as `rt_abi.ph`, asks for in vain on Windows.
    pub fn missing_for(&self, core_file: &str) -> Result<Vec<String>, CodegenError> {
        Ok(self.missing_in(&runtime_part_ir(&self.core.join(core_file), "", false, false, &self.opts)?))
    }

    /// The same for a whole program. Phase's own runtime (`phase_...`) isn't the system.
    pub fn missing_in(&self, ir: &str) -> Vec<String> {
        let mut missing: Vec<String> = names_after(ir, "declare ")
            .into_iter()
            .filter(|n| !n.is_empty() && *n != "llvm" && !n.starts_with("phase_"))
            .filter(|n| !self.names.contains(*n) && !FROM_MINGW.contains(n))
            .filter(|n| calls(ir, n))
            .map(str::to_string)
            .collect();
        missing.sort_unstable();
        missing
    }
}

fn calls(ir: &str, name: &str) -> bool {
    let wanted = format!("@{name}");
    ir.lines()
        .filter(|l| !l.starts_with("declare ") && !l.starts_with(';') && !l.starts_with('@'))
        .any(|l| l.match_indices(&wanted).any(|(at, _)| name_at(&l[at + 1..]) == name))
}

fn names_used(ir: &str) -> HashSet<&str> {
    ir.lines()
        .filter(|l| !l.starts_with("declare ") && !l.starts_with(';'))
        .flat_map(|l| l.split('@').skip(1).map(name_at))
        .collect::<HashSet<_>>()
        .difference(&names_after(ir, "define "))
        .copied()
        .collect()
}

fn run(cmd: &mut Command) -> Result<(), CodegenError> {
    let output = cmd.output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(explain(&String::from_utf8_lossy(&output.stderr)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_calls_that_leave_the_program_go_to_windows() {
        let ir = "@s = constant [9 x i8] c\"me@open()\"\ndeclare i32 @open(ptr, i32)\ndeclare i64 @read(i32, ptr, i64)\n\
define i64 @read(i64 %x) {\n  %a = call i32 @open(ptr %p, i32 0)\n  %b = call i64 @read(i64 1)\n  %c = call i32 @open_it()\n}\n";
        let got = send_to_windows(ir, &HashSet::from(["open", "read"]));
        assert!(got.contains("declare i32 @phase_win_open(ptr"), "{got}");
        assert!(got.contains("call i32 @phase_win_open(ptr %p"), "{got}");
        let said = send_to_windows("@s = constant [9 x i8] c\"me @open()\"\ndeclare i32 @open(ptr, i32)\n", &HashSet::from(["open"]));
        assert!(said.contains("me @open()") && said.contains("i32 @phase_win_open("), "{said}");
        assert!(got.contains("me@open()") && got.contains("@open_it()") && got.contains("call i64 @read(i64 1)"), "{got}");
    }

    #[test]
    fn missing_names_are_said_plainly() {
        let said = explain("ld.lld: error: undefined symbol: fork\n>>> referenced by x.o\nld.lld: error: undefined symbol: fork\n");
        assert_eq!(said.to_string(), "this program uses something Phase can't do on Windows yet: fork");
        assert!(explain("ld.lld: error: undefined symbol: WinMain\n").to_string().contains("no `main`"));
        assert_eq!(explain("  other trouble\n").to_string(), "clang invocation failed: other trouble");
    }
}
