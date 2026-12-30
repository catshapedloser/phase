// phase_patch.ph - Pure safe Phase unified-diff patch applier & checker.
// Drop-in everyday replacement for /usr/bin/patch on unified diffs (single-file,
// multi-file, git diff, diff -u, diff -U0, phase-diff -u) plus preserved
// surgical in-memory patching library API and built-in runtime self-tests.
//
// Features:
//   - Standard unified-diff CLI:
//       phase-patch [OPTIONS] [ORIGFILE [PATCHFILE]]
//   - Options:
//       -p <N> / --strip=<N>      strip N leading path components
//       -i <file> / --input=...   read patch from file ('-' for stdin)
//       -o <file> / --output=...  write patched output to file ('-' for stdout)
//       -d <dir> / --directory=.. chdir to dir before applying to target files
//       -R / --reverse            apply patch in reverse (including EOF newline transitions)
//       -C / --check / --dry-run  validate patch without modifying any files
//       -r <file> / --reject-file write failed hunk(s) to reject file ('-' disables)
//       --max-churn <N>           fail closed if total added + deleted lines > N
//       -s / --silent / --quiet   suppress normal progress output
//       -u / --unified            unified diff mode (default)
//       -E / --remove-empty-files remove target file if patch makes it empty
//       -N / --forward            apply forward (default)
//       --no-color                plain ASCII output (always 0 ANSI ESC bytes)
//       --self-test               run all 24 built-in unit self-tests
//       -h / --help               show usage and exit 0
//       -v / -V / --version       show version and exit 0
//   - Atomic two-phase multi-file validation: validates ALL files in memory with
//     O(largest_file) region RSS before modifying ANY target file on disk.
//   - Strict security & fail-closed guarantees (rc != 0, stdout = 0 B,
//     clear plain-ASCII stderr): rejects '..' path traversal, leading '/'
//     absolute paths, NUL/control chars, symlink parent traversal (lstat walk),
//     symlink target escapes (lstat + O_NOFOLLOW), binary patches, malformed
//     headers/counts/prefixes, context mismatches, out-of-bounds hunks, churn
//     budget overflow, unknown flags, and missing files.
//   - Zero unsafe, zero system()/popen(), zero unproven phasec verify contracts,
//     libSystem.B.dylib only, NO_COLOR=1 clean, pure ASCII LF.
//
// Status codes in PatchStats.status:
//   0 = OK (all hunks matched byte-for-byte and stayed within max_churn)
//   1 = malformed @@ hunk header
//   2 = context or deletion line mismatch against source buffer
//   3 = hunk start/range out of bounds in source buffer
//   4 = churn budget exceeded (added + deleted > max_churn)
//   5 = output buffer overflow
//   6 = malformed hunk body line prefix
//   7 = hunk body line counts do not match header old_len/new_len

use std::fs::{
  name_means_the_same_here,
  open_rw,
  open_flag_rdonly,
  open_flag_wronly,
  open_flag_trunc,
  creat_file,
  read_fd_range,
  write_fd_range,
  close_fd,
  lstat_full_fields,
  mkdir_path,
  fchmod_fd,
  unlink_path,
  chdir_path,
  write_u64_le_bytes
};

// ============================================================================
// Constants (Darwin ARM64 POSIX ABI & Safety Limits)
// ============================================================================

const PATH_MAX_LEN: usize = 4096usize
const STAT_BUF_SIZE: usize = 144usize
const MAX_PATCH_BYTES: usize = 67108864usize
const MAX_FILE_BYTES: usize = 67108864usize
const STDIN_BUF_CAP: usize = 16777216usize
const MAX_FILES: usize = 1024usize
const MAX_LINE_NUM: usize = 1000000000usize
const MAX_CHURN_UNLIMITED: i64 = 9000000000000000000i64

// Darwin ARM64 fcntl flags
const O_RDONLY: i32 = 0i32
const O_WRONLY: i32 = 1i32
const O_NOFOLLOW: i32 = 256i32
const O_TRUNC: i32 = 1024i32

// Darwin struct stat mode masks
const S_IFMT: u32 = 61440u32
const S_IFDIR: u32 = 16384u32
const S_IFREG: u32 = 32768u32
const S_IFLNK: u32 = 40960u32

// ============================================================================
// Public Library Types
// ============================================================================

copy struct PatchStats {
  status: i64,
  hunks: i64,
  added: i64,
  deleted: i64,
  out_len: usize,
}

copy struct DiffStats {
  status: i64,
  hunks: i64,
  added: i64,
  deleted: i64,
  out_len: usize,
}

copy struct ParseNum {
  val: usize,
  next: usize,
  ok: i64,
}

copy struct HunkHeader {
  old_start: usize,
  old_len: usize,
  new_start: usize,
  new_len: usize,
  ok: i64,
}

copy struct ApplyDetail {
  status: i64,
  hunks: i64,
  added: i64,
  deleted: i64,
  out_len: usize,
  fail_hunk_num: i64,
  fail_hunk_start: usize,
  fail_hunk_end: usize,
}

// ============================================================================
// Low-Level Byte, Formatting & Verified Slice Helpers
// ============================================================================

fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1usize
  }
  return pos
}

fn b_push_lit(out: &mut [u8], pos: usize, lit: str) -> usize {
  let n: usize = lit.len()
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n {
    p = b_push(out, p, str_byte(lit, i))
    i = i + 1usize
  }
  return p
}

fn b_push_slice(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize
  requires off + len <= src.len()
{
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < len {
    p = b_push(out, p, src[off + i])
    i = i + 1usize
  }
  return p
}

fn b_push_i64_dec(out: &mut [u8], pos: usize, val: i64) -> usize {
  let mut p: usize = pos
  let mut v: u64 = 0u64
  if val < 0i64 {
    p = b_push(out, p, 45u8)
    v = (0i64 - val) as u64
  } else {
    v = val as u64
  }
  if v == 0u64 {
    return b_push(out, p, 48u8)
  }
  let mut tmp: [u8; 24] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut n: usize = 0usize
  while v > 0u64 && n < 24usize {
    tmp[n] = (48u64 + (v % 10u64)) as u8
    n = n + 1usize
    v = v / 10u64
  }
  while n > 0usize {
    n = n - 1usize
    p = b_push(out, p, tmp[n])
  }
  return p
}

fn copy_range(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize)
  requires doff + len <= dst.len()
  requires soff + len <= src.len()
{
  let mut i: usize = 0usize
  while i < len {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn slice_eq_lit(buf: &[u8], off: usize, len: usize, lit: str) -> bool
  requires off + len <= buf.len()
{
  if len != lit.len() {
    return false
  }
  let mut i: usize = 0usize
  while i < len {
    if buf[off + i] != str_byte(lit, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn slice_starts_with_lit(buf: &[u8], pos: usize, end: usize, lit: str) -> bool
  requires pos <= end
  requires end <= buf.len()
{
  let n: usize = lit.len()
  if end - pos < n {
    return false
  }
  let mut i: usize = 0usize
  while i < n {
    if buf[pos + i] != str_byte(lit, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn slices_eq(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool
  requires aoff + alen <= a.len()
  requires boff + blen <= b.len()
{
  if alen != blen {
    return false
  }
  let mut i: usize = 0usize
  while i < alen && i < blen {
    if a[aoff + i] != b[boff + i] {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn err_msg(msg: str) {
  region r {
    let mut buf = alloc<u8>(1024usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase-patch: ")
    p = b_push_lit(buf, p, msg)
    p = b_push(buf, p, 10u8)
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

fn err_msg_arg(prefix: str, arg: &[u8], off: usize, alen: usize, suffix: str)
  requires off + alen <= arg.len()
{
  region r {
    let mut buf = alloc<u8>(8192usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase-patch: ")
    p = b_push_lit(buf, p, prefix)
    p = b_push_slice(buf, p, arg, off, alen)
    p = b_push_lit(buf, p, suffix)
    p = b_push(buf, p, 10u8)
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

fn err_hunk_fail(status: i64, hunk_num: i64, target: &[u8], tlen: usize)
  requires tlen <= target.len()
{
  region r {
    let mut buf = alloc<u8>(8192usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase-patch: hunk #")
    p = b_push_i64_dec(buf, p, hunk_num)
    p = b_push_lit(buf, p, " failed on ")
    p = b_push_slice(buf, p, target, 0usize, tlen)
    if status == 1i64 {
      p = b_push_lit(buf, p, " (malformed hunk header)\n")
    } else if status == 2i64 {
      p = b_push_lit(buf, p, " (context or deletion mismatch)\n")
    } else if status == 3i64 {
      p = b_push_lit(buf, p, " (line range out of bounds)\n")
    } else if status == 4i64 {
      p = b_push_lit(buf, p, " (churn budget exceeded)\n")
    } else if status == 5i64 {
      p = b_push_lit(buf, p, " (output buffer overflow)\n")
    } else if status == 6i64 {
      p = b_push_lit(buf, p, " (malformed hunk body line prefix)\n")
    } else if status == 7i64 {
      p = b_push_lit(buf, p, " (hunk line count mismatch)\n")
    } else {
      p = b_push_lit(buf, p, " (patch apply error)\n")
    }
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

fn stdout_patching(verb: str, path: &[u8], plen: usize)
  requires plen <= path.len()
{
  region r {
    let mut buf = alloc<u8>(8192usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, verb)
    p = b_push_slice(buf, p, path, 0usize, plen)
    p = b_push(buf, p, 10u8)
    let _w: i64 = write_stdout_bytes(&buf[0usize..p])
  }
}

fn print_usage() {
  region r {
    let mut buf = alloc<u8>(4096usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "Usage: phase-patch [OPTIONS] [ORIGFILE [PATCHFILE]]\n")
    p = b_push_lit(buf, p, "Pure-Phase unified-diff patch applier and checker (zero unsafe).\n\n")
    p = b_push_lit(buf, p, "Options:\n")
    p = b_push_lit(buf, p, "  -p <num>, --strip=<num>        strip <num> leading path components\n")
    p = b_push_lit(buf, p, "  -i <file>, --input=<file>      read patch from <file> ('-' for stdin)\n")
    p = b_push_lit(buf, p, "  -o <file>, --output=<file>     write patched result to <file> ('-' for stdout)\n")
    p = b_push_lit(buf, p, "  -d <dir>, --directory=<dir>    change working directory before applying\n")
    p = b_push_lit(buf, p, "  -R, --reverse                  apply patch in reverse\n")
    p = b_push_lit(buf, p, "  -C, --check, --dry-run         validate without modifying target files\n")
    p = b_push_lit(buf, p, "  -r <file>, --reject-file=<f>   write failed hunk(s) to <file> ('-' disables)\n")
    p = b_push_lit(buf, p, "  --max-churn <num>              fail if total added + deleted lines > <num>\n")
    p = b_push_lit(buf, p, "  -s, --silent, --quiet          suppress normal progress output\n")
    p = b_push_lit(buf, p, "  -u, --unified                  interpret input as unified diff (default)\n")
    p = b_push_lit(buf, p, "  -E, --remove-empty-files       remove target file if patch makes it empty\n")
    p = b_push_lit(buf, p, "  -N, --forward                  apply forward (default)\n")
    p = b_push_lit(buf, p, "  --no-color                     plain ASCII output (always zero ESC bytes)\n")
    p = b_push_lit(buf, p, "  --self-test                    run built-in self-test suite\n")
    p = b_push_lit(buf, p, "  -h, --help                     show this help and exit 0\n")
    p = b_push_lit(buf, p, "  -v, -V, --version              show version and exit 0\n")
    let _w: i64 = write_stdout_bytes(&buf[0usize..p])
  }
}

fn print_version() {
  region r {
    let mut buf = alloc<u8>(128usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase-patch 1.0.0 (Pure-Phase, zero unsafe)\n")
    let _w: i64 = write_stdout_bytes(&buf[0usize..p])
  }
}

// ============================================================================
// Little-Endian Darwin stat Helpers & Safe POSIX Wrappers
// ============================================================================

fn read_u16_le(buf: &[u8], off: usize) -> u32
  requires off + 2usize <= buf.len()
{
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  return b0 | (b1 << 8u32)
}

fn read_u32_le(buf: &[u8], off: usize) -> u32
  requires off + 4usize <= buf.len()
{
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  let b2: u32 = buf[off + 2usize] as u32
  let b3: u32 = buf[off + 3usize] as u32
  return b0 | (b1 << 8u32) | (b2 << 16u32) | (b3 << 24u32)
}

fn read_u64_le(buf: &[u8], off: usize) -> u64
  requires off + 8usize <= buf.len()
{
  let o4: usize = off + 4usize
  if off + 4usize <= buf.len() && o4 + 4usize <= buf.len() {
    let lo: u64 = read_u32_le(buf, off) as u64
    let hi: u64 = read_u32_le(buf, o4) as u64
    return lo | (hi << 32u64)
  }
  return 0u64
}

fn stat_mode(st: &[u8]) -> u32
  requires st.len() >= STAT_BUF_SIZE
{
  if 4usize + 2usize <= st.len() {
    return read_u16_le(st, 4usize)
  }
  return 0u32
}

fn stat_size(st: &[u8]) -> i64
  requires st.len() >= STAT_BUF_SIZE
{
  if 96usize + 8usize <= st.len() {
    return read_u64_le(st, 96usize) as i64
  }
  return 0i64
}

fn copy_cstr(dst: &mut [u8], src: &[u8], len: usize) -> bool
  requires dst.len() >= PATH_MAX_LEN
  requires len <= src.len()
{
  if len == 0usize || len >= PATH_MAX_LEN {
    return false
  }
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = src[i]
    if b == 0u8 {
      return false
    }
    dst[i] = b
    i = i + 1usize
  }
  dst[len] = 0u8
  return true
}

fn do_lstat(path: &[u8], plen: usize, st: &mut [u8], _cpath: &mut [u8]) -> i32
  requires plen <= path.len()
  requires st.len() >= STAT_BUF_SIZE
  requires _cpath.len() >= PATH_MAX_LEN
{
  if plen == 0usize { return -1i32 }
  let mut stf = [0u64; 15]
  let rc: i32 = lstat_full_fields(&path[0usize..plen], &mut stf)
  if rc != 0i32 { return rc }
  st[4usize] = (stf[1usize] & 255u64) as u8
  st[5usize] = ((stf[1usize] >> 8u64) & 255u64) as u8
  let _w: i32 = write_u64_le_bytes(st, 96usize, stf[11usize])
  return 0i32
}

fn do_open_ro(path: &[u8], plen: usize, nofollow: bool, _cpath: &mut [u8]) -> i32
  requires plen <= path.len()
  requires _cpath.len() >= PATH_MAX_LEN
{
  if plen == 0usize { return -1i32 }
  let fl: i32 = if nofollow { open_flag_rdonly() | O_NOFOLLOW } else { open_flag_rdonly() }
  return open_rw(&path[0usize..plen], fl)
}

fn do_open_wo_trunc_nofollow(path: &[u8], plen: usize, _cpath: &mut [u8]) -> i32
  requires plen <= path.len()
  requires _cpath.len() >= PATH_MAX_LEN
{
  if plen == 0usize { return -1i32 }
  return open_rw(&path[0usize..plen], open_flag_wronly() | open_flag_trunc() | O_NOFOLLOW)
}

fn do_creat(path: &[u8], plen: usize, mode: i32, _cpath: &mut [u8]) -> i32
  requires plen <= path.len()
  requires _cpath.len() >= PATH_MAX_LEN
{
  if plen == 0usize { return -1i32 }
  return creat_file(&path[0usize..plen], mode)
}

fn do_mkdir(path: &[u8], plen: usize, mode: i32, _cpath: &mut [u8]) -> i32
  requires plen <= path.len()
  requires _cpath.len() >= PATH_MAX_LEN
{
  if plen == 0usize { return -1i32 }
  return mkdir_path(&path[0usize..plen], mode)
}

fn do_unlink(path: &[u8], plen: usize, _cpath: &mut [u8]) -> i32
  requires plen <= path.len()
  requires _cpath.len() >= PATH_MAX_LEN
{
  if plen == 0usize { return -1i32 }
  return unlink_path(&path[0usize..plen])
}

fn do_chdir(path: &[u8], plen: usize, _cpath: &mut [u8]) -> i32
  requires plen <= path.len()
  requires _cpath.len() >= PATH_MAX_LEN
{
  if plen == 0usize { return -1i32 }
  return chdir_path(&path[0usize..plen])
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> i32
  requires off + len <= buf.len()
{
  if len == 0usize {
    return 0i32
  }
  let mut written: usize = 0usize
  while written < len {
    let rem: usize = len - written
    let nw: i64 = write_fd_range(fd, &buf[(off + written)..(off + len)], rem)
    if nw <= 0i64 {
      return -1i32
    }
    written = written + (nw as usize)
  }
  return 0i32
}

fn read_fd_all(fd: i32, dst: &mut [u8], max_bytes: usize, out_len: &mut usize) -> i32
  requires max_bytes <= dst.len()
{
  let mut total: usize = 0usize
  while true {
    if total >= max_bytes {
      let mut probe: [u8; 1] = [0u8]
      let extra: i64 = read_fd_range(fd, &mut probe, 1usize)
      if extra == 0i64 {
        *out_len = total
        return 0i32
      }
      return -2i32
    }
    let avail: usize = max_bytes - total
    let chunk: usize = if avail > 65536usize { 65536usize } else { avail }
    let nr: i64 = read_fd_range(fd, &mut dst[total..max_bytes], chunk)
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      *out_len = total
      return 0i32
    }
    total = total + (nr as usize)
  }
  return -1i32
}

// ============================================================================
// Core Unified-Diff Parser & Applier (Preserved + Hardened Library API)
// ============================================================================

// Find index of '\n' (10) starting at pos, or buf.len() if EOF.
fn find_nl(buf: &[u8], pos: usize) -> usize {
  let mut i: usize = pos
  while i < buf.len() {
    if buf[i] == 10u8 {
      return i
    }
    i = i + 1usize
  }
  return buf.len()
}

// Compare byte slice a[a0..a1] with b[b0..b1] excluding trailing '\r' (13).
fn span_eq(a: &[u8], a0: usize, a1: usize, b: &[u8], b0: usize, b1: usize) -> i64 {
  if a0 > a1 || a1 > a.len() || b0 > b1 || b1 > b.len() {
    return 0i64
  }
  let mut ae: usize = a1
  let mut be: usize = b1
  if ae > a0 && a[ae - 1usize] == 13u8 { ae = ae - 1usize }
  if be > b0 && b[be - 1usize] == 13u8 { be = be - 1usize }
  let alen: usize = ae - a0
  let blen: usize = be - b0
  if alen != blen {
    return 0i64
  }
  let mut i: usize = 0usize
  while i < alen {
    if a[a0 + i] != b[b0 + i] {
      return 0i64
    }
    i = i + 1usize
  }
  return 1i64
}

fn starts_with4(buf: &[u8], pos: usize, end: usize, b0: u8, b1: u8, b2: u8, b3: u8) -> i64
  requires end <= buf.len()
{
  if pos > end || end - pos < 4usize {
    return 0i64
  }
  if buf[pos] == b0 && buf[pos + 1usize] == b1 && buf[pos + 2usize] == b2 && buf[pos + 3usize] == b3 {
    return 1i64
  }
  return 0i64
}

fn starts_with3(buf: &[u8], pos: usize, end: usize, b0: u8, b1: u8, b2: u8) -> i64
  requires end <= buf.len()
{
  if pos > end || end - pos < 3usize {
    return 0i64
  }
  if buf[pos] == b0 && buf[pos + 1usize] == b1 && buf[pos + 2usize] == b2 {
    return 1i64
  }
  return 0i64
}

fn is_binary_marker(diff: &[u8], pos: usize, end: usize) -> bool
  requires pos <= end
  requires end <= diff.len()
{
  if slice_starts_with_lit(diff, pos, end, "Binary files ") { return true }
  if slice_starts_with_lit(diff, pos, end, "GIT binary patch") { return true }
  return false
}

fn is_unsupported_git_op(diff: &[u8], pos: usize, end: usize) -> bool
  requires pos <= end
  requires end <= diff.len()
{
  if slice_starts_with_lit(diff, pos, end, "rename from ") { return true }
  if slice_starts_with_lit(diff, pos, end, "rename to ") { return true }
  if slice_starts_with_lit(diff, pos, end, "copy from ") { return true }
  if slice_starts_with_lit(diff, pos, end, "copy to ") { return true }
  return false
}

fn is_file_header(diff: &[u8], pos: usize, end: usize) -> i64
  requires pos <= end
  requires end <= diff.len()
{
  if starts_with4(diff, pos, end, 45u8, 45u8, 45u8, 32u8) == 1i64 { return 1i64 }
  if starts_with4(diff, pos, end, 43u8, 43u8, 43u8, 32u8) == 1i64 { return 1i64 }
  if slice_starts_with_lit(diff, pos, end, "diff ") { return 1i64 }
  if slice_starts_with_lit(diff, pos, end, "index ") { return 1i64 }
  if slice_starts_with_lit(diff, pos, end, "old mode ") { return 1i64 }
  if slice_starts_with_lit(diff, pos, end, "new mode ") { return 1i64 }
  if slice_starts_with_lit(diff, pos, end, "deleted file mode ") { return 1i64 }
  if slice_starts_with_lit(diff, pos, end, "new file mode ") { return 1i64 }
  if slice_starts_with_lit(diff, pos, end, "similarity index ") { return 1i64 }
  if slice_starts_with_lit(diff, pos, end, "dissimilarity index ") { return 1i64 }
  return 0i64
}

fn parse_usize(buf: &[u8], pos: usize, end: usize) -> ParseNum
  requires end <= buf.len()
{
  let mut i: usize = pos
  let mut val: usize = 0usize
  let mut digits: usize = 0usize
  while i < end {
    let ch: u8 = buf[i]
    if ch >= 48u8 && ch <= 57u8 {
      let d: usize = (ch - 48u8) as usize
      if val > (MAX_LINE_NUM - d) / 10usize {
        return ParseNum(0usize, pos, 0i64)
      }
      val = val * 10usize + d
      digits = digits + 1usize
      i = i + 1usize
    } else {
      break
    }
  }
  if digits == 0usize {
    return ParseNum(0usize, pos, 0i64)
  }
  return ParseNum(val, i, 1i64)
}

// Parse "@@ -old_start[,old_len] +new_start[,new_len] @@..."
fn parse_hunk_header(diff: &[u8], pos: usize, end: usize) -> HunkHeader
  requires pos <= end
  requires end <= diff.len()
{
  if starts_with3(diff, pos, end, 64u8, 64u8, 32u8) == 0i64 {
    return HunkHeader(0usize, 0usize, 0usize, 0usize, 0i64)
  }
  let mut i: usize = pos + 3usize
  if i >= end || diff[i] != 45u8 {
    return HunkHeader(0usize, 0usize, 0usize, 0usize, 0i64)
  }
  i = i + 1usize
  let p_os: ParseNum = parse_usize(diff, i, end)
  if p_os.ok == 0i64 {
    return HunkHeader(0usize, 0usize, 0usize, 0usize, 0i64)
  }
  i = p_os.next
  let mut old_len: usize = 1usize
  if i < end && diff[i] == 44u8 {
    i = i + 1usize
    let p_ol: ParseNum = parse_usize(diff, i, end)
    if p_ol.ok == 0i64 {
      return HunkHeader(0usize, 0usize, 0usize, 0usize, 0i64)
    }
    old_len = p_ol.val
    i = p_ol.next
  }
  if i >= end || diff[i] != 32u8 {
    return HunkHeader(0usize, 0usize, 0usize, 0usize, 0i64)
  }
  i = i + 1usize
  if i >= end || diff[i] != 43u8 {
    return HunkHeader(0usize, 0usize, 0usize, 0usize, 0i64)
  }
  i = i + 1usize
  let p_ns: ParseNum = parse_usize(diff, i, end)
  if p_ns.ok == 0i64 {
    return HunkHeader(0usize, 0usize, 0usize, 0usize, 0i64)
  }
  i = p_ns.next
  let mut new_len: usize = 1usize
  if i < end && diff[i] == 44u8 {
    i = i + 1usize
    let p_nl: ParseNum = parse_usize(diff, i, end)
    if p_nl.ok == 0i64 {
      return HunkHeader(0usize, 0usize, 0usize, 0usize, 0i64)
    }
    new_len = p_nl.val
    i = p_nl.next
  }
  if starts_with3(diff, i, end, 32u8, 64u8, 64u8) == 0i64 {
    return HunkHeader(0usize, 0usize, 0usize, 0usize, 0i64)
  }
  return HunkHeader(p_os.val, old_len, p_ns.val, new_len, 1i64)
}

// Count total lines in buf[0..len] (trailing newline does not add an extra empty line).
fn count_lines_n(buf: &[u8], len: usize) -> usize
  requires len <= buf.len()
{
  if len == 0usize {
    return 0usize
  }
  let mut lines: usize = 0usize
  let mut i: usize = 0usize
  while i < len {
    if buf[i] == 10u8 {
      lines = lines + 1usize
    }
    i = i + 1usize
  }
  if buf[len - 1usize] != 10u8 {
    lines = lines + 1usize
  }
  return lines
}

fn count_lines(buf: &[u8]) -> usize {
  return count_lines_n(buf, buf.len())
}

// Copy slice src[s0..s1] plus optional trailing newline if add_nl == 1 into out starting at out_pos.
// Returns new out_pos, or out.len() + 1 on overflow.
fn copy_line(out: &mut [u8], out_pos: usize, src: &[u8], s0: usize, s1: usize, add_nl: i64) -> usize
  requires s0 <= s1
  requires s1 <= src.len()
{
  let slen: usize = s1 - s0
  let extra: usize = if add_nl == 1i64 { 1usize } else { 0usize }
  let cap: usize = out.len()
  if slen > cap || out_pos > cap - slen || extra > cap - slen - out_pos {
    return cap + 1usize
  }
  let mut i: usize = 0usize
  while i < slen {
    out[out_pos + i] = src[s0 + i]
    i = i + 1usize
  }
  let mut np: usize = out_pos + slen
  if add_nl == 1i64 {
    out[np] = 10u8
    np = np + 1usize
  }
  return np
}

fn next_line_pos_n(buf: &[u8], nl: usize, n: usize) -> usize
  requires nl <= n
  requires n <= buf.len()
{
  if nl < n && buf[nl] == 10u8 {
    return nl + 1usize
  }
  return n
}

fn next_line_pos(buf: &[u8], nl: usize) -> usize {
  let n: usize = buf.len()
  if nl < n && buf[nl] == 10u8 {
    return nl + 1usize
  }
  return n
}

// Scan forward from hunk body start to find the exact byte end of a hunk (for reject output).
fn scan_hunk_end(diff: &[u8], start: usize, dn: usize, old_len: usize, new_len: usize) -> usize
  requires start <= dn
  requires dn <= diff.len()
{
  let mut p: usize = start
  let mut so: usize = 0usize
  let mut sn: usize = 0usize
  while p < dn {
    let raw: usize = find_nl(diff, p)
    let le: usize = if raw < dn { raw } else { dn }
    if le > dn { return p }
    if so == old_len && sn == new_len {
      if le > p && diff[p] == 92u8 {
        p = next_line_pos_n(diff, le, dn)
        continue
      }
      break
    }
    if le == p {
      if so < old_len && sn < new_len {
        so = so + 1usize
        sn = sn + 1usize
        p = next_line_pos_n(diff, le, dn)
        continue
      }
      break
    }
    let tag: u8 = diff[p]
    if tag == 92u8 {
      p = next_line_pos_n(diff, le, dn)
      continue
    }
    if tag == 32u8 {
      so = so + 1usize
      sn = sn + 1usize
    } else if tag == 45u8 {
      so = so + 1usize
    } else if tag == 43u8 {
      sn = sn + 1usize
    } else {
      break
    }
    p = next_line_pos_n(diff, le, dn)
  }
  return p
}

// Unified core applier supporting slice subrange diff_buf[diff_start..diff_end],
// reverse mode, exact hunk termination (safe for deleting "--- " or adding "+++ "),
// diff -U0 pure insertions, and reject hunk span reporting.
fn apply_unified_diff_detail(
  src: &[u8],
  src_len: usize,
  diff_buf: &[u8],
  diff_start: usize,
  diff_end: usize,
  out: &mut [u8],
  max_churn: i64,
  reverse: bool
) -> ApplyDetail
  requires src_len <= src.len()
  requires diff_start <= diff_end
  requires diff_end <= diff_buf.len()
{
  let sn: usize = src_len
  let dn: usize = diff_end
  let cap: usize = out.len()
  let total_src_lines: usize = count_lines_n(src, sn)

  let mut src_pos: usize = 0usize
  let mut src_line: usize = 0usize
  let mut out_pos: usize = 0usize
  let mut dpos: usize = diff_start
  let mut hunks: i64 = 0i64
  let mut added: i64 = 0i64
  let mut deleted: i64 = 0i64

  while dpos < dn {
    let line_s: usize = dpos
    let dl_raw: usize = find_nl(diff_buf, line_s)
    let dl_end: usize = if dl_raw < dn { dl_raw } else { dn }
    if line_s > dl_end {
      return ApplyDetail(1i64, hunks, added, deleted, out_pos, hunks + 1i64, line_s, dn)
    }
    if dl_end > dn {
      return ApplyDetail(1i64, hunks, added, deleted, out_pos, hunks + 1i64, line_s, dn)
    }
    if dl_end > diff_buf.len() {
      return ApplyDetail(1i64, hunks, added, deleted, out_pos, hunks + 1i64, line_s, dn)
    }
    if dl_end == line_s {
      dpos = next_line_pos_n(diff_buf, dl_end, dn)
      continue
    }
    if is_binary_marker(diff_buf, line_s, dl_end) {
      return ApplyDetail(1i64, hunks, added, deleted, out_pos, hunks + 1i64, line_s, dl_end)
    }
    if is_file_header(diff_buf, line_s, dl_end) == 1i64 {
      dpos = next_line_pos_n(diff_buf, dl_end, dn)
      continue
    }
    let hunk_hdr_start: usize = line_s
    let hh: HunkHeader = parse_hunk_header(diff_buf, line_s, dl_end)
    if hh.ok == 0i64 {
      return ApplyDetail(1i64, hunks, added, deleted, out_pos, hunks + 1i64, hunk_hdr_start, dl_end)
    }
    hunks = hunks + 1i64
    dpos = next_line_pos_n(diff_buf, dl_end, dn)
    if dpos > dn {
      return ApplyDetail(1i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, dn)
    }

    let eff_old_start: usize = if reverse { hh.new_start } else { hh.old_start }
    let eff_old_len: usize = if reverse { hh.new_len } else { hh.old_len }
    let eff_new_len: usize = if reverse { hh.old_len } else { hh.new_len }

    // Reject impossible header: old_len > 0 with 1-based old_start == 0
    if eff_old_len > 0usize && eff_old_start == 0usize {
      let he: usize = scan_hunk_end(diff_buf, dpos, dn, hh.old_len, hh.new_len)
      return ApplyDetail(3i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
    }

    // Standard unified diff semantics:
    // - When eff_old_len == 0 (pure insertion, e.g. @@ -0,0 +1,N @@ or diff -U0 @@ -2,0 +3,1 @@):
    //   eff_old_start is the number of source lines BEFORE the insertion point.
    // - When eff_old_len > 0: eff_old_start is 1-based index of first matched source line.
    let target_line: usize = if eff_old_len == 0usize {
      eff_old_start
    } else {
      eff_old_start - 1usize
    }

    if target_line < src_line || target_line > total_src_lines {
      let he: usize = scan_hunk_end(diff_buf, dpos, dn, hh.old_len, hh.new_len)
      return ApplyDetail(3i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
    }
    if eff_old_len > total_src_lines - target_line {
      let he: usize = scan_hunk_end(diff_buf, dpos, dn, hh.old_len, hh.new_len)
      return ApplyDetail(3i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
    }

    // Copy untouched source lines before this hunk.
    while src_line < target_line {
      if src_pos >= sn {
        let he: usize = scan_hunk_end(diff_buf, dpos, dn, hh.old_len, hh.new_len)
        return ApplyDetail(3i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
      }
      let sl_raw: usize = find_nl(src, src_pos)
      let sl_end: usize = if sl_raw < sn { sl_raw } else { sn }
      if src_pos > sl_end {
        return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, dpos)
      }
      if sl_end > sn {
        return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, dpos)
      }
      if sl_end > src.len() {
        return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, dpos)
      }
      let has_nl: i64 = if sl_end < sn && src[sl_end] == 10u8 { 1i64 } else { 0i64 }
      let np: usize = copy_line(out, out_pos, src, src_pos, sl_end, has_nl)
      if np > cap {
        return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, dpos)
      }
      out_pos = np
      src_pos = next_line_pos_n(src, sl_end, sn)
      src_line = src_line + 1usize
    }

    // Consume hunk body lines strictly bounded by eff_old_len / eff_new_len.
    let mut seen_old: usize = 0usize
    let mut seen_new: usize = 0usize
    let mut last_eff_tag: u8 = 0u8
    while dpos < dn {
      let bpos: usize = dpos
      if bpos > dn {
        return ApplyDetail(7i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, dn)
      }
      let bl_raw: usize = find_nl(diff_buf, bpos)
      let bl_end: usize = if bl_raw < dn { bl_raw } else { dn }
      if bl_end > dn {
        return ApplyDetail(7i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, dn)
      }
      if bl_end > diff_buf.len() {
        return ApplyDetail(7i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, dn)
      }

      // Once exact header line counts are satisfied, only "\ No newline at end of file"
      // may still belong to this hunk; anything else ends this hunk cleanly.
      if seen_old == eff_old_len && seen_new == eff_new_len {
        if bl_end > bpos && diff_buf[bpos] == 92u8 {
          if (last_eff_tag == 32u8 || last_eff_tag == 43u8) && out_pos > 0usize && out[out_pos - 1usize] == 10u8 {
            out_pos = out_pos - 1usize
          }
          dpos = next_line_pos_n(diff_buf, bl_end, dn)
          continue
        }
        break
      }

      if bl_end == bpos {
        // Blank line inside a hunk: treat as stripped empty context line only if
        // both old and new still expect lines and source has an empty line here.
        if seen_old < eff_old_len && seen_new < eff_new_len && src_pos < sn {
          let sl_raw: usize = find_nl(src, src_pos)
          let sl_end: usize = if sl_raw < sn { sl_raw } else { sn }
          if src_pos > sl_end { return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end) }
          if sl_end > sn { return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end) }
          if sl_end > src.len() { return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end) }
          if span_eq(src, src_pos, sl_end, diff_buf, bpos, bl_end) == 1i64 {
            let s_has_nl: i64 = if sl_end < sn && src[sl_end] == 10u8 { 1i64 } else { 0i64 }
            let np: usize = copy_line(out, out_pos, src, src_pos, sl_end, s_has_nl)
            if np > cap {
              return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end)
            }
            out_pos = np
            src_pos = next_line_pos_n(src, sl_end, sn)
            src_line = src_line + 1usize
            seen_old = seen_old + 1usize
            seen_new = seen_new + 1usize
            last_eff_tag = 32u8
            dpos = next_line_pos_n(diff_buf, bl_end, dn)
            continue
          }
        }
        dpos = next_line_pos_n(diff_buf, bl_end, dn)
        break
      }

      let raw_tag: u8 = diff_buf[bpos]
      if raw_tag == 92u8 {
        if (last_eff_tag == 32u8 || last_eff_tag == 43u8) && out_pos > 0usize && out[out_pos - 1usize] == 10u8 {
          out_pos = out_pos - 1usize
        }
        dpos = next_line_pos_n(diff_buf, bl_end, dn)
        continue
      }

      let eff_tag: u8 = if !reverse {
        raw_tag
      } else if raw_tag == 45u8 {
        43u8
      } else if raw_tag == 43u8 {
        45u8
      } else {
        raw_tag
      }

      let d_has_nl: i64 = if bl_end < dn && diff_buf[bl_end] == 10u8 { 1i64 } else { 0i64 }

      if eff_tag == 32u8 {
        if seen_old >= eff_old_len || seen_new >= eff_new_len {
          let he: usize = scan_hunk_end(diff_buf, bpos, dn, hh.old_len, hh.new_len)
          return ApplyDetail(7i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
        }
        if src_pos >= sn {
          let he: usize = scan_hunk_end(diff_buf, bpos, dn, hh.old_len, hh.new_len)
          return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
        }
        let sl_raw: usize = find_nl(src, src_pos)
        let sl_end: usize = if sl_raw < sn { sl_raw } else { sn }
        if src_pos > sl_end { return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end) }
        if sl_end > sn { return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end) }
        if sl_end > src.len() { return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end) }
        if span_eq(src, src_pos, sl_end, diff_buf, bpos + 1usize, bl_end) == 0i64 {
          let he: usize = scan_hunk_end(diff_buf, bpos, dn, hh.old_len, hh.new_len)
          return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
        }
        let s_has_nl: i64 = if sl_end < sn && src[sl_end] == 10u8 { 1i64 } else { 0i64 }
        let np: usize = copy_line(out, out_pos, src, src_pos, sl_end, s_has_nl)
        if np > cap {
          return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end)
        }
        out_pos = np
        src_pos = next_line_pos_n(src, sl_end, sn)
        src_line = src_line + 1usize
        seen_old = seen_old + 1usize
        seen_new = seen_new + 1usize
      } else if eff_tag == 45u8 {
        if seen_old >= eff_old_len {
          let he: usize = scan_hunk_end(diff_buf, bpos, dn, hh.old_len, hh.new_len)
          return ApplyDetail(7i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
        }
        if src_pos >= sn {
          let he: usize = scan_hunk_end(diff_buf, bpos, dn, hh.old_len, hh.new_len)
          return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
        }
        let sl_raw: usize = find_nl(src, src_pos)
        let sl_end: usize = if sl_raw < sn { sl_raw } else { sn }
        if sl_end > sn { return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end) }
        if span_eq(src, src_pos, sl_end, diff_buf, bpos + 1usize, bl_end) == 0i64 {
          let he: usize = scan_hunk_end(diff_buf, bpos, dn, hh.old_len, hh.new_len)
          return ApplyDetail(2i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
        }
        src_pos = next_line_pos_n(src, sl_end, sn)
        src_line = src_line + 1usize
        deleted = deleted + 1i64
        seen_old = seen_old + 1usize
      } else if eff_tag == 43u8 {
        if seen_new >= eff_new_len {
          let he: usize = scan_hunk_end(diff_buf, bpos, dn, hh.old_len, hh.new_len)
          return ApplyDetail(7i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
        }
        if bpos + 1usize > bl_end {
          return ApplyDetail(6i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end)
        }
        let np: usize = copy_line(out, out_pos, diff_buf, bpos + 1usize, bl_end, d_has_nl)
        if np > cap {
          return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end)
        }
        out_pos = np
        added = added + 1i64
        seen_new = seen_new + 1usize
      } else {
        return ApplyDetail(6i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, bl_end)
      }

      if (added + deleted) > max_churn {
        let he: usize = scan_hunk_end(diff_buf, bpos, dn, hh.old_len, hh.new_len)
        return ApplyDetail(4i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, he)
      }
      last_eff_tag = eff_tag
      dpos = next_line_pos_n(diff_buf, bl_end, dn)
    }

    if seen_old != eff_old_len || seen_new != eff_new_len {
      return ApplyDetail(7i64, hunks, added, deleted, out_pos, hunks, hunk_hdr_start, dpos)
    }
  }

  // Copy remaining untouched lines after the last hunk.
  while src_pos < sn {
    let sl_raw: usize = find_nl(src, src_pos)
    let sl_end: usize = if sl_raw < sn { sl_raw } else { sn }
    if src_pos > sl_end {
      return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, diff_start, dn)
    }
    if sl_end > sn {
      return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, diff_start, dn)
    }
    if sl_end > src.len() {
      return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, diff_start, dn)
    }
    let has_nl: i64 = if sl_end < sn && src[sl_end] == 10u8 { 1i64 } else { 0i64 }
    let np: usize = copy_line(out, out_pos, src, src_pos, sl_end, has_nl)
    if np > cap {
      return ApplyDetail(5i64, hunks, added, deleted, out_pos, hunks, diff_start, dn)
    }
    out_pos = np
    src_pos = next_line_pos_n(src, sl_end, sn)
    src_line = src_line + 1usize
  }

  return ApplyDetail(0i64, hunks, added, deleted, out_pos, 0i64, 0usize, 0usize)
}

pub fn apply_unified_diff_n(src: &[u8], diff_buf: &[u8], diff_len: usize, out: &mut [u8], max_churn: i64) -> PatchStats {
  let dn: usize = if diff_len < diff_buf.len() { diff_len } else { diff_buf.len() }
  if dn > diff_buf.len() { return PatchStats(1i64, 0i64, 0i64, 0i64, 0usize) }
  let d: ApplyDetail = apply_unified_diff_detail(src, src.len(), diff_buf, 0usize, dn, out, max_churn, false)
  return PatchStats(d.status, d.hunks, d.added, d.deleted, d.out_len)
}

pub fn apply_unified_diff(src: &[u8], diff: &[u8], out: &mut [u8], max_churn: i64) -> PatchStats {
  return apply_unified_diff_n(src, diff, diff.len(), out, max_churn)
}

fn bytes_eq_n(a: &[u8], b: &[u8], n: usize) -> i64 {
  if b.len() != n || a.len() < n {
    return 0i64
  }
  let mut i: usize = 0usize
  while i < n {
    if a[i] != b[i] {
      return 0i64
    }
    i = i + 1usize
  }
  return 1i64
}

// ============================================================================
// Preserved Pure-Phase Diff Emitter & Surgical Source-Patching Library API
// ============================================================================

fn write_byte(out: &mut [u8], pos: usize, b: u8) -> usize {
  if pos >= out.len() {
    return out.len() + 1usize
  }
  out[pos] = b
  return pos + 1usize
}

fn write_usize_dec(out: &mut [u8], pos: usize, val: usize) -> usize {
  let cap: usize = out.len()
  if val == 0usize {
    return write_byte(out, pos, 48u8)
  }
  let mut tmp: [u8; 20] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut n: usize = 0usize
  let mut v: usize = val
  while v > 0usize && n < 20usize {
    let d: usize = v % 10usize
    tmp[n] = (48usize + d) as u8
    n = n + 1usize
    v = v / 10usize
  }
  if n > cap || pos > cap - n {
    return cap + 1usize
  }
  let mut p: usize = pos
  while n > 0usize {
    n = n - 1usize
    out[p] = tmp[n]
    p = p + 1usize
  }
  return p
}

fn write_tagged_line(out: &mut [u8], pos: usize, tag: u8, buf: &[u8], s0: usize, s1: usize) -> usize
  requires s0 <= s1
  requires s1 <= buf.len()
{
  let cap: usize = out.len()
  let slen: usize = s1 - s0
  if slen + 2usize > cap || pos > cap - slen - 2usize {
    return cap + 1usize
  }
  out[pos] = tag
  let mut i: usize = 0usize
  while i < slen {
    out[pos + 1usize + i] = buf[s0 + i]
    i = i + 1usize
  }
  out[pos + 1usize + slen] = 10u8
  return pos + 1usize + slen + 1usize
}

fn line_start_at(buf: &[u8], idx: usize) -> usize {
  let n: usize = buf.len()
  if idx == 0usize {
    return 0usize
  }
  let mut cur: usize = 0usize
  let mut i: usize = 0usize
  while i < n {
    if buf[i] == 10u8 {
      cur = cur + 1usize
      if cur == idx {
        return i + 1usize
      }
    }
    i = i + 1usize
  }
  return n
}

fn line_end_from(buf: &[u8], start: usize) -> usize {
  let nl: usize = find_nl(buf, start)
  if nl > start && nl <= buf.len() && buf[nl - 1usize] == 13u8 {
    return nl - 1usize
  }
  return nl
}

fn line_eq_idx(a: &[u8], ai: usize, b: &[u8], bi: usize) -> i64 {
  let a0: usize = line_start_at(a, ai)
  let a1: usize = line_end_from(a, a0)
  let b0: usize = line_start_at(b, bi)
  let b1: usize = line_end_from(b, b0)
  return span_eq(a, a0, a1, b, b0, b1)
}

fn write_no_nl_marker(out: &mut [u8], pos: usize) -> usize {
  let m: [u8; 28] = [92u8, 32u8, 78u8, 111u8, 32u8, 110u8, 101u8, 119u8, 108u8, 105u8, 110u8, 101u8, 32u8, 97u8, 116u8, 32u8, 101u8, 110u8, 100u8, 32u8, 111u8, 102u8, 32u8, 102u8, 105u8, 108u8, 101u8, 10u8]
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 28usize {
    p = write_byte(out, p, m[i])
    i = i + 1usize
  }
  return p
}

pub fn emit_unified_diff(old: &[u8], new: &[u8], out: &mut [u8]) -> DiffStats {
  let old_n: usize = count_lines(old)
  let new_n: usize = count_lines(new)
  let cap: usize = out.len()

  let mut lo: usize = 0usize
  while lo < old_n && lo < new_n {
    if line_eq_idx(old, lo, new, lo) == 0i64 {
      break
    }
    lo = lo + 1usize
  }
  if lo == old_n && lo == new_n {
    return DiffStats(2i64, 0i64, 0i64, 0i64, 0usize)
  }

  if old_n == new_n {
    let mut p: usize = 0usize
    let mut hunks: i64 = 0i64
    let mut add_cnt: i64 = 0i64
    let mut del_cnt: i64 = 0i64
    let mut cur: usize = lo
    while cur < old_n {
      while cur < old_n && line_eq_idx(old, cur, new, cur) == 1i64 {
        cur = cur + 1usize
      }
      if cur >= old_n {
        break
      }
      let h_lo: usize = cur
      let mut h_hi: usize = cur + 1usize
      while h_hi < old_n {
        if line_eq_idx(old, h_hi, new, h_hi) == 1i64 {
          if h_hi + 1usize >= old_n || line_eq_idx(old, h_hi + 1usize, new, h_hi + 1usize) == 1i64 {
            break
          }
        }
        h_hi = h_hi + 1usize
      }
      let ctx_pre: usize = if h_lo > 0usize { 1usize } else { 0usize }
      let ctx_post: usize = if h_hi < old_n { 1usize } else { 0usize }
      let start0: usize = h_lo - ctx_pre
      let hlen: usize = (h_hi - h_lo) + ctx_pre + ctx_post
      let hdr_start: usize = start0 + 1usize

      p = write_byte(out, p, 64u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 64u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 32u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 45u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_usize_dec(out, p, hdr_start)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 44u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_usize_dec(out, p, hlen)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 32u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 43u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_usize_dec(out, p, hdr_start)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 44u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_usize_dec(out, p, hlen)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 32u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 64u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 64u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      p = write_byte(out, p, 10u8)
      if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }

      if ctx_pre == 1usize {
        let s0: usize = line_start_at(old, start0)
        let s1: usize = line_end_from(old, s0)
        if s0 <= s1 && s1 <= old.len() {
          p = write_tagged_line(out, p, 32u8, old, s0, s1)
          if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
        }
      }
      let mut k: usize = h_lo
      while k < h_hi {
        if line_eq_idx(old, k, new, k) == 1i64 {
          let s0: usize = line_start_at(old, k)
          let s1: usize = line_end_from(old, s0)
          if s0 <= s1 && s1 <= old.len() {
            p = write_tagged_line(out, p, 32u8, old, s0, s1)
            if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
          }
        } else {
          let o0: usize = line_start_at(old, k)
          let o1: usize = line_end_from(old, o0)
          if o0 <= o1 && o1 <= old.len() {
            p = write_tagged_line(out, p, 45u8, old, o0, o1)
            if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
          }
          let n0: usize = line_start_at(new, k)
          let n1: usize = line_end_from(new, n0)
          if n0 <= n1 && n1 <= new.len() {
            p = write_tagged_line(out, p, 43u8, new, n0, n1)
            if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
          }
          del_cnt = del_cnt + 1i64
          add_cnt = add_cnt + 1i64
        }
        k = k + 1usize
      }
      if ctx_post == 1usize {
        let s0: usize = line_start_at(old, h_hi)
        let s1: usize = line_end_from(old, s0)
        if s0 <= s1 && s1 <= old.len() {
          p = write_tagged_line(out, p, 32u8, old, s0, s1)
          if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
        }
      }
      hunks = hunks + 1i64
      cur = h_hi
    }
    return DiffStats(0i64, hunks, add_cnt, del_cnt, p)
  }

  let mut p: usize = 0usize
  let mut hunks: i64 = 0i64
  let mut add_cnt: i64 = 0i64
  let mut del_cnt: i64 = 0i64
  let mut oi: usize = lo
  let mut ni: usize = lo
  let max_win: usize = 24usize

  while oi < old_n || ni < new_n {
    while oi < old_n && ni < new_n && line_eq_idx(old, oi, new, ni) == 1i64 {
      oi = oi + 1usize
      ni = ni + 1usize
    }
    if oi >= old_n && ni >= new_n {
      break
    }
    let h_olo: usize = oi
    let h_nlo: usize = ni

    let mut best_a: usize = old_n
    let mut best_b: usize = new_n
    let mut best_cost: usize = (old_n - h_olo) + (new_n - h_nlo) + 1usize
    let mut found: i64 = 0i64

    let mut da: usize = 0usize
    while da <= max_win && h_olo + da <= old_n {
      let a: usize = h_olo + da
      let mut db: usize = 0usize
      while db <= max_win && h_nlo + db <= new_n {
        if da > 0usize || db > 0usize {
          let b: usize = h_nlo + db
          let cost: usize = da + db
          if cost < best_cost {
            let mut is_anchor: i64 = 0i64
            if a < old_n && b < new_n && line_eq_idx(old, a, new, b) == 1i64 {
              if a + 1usize >= old_n && b + 1usize >= new_n {
                is_anchor = 1i64
              } else if a + 1usize < old_n && b + 1usize < new_n && line_eq_idx(old, a + 1usize, new, b + 1usize) == 1i64 {
                is_anchor = 1i64
              }
            } else if a == old_n && b == new_n {
              is_anchor = 1i64
            }
            if is_anchor == 1i64 {
              best_a = a
              best_b = b
              best_cost = cost
              found = 1i64
            }
          }
        }
        db = db + 1usize
      }
      da = da + 1usize
    }

    if found == 0i64 {
      best_a = old_n
      best_b = new_n
    }

    let ctx_pre: usize = if h_olo > 0usize && h_nlo > 0usize { 1usize } else { 0usize }
    let ctx_post: usize = if best_a < old_n && best_b < new_n { 1usize } else { 0usize }
    let old_start0: usize = h_olo - ctx_pre
    let new_start0: usize = h_nlo - ctx_pre
    let old_len: usize = (best_a - h_olo) + ctx_pre + ctx_post
    let new_len: usize = (best_b - h_nlo) + ctx_pre + ctx_post
    let old_hdr_start: usize = if old_len == 0usize { old_start0 } else { old_start0 + 1usize }
    let new_hdr_start: usize = if new_len == 0usize { new_start0 } else { new_start0 + 1usize }

    p = write_byte(out, p, 64u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 64u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 32u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 45u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_usize_dec(out, p, old_hdr_start)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 44u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_usize_dec(out, p, old_len)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 32u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 43u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_usize_dec(out, p, new_hdr_start)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 44u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_usize_dec(out, p, new_len)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 32u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 64u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 64u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
    p = write_byte(out, p, 10u8)
    if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }

    if ctx_pre == 1usize {
      let s0: usize = line_start_at(old, old_start0)
      let s1: usize = line_end_from(old, s0)
      if s0 <= s1 && s1 <= old.len() {
        p = write_tagged_line(out, p, 32u8, old, s0, s1)
        if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      }
      if new_start0 + 1usize == new_n && new.len() > 0usize && new[new.len() - 1usize] != 10u8 {
        p = write_no_nl_marker(out, p)
        if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      }
    }

    let mut k: usize = h_olo
    while k < best_a {
      let s0: usize = line_start_at(old, k)
      let s1: usize = line_end_from(old, s0)
      if s0 <= s1 && s1 <= old.len() {
        p = write_tagged_line(out, p, 45u8, old, s0, s1)
        if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      }
      del_cnt = del_cnt + 1i64
      k = k + 1usize
    }

    let mut m: usize = h_nlo
    while m < best_b {
      let s0: usize = line_start_at(new, m)
      let s1: usize = line_end_from(new, s0)
      if s0 <= s1 && s1 <= new.len() {
        p = write_tagged_line(out, p, 43u8, new, s0, s1)
        if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      }
      if m + 1usize == new_n && new.len() > 0usize && new[new.len() - 1usize] != 10u8 && p > 0usize {
        p = p - 1usize
      }
      add_cnt = add_cnt + 1i64
      m = m + 1usize
    }

    if ctx_post == 1usize {
      let s0: usize = line_start_at(old, best_a)
      let s1: usize = line_end_from(old, s0)
      if s0 <= s1 && s1 <= old.len() {
        p = write_tagged_line(out, p, 32u8, old, s0, s1)
        if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      }
      if best_b + 1usize == new_n && new.len() > 0usize && new[new.len() - 1usize] != 10u8 {
        p = write_no_nl_marker(out, p)
        if p > cap { return DiffStats(1i64, 0i64, 0i64, 0i64, 0usize) }
      }
    }

    hunks = hunks + 1i64
    oi = best_a
    ni = best_b
  }

  return DiffStats(0i64, hunks, add_cnt, del_cnt, p)
}

fn count_span_lines(buf: &[u8], s0: usize, s1: usize) -> i64
  requires s0 <= s1
  requires s1 <= buf.len()
{
  if s1 <= s0 {
    return 0i64
  }
  let mut lines: i64 = 0i64
  let mut i: usize = s0
  while i < s1 {
    if buf[i] == 10u8 {
      lines = lines + 1i64
    }
    i = i + 1usize
  }
  if buf[s1 - 1usize] != 10u8 {
    lines = lines + 1i64
  }
  return lines
}

pub fn splice_byte_span_n(
  src: &[u8],
  span_start: usize,
  span_end: usize,
  repl: &[u8],
  repl_start: usize,
  repl_end: usize,
  out: &mut [u8],
) -> PatchStats {
  let sn: usize = src.len()
  let rn: usize = repl.len()
  let cap: usize = out.len()
  if span_start > span_end || span_end > sn || repl_start > repl_end || repl_end > rn {
    return PatchStats(1i64, 0i64, 0i64, 0i64, 0usize)
  }
  if span_end > src.len() { return PatchStats(1i64, 0i64, 0i64, 0i64, 0usize) }
  if repl_end > repl.len() { return PatchStats(1i64, 0i64, 0i64, 0i64, 0usize) }
  let repl_len: usize = repl_end - repl_start
  let tail_len: usize = sn - span_end
  if span_start > cap || repl_len > cap - span_start || tail_len > cap - span_start - repl_len {
    return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize)
  }
  let mut op: usize = 0usize
  let mut i: usize = 0usize
  while i < span_start {
    out[op] = src[i]
    op = op + 1usize
    i = i + 1usize
  }
  let mut j: usize = repl_start
  while j < repl_end {
    out[op] = repl[j]
    op = op + 1usize
    j = j + 1usize
  }
  let mut k: usize = span_end
  while k < sn {
    out[op] = src[k]
    op = op + 1usize
    k = k + 1usize
  }
  let del_lines: i64 = count_span_lines(src, span_start, span_end)
  let add_lines: i64 = count_span_lines(repl, repl_start, repl_end)
  return PatchStats(0i64, 1i64, add_lines, del_lines, op)
}

fn pp_is_ident_char(b: u8) -> i64 {
  if (b >= 65u8 && b <= 90u8) || (b >= 97u8 && b <= 122u8) || (b >= 48u8 && b <= 57u8) || b == 95u8 {
    return 1i64
  }
  return 0i64
}

fn pp_is_hex_digit(b: u8) -> i64 {
  if (b >= 48u8 && b <= 57u8) || (b >= 65u8 && b <= 70u8) || (b >= 97u8 && b <= 102u8) {
    return 1i64
  }
  return 0i64
}

fn pp_is_dec_digit(b: u8) -> i64 {
  if b >= 48u8 && b <= 57u8 {
    return 1i64
  }
  return 0i64
}

fn is_bare_u_suffix(src: &[u8], pos: usize) -> i64 {
  let n: usize = src.len()
  if pos == 0usize || pos >= n || src[pos] != 117u8 {
    return 0i64
  }
  if pos + 1usize < n && pp_is_ident_char(src[pos + 1usize]) == 1i64 {
    return 0i64
  }
  let mut j: usize = pos
  let mut saw_hex_alpha: i64 = 0i64
  while j > 0usize {
    let prev: u8 = src[j - 1usize]
    if pp_is_dec_digit(prev) == 1i64 || prev == 95u8 {
      j = j - 1usize
    } else if pp_is_hex_digit(prev) == 1i64 {
      saw_hex_alpha = 1i64
      j = j - 1usize
    } else {
      break
    }
  }
  if j == pos {
    return 0i64
  }
  if j >= 2usize && src[j - 2usize] == 48u8 && (src[j - 1usize] == 120u8 || src[j - 1usize] == 88u8) {
    if j - 2usize == 0usize || pp_is_ident_char(src[j - 3usize]) == 0i64 {
      return 1i64
    }
    return 0i64
  }
  if saw_hex_alpha == 0i64 && (j == 0usize || pp_is_ident_char(src[j - 1usize]) == 0i64) {
    return 1i64
  }
  return 0i64
}

pub fn rewrite_bare_u_suffix_to_u32(src: &[u8], out: &mut [u8]) -> PatchStats {
  let n: usize = src.len()
  let cap: usize = out.len()
  let mut i: usize = 0usize
  let mut op: usize = 0usize
  let mut fixes: i64 = 0i64
  let mut in_line_cmt: i64 = 0i64
  let mut in_block_cmt: i64 = 0i64
  let mut in_str: i64 = 0i64
  let mut in_chr: i64 = 0i64

  while i < n {
    let b: u8 = src[i]
    if in_line_cmt == 1i64 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      if b == 10u8 { in_line_cmt = 0i64 }
      i = i + 1usize
      continue
    }
    if in_block_cmt == 1i64 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      if b == 42u8 && i + 1usize < n && src[i + 1usize] == 47u8 {
        if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
        out[op] = 47u8
        op = op + 1usize
        i = i + 2usize
        in_block_cmt = 0i64
        continue
      }
      i = i + 1usize
      continue
    }
    if in_str == 1i64 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      if b == 92u8 && i + 1usize < n {
        if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
        out[op] = src[i + 1usize]
        op = op + 1usize
        i = i + 2usize
        continue
      }
      if b == 34u8 { in_str = 0i64 }
      i = i + 1usize
      continue
    }
    if in_chr == 1i64 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      if b == 92u8 && i + 1usize < n {
        if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
        out[op] = src[i + 1usize]
        op = op + 1usize
        i = i + 2usize
        continue
      }
      if b == 39u8 { in_chr = 0i64 }
      i = i + 1usize
      continue
    }
    if b == 47u8 && i + 1usize < n && src[i + 1usize] == 47u8 {
      if op + 2usize > cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = 47u8
      out[op + 1usize] = 47u8
      op = op + 2usize
      i = i + 2usize
      in_line_cmt = 1i64
      continue
    }
    if b == 47u8 && i + 1usize < n && src[i + 1usize] == 42u8 {
      if op + 2usize > cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = 47u8
      out[op + 1usize] = 42u8
      op = op + 2usize
      i = i + 2usize
      in_block_cmt = 1i64
      continue
    }
    if b == 34u8 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      in_str = 1i64
      i = i + 1usize
      continue
    }
    if b == 39u8 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      in_chr = 1i64
      i = i + 1usize
      continue
    }
    if is_bare_u_suffix(src, i) == 1i64 {
      if op + 3usize > cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = 117u8
      out[op + 1usize] = 51u8
      out[op + 2usize] = 50u8
      op = op + 3usize
      fixes = fixes + 1i64
      i = i + 1usize
      continue
    }
    if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
    out[op] = b
    op = op + 1usize
    i = i + 1usize
  }

  if fixes == 0i64 {
    return PatchStats(2i64, 0i64, 0i64, 0i64, op)
  }
  return PatchStats(0i64, fixes, fixes, fixes, op)
}

pub fn insert_let_mut_shadow_for_param(
  src: &[u8],
  body_start: usize,
  param: &[u8],
  out: &mut [u8],
) -> PatchStats {
  let sn: usize = src.len()
  let pn: usize = param.len()
  let cap: usize = out.len()
  if body_start >= sn || src[body_start] != 123u8 || pn == 0usize {
    return PatchStats(1i64, 0i64, 0i64, 0i64, 0usize)
  }
  let prefix: [u8; 13] = [10u8, 32u8, 32u8, 32u8, 32u8, 108u8, 101u8, 116u8, 32u8, 109u8, 117u8, 116u8, 32u8]
  let mid: [u8; 3] = [32u8, 61u8, 32u8]
  let ins_pos: usize = body_start + 1usize
  let ins_len: usize = 13usize + pn + 3usize + pn + 1usize
  if ins_pos > cap || ins_len > cap - ins_pos || (sn - ins_pos) > cap - ins_pos - ins_len {
    return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize)
  }
  let mut op: usize = 0usize
  let mut i: usize = 0usize
  while i < ins_pos {
    out[op] = src[i]
    op = op + 1usize
    i = i + 1usize
  }
  let mut k: usize = 0usize
  while k < 13usize {
    out[op] = prefix[k]
    op = op + 1usize
    k = k + 1usize
  }
  k = 0usize
  while k < pn {
    out[op] = param[k]
    op = op + 1usize
    k = k + 1usize
  }
  k = 0usize
  while k < 3usize {
    out[op] = mid[k]
    op = op + 1usize
    k = k + 1usize
  }
  k = 0usize
  while k < pn {
    out[op] = param[k]
    op = op + 1usize
    k = k + 1usize
  }
  out[op] = 59u8
  op = op + 1usize
  let mut j: usize = ins_pos
  while j < sn {
    out[op] = src[j]
    op = op + 1usize
    j = j + 1usize
  }
  return PatchStats(0i64, 1i64, 1i64, 0i64, op)
}

fn decode_fullwidth_ascii(src: &[u8], pos: usize) -> u8 {
  let n: usize = src.len()
  if pos + 2usize >= n {
    return 0u8
  }
  let b0: u8 = src[pos]
  let b1: u8 = src[pos + 1usize]
  let b2: u8 = src[pos + 2usize]
  if b0 == 227u8 && b1 == 128u8 && b2 == 128u8 {
    return 32u8
  }
  if b0 == 239u8 && b1 == 188u8 && b2 >= 129u8 && b2 <= 191u8 {
    return b2 - 96u8
  }
  if b0 == 239u8 && b1 == 189u8 && b2 >= 128u8 && b2 <= 158u8 {
    return b2 - 32u8
  }
  return 0u8
}

pub fn normalize_fullwidth_punct(src: &[u8], out: &mut [u8]) -> PatchStats {
  let n: usize = src.len()
  let cap: usize = out.len()
  let mut i: usize = 0usize
  let mut op: usize = 0usize
  let mut fixes: i64 = 0i64
  let mut in_line_cmt: i64 = 0i64
  let mut in_block_cmt: i64 = 0i64
  let mut in_str: i64 = 0i64
  let mut in_chr: i64 = 0i64

  while i < n {
    let b: u8 = src[i]
    if in_line_cmt == 1i64 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      if b == 10u8 { in_line_cmt = 0i64 }
      i = i + 1usize
      continue
    }
    if in_block_cmt == 1i64 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      if b == 42u8 && i + 1usize < n && src[i + 1usize] == 47u8 {
        if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
        out[op] = 47u8
        op = op + 1usize
        i = i + 2usize
        in_block_cmt = 0i64
        continue
      }
      i = i + 1usize
      continue
    }
    if in_str == 1i64 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      if b == 92u8 && i + 1usize < n {
        if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
        out[op] = src[i + 1usize]
        op = op + 1usize
        i = i + 2usize
        continue
      }
      if b == 34u8 { in_str = 0i64 }
      i = i + 1usize
      continue
    }
    if in_chr == 1i64 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      if b == 92u8 && i + 1usize < n {
        if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
        out[op] = src[i + 1usize]
        op = op + 1usize
        i = i + 2usize
        continue
      }
      if b == 39u8 { in_chr = 0i64 }
      i = i + 1usize
      continue
    }
    if b == 47u8 && i + 1usize < n && src[i + 1usize] == 47u8 {
      if op + 2usize > cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = 47u8
      out[op + 1usize] = 47u8
      op = op + 2usize
      i = i + 2usize
      in_line_cmt = 1i64
      continue
    }
    if b == 47u8 && i + 1usize < n && src[i + 1usize] == 42u8 {
      if op + 2usize > cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = 47u8
      out[op + 1usize] = 42u8
      op = op + 2usize
      i = i + 2usize
      in_block_cmt = 1i64
      continue
    }
    if b == 34u8 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      in_str = 1i64
      i = i + 1usize
      continue
    }
    if b == 39u8 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = b
      op = op + 1usize
      in_chr = 1i64
      i = i + 1usize
      continue
    }
    let mapped: u8 = decode_fullwidth_ascii(src, i)
    if mapped != 0u8 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = mapped
      op = op + 1usize
      fixes = fixes + 1i64
      i = i + 3usize
      continue
    }
    if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
    out[op] = b
    op = op + 1usize
    i = i + 1usize
  }

  if fixes == 0i64 {
    return PatchStats(2i64, 0i64, 0i64, 0i64, op)
  }
  return PatchStats(0i64, fixes, fixes, fixes, op)
}

fn pp_copy_trimmed(src: &[u8], s0: usize, s1: usize, out: &mut [u8], pos: usize) -> usize {
  if s0 > s1 || s1 > src.len() {
    return out.len() + 1usize
  }
  let mut a: usize = s0
  let mut b: usize = s1
  while a < b && (src[a] == 32u8 || src[a] == 9u8) {
    a = a + 1usize
  }
  while b > a && (src[b - 1usize] == 32u8 || src[b - 1usize] == 9u8) {
    b = b - 1usize
  }
  let cap: usize = out.len()
  let mut op: usize = pos
  let mut i: usize = a
  while i < b {
    if op >= cap { return cap + 1usize }
    out[op] = src[i]
    op = op + 1usize
    i = i + 1usize
  }
  return op
}

fn pp_copy_lit(lit: &[u8], out: &mut [u8], pos: usize) -> usize {
  let cap: usize = out.len()
  let mut op: usize = pos
  let mut i: usize = 0usize
  while i < lit.len() {
    if op >= cap { return cap + 1usize }
    out[op] = lit[i]
    op = op + 1usize
    i = i + 1usize
  }
  return op
}

pub fn rewrite_simple_ternary(src: &[u8], out: &mut [u8]) -> PatchStats {
  let n: usize = src.len()
  let cap: usize = out.len()
  let kw_if: [u8; 3] = [105u8, 102u8, 32u8]
  let kw_then: [u8; 3] = [32u8, 123u8, 32u8]
  let kw_else: [u8; 9] = [32u8, 125u8, 32u8, 101u8, 108u8, 115u8, 101u8, 32u8, 123u8]
  let kw_sp: [u8; 1] = [32u8]
  let kw_end: [u8; 2] = [32u8, 125u8]

  let mut pos: usize = 0usize
  let mut op: usize = 0usize
  let mut fixes: i64 = 0i64

  while pos < n {
    let le: usize = find_nl(src, pos)
    let mut q_idx: usize = le
    let mut in_str: i64 = 0i64
    let mut in_chr: i64 = 0i64
    let mut i: usize = pos
    while i < le {
      let b: u8 = src[i]
      if in_str == 1i64 {
        if b == 92u8 && i + 1usize < le { i = i + 2usize; continue }
        if b == 34u8 { in_str = 0i64 }
        i = i + 1usize
        continue
      }
      if in_chr == 1i64 {
        if b == 92u8 && i + 1usize < le { i = i + 2usize; continue }
        if b == 39u8 { in_chr = 0i64 }
        i = i + 1usize
        continue
      }
      if b == 47u8 && i + 1usize < le && src[i + 1usize] == 47u8 {
        break
      }
      if b == 34u8 { in_str = 1i64; i = i + 1usize; continue }
      if b == 39u8 { in_chr = 1i64; i = i + 1usize; continue }
      if b == 63u8 {
        q_idx = i
        break
      }
      i = i + 1usize
    }

    let mut rewrote: i64 = 0i64
    if q_idx < le {
      let mut c_idx: usize = le
      let mut pd: i64 = 0i64
      let mut j: usize = q_idx + 1usize
      let mut s2: i64 = 0i64
      while j < le {
        let b: u8 = src[j]
        if s2 == 1i64 {
          if b == 92u8 && j + 1usize < le { j = j + 2usize; continue }
          if b == 34u8 { s2 = 0i64 }
          j = j + 1usize
          continue
        }
        if b == 34u8 { s2 = 1i64; j = j + 1usize; continue }
        if b == 40u8 { pd = pd + 1i64 }
        else if b == 41u8 { if pd == 0i64 { break } else { pd = pd - 1i64 } }
        else if b == 58u8 && pd == 0i64 {
          if j + 1usize < le && src[j + 1usize] == 58u8 { j = j + 2usize; continue }
          c_idx = j
          break
        }
        j = j + 1usize
      }

      if c_idx < le {
        let mut lhs: usize = pos
        let mut found_lhs: i64 = 0i64
        let mut mode_paren: i64 = 0i64
        let mut pback: i64 = 0i64
        let mut k: usize = q_idx
        while k > pos {
          k = k - 1usize
          let b: u8 = src[k]
          if b == 41u8 { pback = pback + 1i64 }
          else if b == 40u8 {
            if pback == 0i64 {
              lhs = k + 1usize
              found_lhs = 1i64
              mode_paren = 1i64
              break
            }
            pback = pback - 1i64
          } else if b == 61u8 && pback == 0i64 {
            let prev_eq: i64 = if k > pos && (src[k - 1usize] == 61u8 || src[k - 1usize] == 33u8 || src[k - 1usize] == 60u8 || src[k - 1usize] == 62u8) { 1i64 } else { 0i64 }
            let next_eq: i64 = if k + 1usize < le && src[k + 1usize] == 61u8 { 1i64 } else { 0i64 }
            if prev_eq == 0i64 && next_eq == 0i64 {
              lhs = k + 1usize
              found_lhs = 1i64
              mode_paren = 0i64
              break
            }
          }
        }

        let mut rhs: usize = le
        let mut pfwd: i64 = 0i64
        let mut m: usize = c_idx + 1usize
        while m < le {
          let b: u8 = src[m]
          if b == 40u8 { pfwd = pfwd + 1i64 }
          else if b == 41u8 {
            if pfwd == 0i64 && mode_paren == 1i64 { rhs = m; break }
            if pfwd > 0i64 { pfwd = pfwd - 1i64 }
          } else if b == 59u8 && pfwd == 0i64 && mode_paren == 0i64 {
            rhs = m
            break
          }
          m = m + 1usize
        }

        if found_lhs == 1i64 && lhs < q_idx && c_idx + 1usize < rhs {
          let mut p0: usize = pos
          while p0 < lhs {
            if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
            out[op] = src[p0]
            op = op + 1usize
            p0 = p0 + 1usize
          }
          if mode_paren == 0i64 && lhs < q_idx && src[lhs] == 32u8 {
            if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
            out[op] = 32u8
            op = op + 1usize
          }
          op = pp_copy_lit(&kw_if, out, op)
          if op > cap { return PatchStats(5i64, fixes, 0i64, 0i64, cap) }
          op = pp_copy_trimmed(src, lhs, q_idx, out, op)
          if op > cap { return PatchStats(5i64, fixes, 0i64, 0i64, cap) }
          op = pp_copy_lit(&kw_then, out, op)
          if op > cap { return PatchStats(5i64, fixes, 0i64, 0i64, cap) }
          op = pp_copy_trimmed(src, q_idx + 1usize, c_idx, out, op)
          if op > cap { return PatchStats(5i64, fixes, 0i64, 0i64, cap) }
          op = pp_copy_lit(&kw_else, out, op)
          if op > cap { return PatchStats(5i64, fixes, 0i64, 0i64, cap) }
          op = pp_copy_lit(&kw_sp, out, op)
          if op > cap { return PatchStats(5i64, fixes, 0i64, 0i64, cap) }
          op = pp_copy_trimmed(src, c_idx + 1usize, rhs, out, op)
          if op > cap { return PatchStats(5i64, fixes, 0i64, 0i64, cap) }
          op = pp_copy_lit(&kw_end, out, op)
          if op > cap { return PatchStats(5i64, fixes, 0i64, 0i64, cap) }
          let mut s0: usize = rhs
          while s0 < le {
            if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
            out[op] = src[s0]
            op = op + 1usize
            s0 = s0 + 1usize
          }
          fixes = fixes + 1i64
          rewrote = 1i64
        }
      }
    }

    if rewrote == 0i64 {
      let mut c: usize = pos
      while c < le {
        if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
        out[op] = src[c]
        op = op + 1usize
        c = c + 1usize
      }
    }
    if le < n && src[le] == 10u8 {
      if op >= cap { return PatchStats(5i64, fixes, 0i64, 0i64, op) }
      out[op] = 10u8
      op = op + 1usize
      pos = le + 1usize
    } else {
      pos = le
    }
  }

  if fixes == 0i64 {
    return PatchStats(2i64, 0i64, 0i64, 0i64, op)
  }
  return PatchStats(0i64, fixes, fixes, fixes, op)
}

pub fn insert_byte_at_line_col(
  src: &[u8],
  target_line: usize,
  target_col: usize,
  ch: u8,
  out: &mut [u8],
) -> PatchStats {
  let sn: usize = src.len()
  let cap: usize = out.len()
  if target_line == 0usize || target_col == 0usize {
    return PatchStats(1i64, 0i64, 0i64, 0i64, 0usize)
  }
  if sn >= cap {
    return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize)
  }
  let mut cur_line: usize = 1usize
  let mut line_start: usize = 0usize
  while cur_line < target_line {
    let nl: usize = find_nl(src, line_start)
    if nl >= sn {
      return PatchStats(1i64, 0i64, 0i64, 0i64, 0usize)
    }
    line_start = nl + 1usize
    cur_line = cur_line + 1usize
  }
  let le: usize = find_nl(src, line_start)
  let ins_pos: usize = line_start + (target_col - 1usize)
  if ins_pos > le {
    return PatchStats(1i64, 0i64, 0i64, 0i64, 0usize)
  }
  let mut op: usize = 0usize
  let mut i: usize = 0usize
  while i < ins_pos {
    out[op] = src[i]
    op = op + 1usize
    i = i + 1usize
  }
  out[op] = ch
  op = op + 1usize
  let mut j: usize = ins_pos
  while j < sn {
    out[op] = src[j]
    op = op + 1usize
    j = j + 1usize
  }
  return PatchStats(0i64, 1i64, 1i64, 1i64, op)
}

pub fn rewrite_postfix_if_else(src: &[u8], out: &mut [u8]) -> PatchStats {
  let sn: usize = src.len()
  let cap: usize = out.len()
  let mut ls: usize = 0usize
  let mut op: usize = 0usize
  let mut fixes: i64 = 0i64
  while ls < sn {
    let le: usize = find_nl(src, ls)
    let has_nl: i64 = if le < sn { 1i64 } else { 0i64 }
    let mut p: usize = ls
    while p < le && (src[p] == 32u8 || src[p] == 9u8) {
      p = p + 1usize
    }
    let indent_end: usize = p
    let mut is_ret: i64 = 0i64
    if le - p >= 7usize && src[p] == 114u8 && src[p + 1usize] == 101u8 && src[p + 2usize] == 116u8 && src[p + 3usize] == 117u8 && src[p + 4usize] == 114u8 && src[p + 5usize] == 110u8 && src[p + 6usize] == 32u8 {
      is_ret = 1i64
    }
    let mut matched: i64 = 0i64
    let mut if_pos: usize = 0usize
    let mut else_pos: usize = 0usize
    let mut t_start: usize = 0usize
    let mut t_end: usize = 0usize
    let mut c_start: usize = 0usize
    let mut c_end: usize = 0usize
    let mut f_start: usize = 0usize
    let mut f_end: usize = 0usize
    if is_ret == 1i64 {
      t_start = p + 7usize
      while t_start < le && (src[t_start] == 32u8 || src[t_start] == 9u8) {
        t_start = t_start + 1usize
      }
      let mut starts_if: i64 = 0i64
      if le - t_start >= 3usize && src[t_start] == 105u8 && src[t_start + 1usize] == 102u8 && src[t_start + 2usize] == 32u8 {
        starts_if = 1i64
      }
      if starts_if == 0i64 {
        let mut k: usize = t_start
        let mut in_str: i64 = 0i64
        let mut esc: i64 = 0i64
        let mut found_if: i64 = 0i64
        let mut found_else: i64 = 0i64
        while k < le {
          let b: u8 = src[k]
          if in_str == 1i64 {
            if esc == 1i64 {
              esc = 0i64
            } else if b == 92u8 {
              esc = 1i64
            } else if b == 34u8 {
              in_str = 0i64
            }
            k = k + 1usize
          } else if b == 34u8 {
            in_str = 1i64
            k = k + 1usize
          } else if b == 47u8 && k + 1usize < le && src[k + 1usize] == 47u8 {
            break
          } else if found_if == 0i64 && k + 4usize <= le && src[k] == 32u8 && src[k + 1usize] == 105u8 && src[k + 2usize] == 102u8 && src[k + 3usize] == 32u8 {
            found_if = 1i64
            if_pos = k
            k = k + 4usize
          } else if found_if == 1i64 && found_else == 0i64 && k + 6usize <= le && src[k] == 32u8 && src[k + 1usize] == 101u8 && src[k + 2usize] == 108u8 && src[k + 3usize] == 115u8 && src[k + 4usize] == 101u8 && src[k + 5usize] == 32u8 {
            found_else = 1i64
            else_pos = k
            break
          } else {
            k = k + 1usize
          }
        }
        if found_if == 1i64 && found_else == 1i64 {
          t_end = if_pos
          c_start = if_pos + 4usize
          c_end = else_pos
          f_start = else_pos + 6usize
          f_end = le
          while f_end > f_start && (src[f_end - 1usize] == 32u8 || src[f_end - 1usize] == 9u8 || src[f_end - 1usize] == 13u8) {
            f_end = f_end - 1usize
          }
          if f_end > f_start && src[f_end - 1usize] == 59u8 {
            f_end = f_end - 1usize
          }
          let mut m: usize = f_start
          let mut has_comment: i64 = 0i64
          while m + 1usize < f_end {
            if src[m] == 47u8 && src[m + 1usize] == 47u8 {
              has_comment = 1i64
              break
            }
            m = m + 1usize
          }
          if has_comment == 0i64 && t_end > t_start && c_end > c_start && f_end > f_start {
            matched = 1i64
          }
        }
      }
    }
    if matched == 1i64 {
      let mut ii: usize = ls
      while ii < indent_end {
        if op >= cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
        out[op] = src[ii]
        op = op + 1usize
        ii = ii + 1usize
      }
      let lit_if: [u8; 3] = [105u8, 102u8, 32u8]
      let lit_mid1: [u8; 10] = [32u8, 123u8, 32u8, 114u8, 101u8, 116u8, 117u8, 114u8, 110u8, 32u8]
      let lit_mid2: [u8; 18] = [59u8, 32u8, 125u8, 32u8, 101u8, 108u8, 115u8, 101u8, 32u8, 123u8, 32u8, 114u8, 101u8, 116u8, 117u8, 114u8, 110u8, 32u8]
      let lit_end: [u8; 3] = [59u8, 32u8, 125u8]
      op = pp_copy_lit(&lit_if, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      op = pp_copy_trimmed(src, c_start, c_end, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      op = pp_copy_lit(&lit_mid1, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      op = pp_copy_trimmed(src, t_start, t_end, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      op = pp_copy_lit(&lit_mid2, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      op = pp_copy_trimmed(src, f_start, f_end, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      op = pp_copy_lit(&lit_end, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      fixes = fixes + 1i64
    } else {
      let mut j: usize = ls
      while j < le {
        if op >= cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
        out[op] = src[j]
        op = op + 1usize
        j = j + 1usize
      }
    }
    if has_nl == 1i64 {
      if op >= cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      out[op] = 10u8
      op = op + 1usize
      ls = le + 1usize
    } else {
      ls = sn
    }
  }
  return PatchStats(0i64, fixes, fixes, fixes, op)
}

pub fn wrap_else_expr_in_braces(src: &[u8], out: &mut [u8]) -> PatchStats {
  let sn: usize = src.len()
  let cap: usize = out.len()
  let mut ls: usize = 0usize
  let mut op: usize = 0usize
  let mut fixes: i64 = 0i64
  while ls < sn {
    let le: usize = find_nl(src, ls)
    let has_nl: i64 = if le < sn { 1i64 } else { 0i64 }
    let mut k: usize = ls
    let mut in_str: i64 = 0i64
    let mut esc: i64 = 0i64
    let mut found: i64 = 0i64
    let mut else_pos: usize = 0usize
    while k < le {
      let b: u8 = src[k]
      if in_str == 1i64 {
        if esc == 1i64 {
          esc = 0i64
        } else if b == 92u8 {
          esc = 1i64
        } else if b == 34u8 {
          in_str = 0i64
        }
        k = k + 1usize
      } else if b == 34u8 {
        in_str = 1i64
        k = k + 1usize
      } else if b == 47u8 && k + 1usize < le && src[k + 1usize] == 47u8 {
        break
      } else if k + 5usize <= le && src[k] == 101u8 && src[k + 1usize] == 108u8 && src[k + 2usize] == 115u8 && src[k + 3usize] == 101u8 && (src[k + 4usize] == 32u8 || src[k + 4usize] == 9u8) {
        let prev_ok: i64 = if k == ls { 1i64 } else if pp_is_ident_char(src[k - 1usize]) == 0i64 { 1i64 } else { 0i64 }
        if prev_ok == 1i64 {
          found = 1i64
          else_pos = k
          break
        }
        k = k + 1usize
      } else {
        k = k + 1usize
      }
    }
    let mut rewrite: i64 = 0i64
    let mut expr_s: usize = 0usize
    let mut expr_e: usize = 0usize
    let mut had_semi: i64 = 0i64
    if found == 1i64 {
      expr_s = else_pos + 4usize
      while expr_s < le && (src[expr_s] == 32u8 || src[expr_s] == 9u8) {
        expr_s = expr_s + 1usize
      }
      if expr_s < le && src[expr_s] != 123u8 {
        let mut is_else_if: i64 = 0i64
        if expr_s + 3usize <= le && src[expr_s] == 105u8 && src[expr_s + 1usize] == 102u8 && (src[expr_s + 2usize] == 32u8 || src[expr_s + 2usize] == 9u8 || src[expr_s + 2usize] == 40u8) {
          is_else_if = 1i64
        }
        if is_else_if == 0i64 {
          expr_e = le
          while expr_e > expr_s && (src[expr_e - 1usize] == 32u8 || src[expr_e - 1usize] == 9u8 || src[expr_e - 1usize] == 13u8) {
            expr_e = expr_e - 1usize
          }
          if expr_e > expr_s && src[expr_e - 1usize] == 59u8 {
            had_semi = 1i64
            expr_e = expr_e - 1usize
          }
          let mut m: usize = expr_s
          let mut has_comment: i64 = 0i64
          while m + 1usize < expr_e {
            if src[m] == 47u8 && src[m + 1usize] == 47u8 {
              has_comment = 1i64
              break
            }
            m = m + 1usize
          }
          if has_comment == 0i64 && expr_e > expr_s {
            rewrite = 1i64
          }
        }
      }
    }
    if rewrite == 1i64 {
      let mut ii: usize = ls
      while ii < else_pos + 4usize {
        if op >= cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
        out[op] = src[ii]
        op = op + 1usize
        ii = ii + 1usize
      }
      let lit_open: [u8; 3] = [32u8, 123u8, 32u8]
      let lit_close: [u8; 2] = [32u8, 125u8]
      op = pp_copy_lit(&lit_open, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      op = pp_copy_trimmed(src, expr_s, expr_e, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      op = pp_copy_lit(&lit_close, out, op)
      if op > cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      if had_semi == 1i64 {
        if op >= cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
        out[op] = 59u8
        op = op + 1usize
      }
      fixes = fixes + 1i64
    } else {
      let mut j: usize = ls
      while j < le {
        if op >= cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
        out[op] = src[j]
        op = op + 1usize
        j = j + 1usize
      }
    }
    if has_nl == 1i64 {
      if op >= cap { return PatchStats(5i64, 0i64, 0i64, 0i64, 0usize) }
      out[op] = 10u8
      op = op + 1usize
      ls = le + 1usize
    } else {
      ls = sn
    }
  }
  return PatchStats(0i64, fixes, fixes, fixes, op)
}

// ============================================================================
// Path Security Validation, Strip (-p) & Symlink-Escape Guards
// ============================================================================

// Extract raw path from "--- <path>[\t<ts>]" or "+++ <path>[\t<ts>]".
fn extract_header_path_span(diff: &[u8], line_start: usize, line_end: usize, out_start: &mut usize, out_len: &mut usize) -> bool
  requires line_start <= line_end
  requires line_end <= diff.len()
{
  if line_end - line_start < 5usize {
    return false
  }
  let mut ps: usize = line_start + 4usize
  let mut pe: usize = line_end
  if pe > ps && diff[pe - 1usize] == 13u8 {
    pe = pe - 1usize
  }
  // Stop at '\t' (diff -u timestamp delimiter)
  let mut i: usize = ps
  while i < pe {
    if diff[i] == 9u8 {
      pe = i
      break
    }
    i = i + 1usize
  }
  if pe <= ps {
    return false
  }
  *out_start = ps
  *out_len = pe - ps
  return true
}

fn is_dev_null(buf: &[u8], off: usize, len: usize) -> bool
  requires off + len <= buf.len()
{
  return slice_eq_lit(buf, off, len, "/dev/null")
}

// Strict security validator for a patch-header path (before or after -p strip).
// Rejects:
//   - empty paths or >= PATH_MAX_LEN
//   - NUL bytes or ASCII control characters (< 32 or 127)
//   - leading '/' (absolute paths like /etc/passwd)
//   - any '..' path component anywhere (e.g. ../evil, a/../../evil)
// Normalizes repeated '/' and redundant '.' components into `clean`.
fn validate_and_norm_patch_path(
  raw: &[u8],
  roff: usize,
  rlen: usize,
  has_strip: bool,
  strip_n: usize,
  clean: &mut [u8],
  out_clen: &mut usize
) -> bool
  requires roff + rlen <= raw.len()
  requires clean.len() >= PATH_MAX_LEN
{
  if rlen == 0usize || rlen >= PATH_MAX_LEN {
    return false
  }
  // Reject leading '/' BEFORE stripping (blocks --- /etc/passwd even with -p1)
  if raw[roff] == 47u8 || !name_means_the_same_here(raw, roff, rlen) {
    return false
  }
  // Reject NUL, control chars, and any '..' component BEFORE stripping
  let mut i: usize = 0usize
  while i < rlen {
    let b: u8 = raw[roff + i]
    if b < 32u8 || b == 127u8 {
      return false
    }
    i = i + 1usize
  }

  let mut scan: usize = 0usize
  while scan < rlen {
    while scan < rlen && raw[roff + scan] == 47u8 {
      scan = scan + 1usize
    }
    if scan >= rlen {
      break
    }
    let cs: usize = scan
    while scan < rlen && raw[roff + scan] != 47u8 {
      scan = scan + 1usize
    }
    let cl: usize = scan - cs
    if cl == 2usize && raw[roff + cs] == 46u8 && raw[roff + cs + 1usize] == 46u8 {
      return false
    }
  }

  // Apply -p strip_n if specified
  let mut start_idx: usize = 0usize
  if has_strip && strip_n > 0usize {
    let mut stripped: usize = 0usize
    let mut p: usize = 0usize
    while p < rlen && stripped < strip_n {
      if raw[roff + p] == 47u8 {
        while p < rlen && raw[roff + p] == 47u8 {
          p = p + 1usize
        }
        stripped = stripped + 1usize
      } else {
        p = p + 1usize
      }
    }
    if stripped < strip_n || p >= rlen {
      return false
    }
    start_idx = p
  }

  // Normalize remaining components into clean[]
  let mut out_pos: usize = 0usize
  let mut pos: usize = start_idx
  while pos < rlen {
    while pos < rlen && raw[roff + pos] == 47u8 {
      pos = pos + 1usize
    }
    if pos >= rlen {
      break
    }
    let cs: usize = pos
    while pos < rlen && raw[roff + pos] != 47u8 {
      pos = pos + 1usize
    }
    let cl: usize = pos - cs
    if cl == 2usize && raw[roff + cs] == 46u8 && raw[roff + cs + 1usize] == 46u8 {
      return false
    }
    if cl == 1usize && raw[roff + cs] == 46u8 {
      continue
    }
    if out_pos > 0usize {
      if out_pos + 1usize >= PATH_MAX_LEN {
        return false
      }
      clean[out_pos] = 47u8
      out_pos = out_pos + 1usize
    }
    if out_pos + cl >= PATH_MAX_LEN {
      return false
    }
    let mut k: usize = 0usize
    while k < cl {
      clean[out_pos + k] = raw[roff + cs + k]
      k = k + 1usize
    }
    out_pos = out_pos + cl
  }

  if out_pos == 0usize {
    return false
  }
  *out_clen = out_pos
  return true
}

// Verify every existing parent directory component of a relative path is a real
// directory (NEVER a symlink!). Optionally creates missing parent dirs when `create_missing`.
fn verify_safe_parents(
  path: &[u8],
  plen: usize,
  create_missing: bool,
  st: &mut [u8],
  cpath: &mut [u8]
) -> i32
  requires plen <= path.len()
  requires st.len() >= STAT_BUF_SIZE
  requires cpath.len() >= PATH_MAX_LEN
{
  let mut i: usize = 0usize
  while i < plen {
    if path[i] == 47u8 && i > 0usize {
      if i > path.len() { return -1i32 }
      if 0usize + i > path.len() { return -1i32 }
      if do_lstat(path, i, st, cpath) == 0i32 {
        let ftype: u32 = stat_mode(st) & S_IFMT
        if ftype == S_IFLNK {
          err_msg_arg("refusing to traverse symlink parent: ", path, 0usize, i, "")
          return -1i32
        }
        if ftype != S_IFDIR {
          err_msg_arg("parent path is not a directory: ", path, 0usize, i, "")
          return -1i32
        }
      } else if create_missing {
        if do_mkdir(path, i, 493i32, cpath) != 0i32 {
          err_msg_arg("cannot create parent directory: ", path, 0usize, i, "")
          return -1i32
        }
      }
    }
    i = i + 1usize
  }
  return 0i32
}

// Verify target path itself is never a symlink (and if relative, has no symlink parents).
// Sets *out_exists and *out_mode (0644 default if non-existent).
fn check_safe_target(
  path: &[u8],
  plen: usize,
  is_relative: bool,
  st: &mut [u8],
  cpath: &mut [u8],
  out_exists: &mut bool,
  out_mode: &mut i32,
  out_size: &mut usize
) -> i32
  requires plen <= path.len()
  requires st.len() >= STAT_BUF_SIZE
  requires cpath.len() >= PATH_MAX_LEN
{
  if is_relative {
    if verify_safe_parents(path, plen, false, st, cpath) != 0i32 {
      return -1i32
    }
  }
  if do_lstat(path, plen, st, cpath) == 0i32 {
    let mode: u32 = stat_mode(st)
    let ftype: u32 = mode & S_IFMT
    if ftype == S_IFLNK {
      err_msg_arg("refusing to patch symlink target: ", path, 0usize, plen, "")
      return -1i32
    }
    if ftype != S_IFREG {
      err_msg_arg("refusing to patch non-regular file: ", path, 0usize, plen, "")
      return -1i32
    }
    let sz: i64 = stat_size(st)
    if sz < 0i64 || (sz as usize) > MAX_FILE_BYTES {
      err_msg_arg("target file exceeds size limit: ", path, 0usize, plen, "")
      return -1i32
    }
    *out_exists = true
    *out_mode = (mode & 511u32) as i32
    *out_size = sz as usize
    return 0i32
  }
  *out_exists = false
  *out_mode = 420i32
  *out_size = 0usize
  return 0i32
}

// ============================================================================
// Multi-File Unified Diff Section Parser
// ============================================================================

// Parse diff[0..dlen] into up to MAX_FILES sections.
// Fails closed on: binary patches, malformed headers, truncated hunks,
// invalid prefixes, unrecognized garbage, or zero hunks (unless explicit empty create/delete).
fn parse_patch_sections(
  diff: &[u8],
  dlen: usize,
  sec_old_off: &mut [usize],
  sec_old_len: &mut [usize],
  sec_new_off: &mut [usize],
  sec_new_len: &mut [usize],
  sec_diff_start: &mut [usize],
  sec_diff_end: &mut [usize],
  sec_has_hdr: &mut [u8],
  sec_hunks: &mut [usize],
  out_n_sec: &mut usize
) -> i32
  requires dlen <= diff.len()
  requires sec_old_off.len() >= MAX_FILES
  requires sec_old_len.len() >= MAX_FILES
  requires sec_new_off.len() >= MAX_FILES
  requires sec_new_len.len() >= MAX_FILES
  requires sec_diff_start.len() >= MAX_FILES
  requires sec_diff_end.len() >= MAX_FILES
  requires sec_has_hdr.len() >= MAX_FILES
  requires sec_hunks.len() >= MAX_FILES
{
  if dlen == 0usize {
    *out_n_sec = 0usize
    return 0i32
  }

  let mut n_sec: usize = 0usize
  let mut in_sec: bool = false
  let mut cur_old_off: usize = 0usize
  let mut cur_old_len: usize = 0usize
  let mut cur_new_off: usize = 0usize
  let mut cur_new_len: usize = 0usize
  let mut cur_diff_start: usize = 0usize
  let mut cur_has_hdr: u8 = 0u8
  let mut cur_hunks: usize = 0usize
  let mut cur_has_meta: bool = false
  let mut total_hunks: usize = 0usize

  let mut pos: usize = 0usize
  let mut rem_old: usize = 0usize
  let mut rem_new: usize = 0usize

  while pos < dlen {
    let line_s: usize = pos
    let raw: usize = find_nl(diff, line_s)
    let le: usize = if raw < dlen { raw } else { dlen }
    if line_s > le { return -1i32 }
    if le > dlen { return -1i32 }
    if le > diff.len() { return -1i32 }

    // Inside a hunk body?
    if rem_old > 0usize || rem_new > 0usize {
      if le == line_s {
        if rem_old > 0usize && rem_new > 0usize {
          rem_old = rem_old - 1usize
          rem_new = rem_new - 1usize
          pos = next_line_pos_n(diff, le, dlen)
          continue
        }
        err_msg("unexpected blank line inside hunk body")
        return -1i32
      }
      let tag: u8 = diff[line_s]
      if tag == 92u8 {
        pos = next_line_pos_n(diff, le, dlen)
        continue
      }
      if tag == 32u8 {
        if rem_old == 0usize || rem_new == 0usize {
          err_msg("hunk body line count exceeds header")
          return -1i32
        }
        rem_old = rem_old - 1usize
        rem_new = rem_new - 1usize
      } else if tag == 45u8 {
        if rem_old == 0usize {
          err_msg("hunk deletion count exceeds header")
          return -1i32
        }
        rem_old = rem_old - 1usize
      } else if tag == 43u8 {
        if rem_new == 0usize {
          err_msg("hunk addition count exceeds header")
          return -1i32
        }
        rem_new = rem_new - 1usize
      } else {
        err_msg("malformed hunk body line prefix")
        return -1i32
      }
      pos = next_line_pos_n(diff, le, dlen)
      continue
    }

    // Outside hunk body: trailing "\ No newline at end of file" right after hunk end
    if le > line_s && diff[line_s] == 92u8 && cur_hunks > 0usize {
      pos = next_line_pos_n(diff, le, dlen)
      continue
    }

    if le == line_s {
      pos = next_line_pos_n(diff, le, dlen)
      continue
    }

    if is_binary_marker(diff, line_s, le) {
      err_msg("binary patches are not supported")
      return -1i32
    }

    if is_unsupported_git_op(diff, line_s, le) {
      err_msg("git rename/copy patches are not supported")
      return -1i32
    }

    // "diff " starts a new file section
    if slice_starts_with_lit(diff, line_s, le, "diff ") {
      if in_sec {
        if cur_hunks == 0usize && cur_has_hdr == 0u8 {
          err_msg("file section has no hunks or headers")
          return -1i32
        }
        if n_sec >= MAX_FILES {
          err_msg("too many files in patch")
          return -1i32
        }
        sec_old_off[n_sec] = cur_old_off
        sec_old_len[n_sec] = cur_old_len
        sec_new_off[n_sec] = cur_new_off
        sec_new_len[n_sec] = cur_new_len
        sec_diff_start[n_sec] = cur_diff_start
        sec_diff_end[n_sec] = line_s
        sec_has_hdr[n_sec] = cur_has_hdr
        sec_hunks[n_sec] = cur_hunks
        n_sec = n_sec + 1usize
      }
      in_sec = true
      cur_old_off = 0usize
      cur_old_len = 0usize
      cur_new_off = 0usize
      cur_new_len = 0usize
      cur_diff_start = line_s
      cur_has_hdr = 0u8
      cur_hunks = 0usize
      cur_has_meta = true
      pos = next_line_pos_n(diff, le, dlen)
      continue
    }

    // "--- " followed immediately by "+++ " starts (or completes) a file section header
    if starts_with4(diff, line_s, le, 45u8, 45u8, 45u8, 32u8) == 1i64 {
      let next_p: usize = next_line_pos_n(diff, le, dlen)
      if next_p >= dlen {
        err_msg("dangling --- header without +++ header")
        return -1i32
      }
      let nl2_raw: usize = find_nl(diff, next_p)
      let nl2: usize = if nl2_raw < dlen { nl2_raw } else { dlen }
      if next_p > nl2 { return -1i32 }
      if nl2 > dlen { return -1i32 }
      if nl2 > diff.len() { return -1i32 }
      if starts_with4(diff, next_p, nl2, 43u8, 43u8, 43u8, 32u8) == 0i64 {
        err_msg("expected +++ header immediately after --- header")
        return -1i32
      }
      let mut o_off: usize = 0usize
      let mut o_len: usize = 0usize
      let mut n_off: usize = 0usize
      let mut n_len: usize = 0usize
      if !extract_header_path_span(diff, line_s, le, &mut o_off, &mut o_len) ||
         !extract_header_path_span(diff, next_p, nl2, &mut n_off, &mut n_len) {
        err_msg("malformed ---/+++ file header path")
        return -1i32
      }
      // If we already had a section with hunks or headers, close it now
      if in_sec && (cur_hunks > 0usize || cur_has_hdr == 1u8) {
        if n_sec >= MAX_FILES {
          err_msg("too many files in patch")
          return -1i32
        }
        sec_old_off[n_sec] = cur_old_off
        sec_old_len[n_sec] = cur_old_len
        sec_new_off[n_sec] = cur_new_off
        sec_new_len[n_sec] = cur_new_len
        sec_diff_start[n_sec] = cur_diff_start
        sec_diff_end[n_sec] = line_s
        sec_has_hdr[n_sec] = cur_has_hdr
        sec_hunks[n_sec] = cur_hunks
        n_sec = n_sec + 1usize
        cur_diff_start = line_s
        cur_hunks = 0usize
      } else if !in_sec {
        cur_diff_start = line_s
        cur_hunks = 0usize
      }
      in_sec = true
      cur_old_off = o_off
      cur_old_len = o_len
      cur_new_off = n_off
      cur_new_len = n_len
      cur_has_hdr = 1u8
      pos = next_line_pos_n(diff, nl2, dlen)
      continue
    }

    // "@@ " hunk header
    if starts_with3(diff, line_s, le, 64u8, 64u8, 32u8) == 1i64 {
      let hh: HunkHeader = parse_hunk_header(diff, line_s, le)
      if hh.ok == 0i64 {
        err_msg("malformed @@ hunk header")
        return -1i32
      }
      if !in_sec {
        in_sec = true
        cur_old_off = 0usize
        cur_old_len = 0usize
        cur_new_off = 0usize
        cur_new_len = 0usize
        cur_diff_start = line_s
        cur_has_hdr = 0u8
        cur_hunks = 0usize
      }
      rem_old = hh.old_len
      rem_new = hh.new_len
      cur_hunks = cur_hunks + 1usize
      total_hunks = total_hunks + 1usize
      pos = next_line_pos_n(diff, le, dlen)
      continue
    }

    // Other recognized git metadata lines outside hunks
    if is_file_header(diff, line_s, le) == 1i64 {
      if starts_with4(diff, line_s, le, 43u8, 43u8, 43u8, 32u8) == 1i64 {
        err_msg("unexpected +++ header without preceding --- header")
        return -1i32
      }
      if !in_sec {
        in_sec = true
        cur_diff_start = line_s
      }
      cur_has_meta = true
      pos = next_line_pos_n(diff, le, dlen)
      continue
    }

    err_msg("malformed or unrecognized line in patch input")
    return -1i32
  }

  if rem_old > 0usize || rem_new > 0usize {
    err_msg("truncated hunk at end of patch input")
    return -1i32
  }

  if in_sec {
    if n_sec >= MAX_FILES {
      err_msg("too many files in patch")
      return -1i32
    }
    sec_old_off[n_sec] = cur_old_off
    sec_old_len[n_sec] = cur_old_len
    sec_new_off[n_sec] = cur_new_off
    sec_new_len[n_sec] = cur_new_len
    sec_diff_start[n_sec] = cur_diff_start
    sec_diff_end[n_sec] = dlen
    sec_has_hdr[n_sec] = cur_has_hdr
    sec_hunks[n_sec] = cur_hunks
    n_sec = n_sec + 1usize
  }

  if n_sec == 0usize {
    err_msg("no valid unified diff hunks found")
    return -1i32
  }
  if total_hunks == 0usize {
    // Allow 0-hunk patch only if every section is an explicit /dev/null create/delete
    let mut si: usize = 0usize
    while si < n_sec {
      if sec_has_hdr[si] == 0u8 {
        err_msg("no valid unified diff hunks found")
        return -1i32
      }
      let oo: usize = sec_old_off[si]; let ol: usize = sec_old_len[si]
      let no: usize = sec_new_off[si]; let nl: usize = sec_new_len[si]
      if oo + ol > diff.len() { return -1i32 }
      if no + nl > diff.len() { return -1i32 }
      let o_null: bool = is_dev_null(diff, oo, ol)
      let n_null: bool = is_dev_null(diff, no, nl)
      if o_null == n_null {
        err_msg("no valid unified diff hunks found")
        return -1i32
      }
      si = si + 1usize
    }
    let _m: bool = cur_has_meta
  }

  *out_n_sec = n_sec
  return 0i32
}

// Resolve target path for file section `si` into `out_path[0..*out_plen]`.
// Sets *out_is_create, *out_is_delete, *out_is_relative.
fn resolve_section_target(
  diff: &[u8],
  old_off: usize,
  old_len: usize,
  new_off: usize,
  new_len: usize,
  has_hdr: u8,
  has_orig_cli: bool,
  orig_cli: &[u8],
  orig_cli_len: usize,
  has_strip: bool,
  strip_n: usize,
  reverse: bool,
  st: &mut [u8],
  cpath: &mut [u8],
  out_path: &mut [u8],
  out_plen: &mut usize,
  out_is_create: &mut bool,
  out_is_delete: &mut bool,
  out_is_relative: &mut bool
) -> i32
  requires old_off + old_len <= diff.len()
  requires new_off + new_len <= diff.len()
  requires orig_cli_len <= orig_cli.len()
  requires st.len() >= STAT_BUF_SIZE
  requires cpath.len() >= PATH_MAX_LEN
  requires out_path.len() >= PATH_MAX_LEN
{
  *out_is_create = false
  *out_is_delete = false
  *out_is_relative = true

  let mut old_is_null: bool = false
  let mut new_is_null: bool = false
  if has_hdr == 1u8 {
    old_is_null = is_dev_null(diff, old_off, old_len)
    new_is_null = is_dev_null(diff, new_off, new_len)
    if old_is_null && new_is_null {
      err_msg("both --- and +++ headers are /dev/null")
      return -1i32
    }
    if reverse {
      if new_is_null { *out_is_create = true }
      if old_is_null { *out_is_delete = true }
    } else {
      if old_is_null { *out_is_create = true }
      if new_is_null { *out_is_delete = true }
    }
  }

  // Explicit ORIGFILE on CLI overrides header path for single-file patches.
  if has_orig_cli {
    if orig_cli_len == 0usize || orig_cli_len >= PATH_MAX_LEN {
      err_msg("invalid target file path")
      return -1i32
    }
    copy_range(out_path, 0usize, orig_cli, 0usize, orig_cli_len)
    *out_plen = orig_cli_len
    *out_is_relative = orig_cli[0usize] != 47u8
    return 0i32
  }

  if has_hdr == 0u8 {
    err_msg("patch has no ---/+++ file headers and no target file argument")
    return -1i32
  }

  // Validate BOTH non-/dev/null headers so neither can hide traversal/abs escape.
  region r {
    let mut old_clean = alloc<u8>(PATH_MAX_LEN) in r
    let mut new_clean = alloc<u8>(PATH_MAX_LEN) in r
    let mut oclen: usize = 0usize
    let mut nclen: usize = 0usize
    let mut have_old: bool = false
    let mut have_new: bool = false

    // Try with explicit -p if given, else smart -p0 then -p1 for git a/ b/ prefixes
    if !old_is_null {
      if !validate_and_norm_patch_path(diff, old_off, old_len, has_strip, strip_n, old_clean, &mut oclen) {
        err_msg_arg("unsafe or invalid patch path in --- header: ", diff, old_off, old_len, "")
        return -1i32
      }
      have_old = true
    }
    if !new_is_null {
      if !validate_and_norm_patch_path(diff, new_off, new_len, has_strip, strip_n, new_clean, &mut nclen) {
        err_msg_arg("unsafe or invalid patch path in +++ header: ", diff, new_off, new_len, "")
        return -1i32
      }
      have_new = true
    }
    if oclen > old_clean.len() { return -1i32 }
    if 0usize + oclen > old_clean.len() { return -1i32 }
    if 0usize + oclen > out_path.len() { return -1i32 }
    if nclen > new_clean.len() { return -1i32 }
    if 0usize + nclen > new_clean.len() { return -1i32 }
    if 0usize + nclen > out_path.len() { return -1i32 }

    // Pick primary candidate path
    let mut use_new: bool = false
    if !have_old {
      use_new = true
    } else if have_new && !*out_is_delete {
      // If old_clean exists on disk, prefer old_clean; else if new_clean exists, prefer new_clean
      if do_lstat(old_clean, oclen, st, cpath) != 0i32 && do_lstat(new_clean, nclen, st, cpath) == 0i32 {
        use_new = true
      }
    }

    // If -p was NOT given and chosen path does not exist, check git-style a/... b/... strip-1
    if !has_strip && !*out_is_create {
      let mut chosen_exists: bool = false
      if use_new {
        chosen_exists = do_lstat(new_clean, nclen, st, cpath) == 0i32
      } else {
        chosen_exists = do_lstat(old_clean, oclen, st, cpath) == 0i32
      }
      if !chosen_exists {
        let mut alt_clean = alloc<u8>(PATH_MAX_LEN) in r
        let mut alt_len: usize = 0usize
        if have_old && validate_and_norm_patch_path(diff, old_off, old_len, true, 1usize, alt_clean, &mut alt_len) {
          if alt_len <= alt_clean.len() && 0usize + alt_len <= alt_clean.len() && 0usize + alt_len <= out_path.len() {
            if do_lstat(alt_clean, alt_len, st, cpath) == 0i32 {
              copy_range(out_path, 0usize, alt_clean, 0usize, alt_len)
              *out_plen = alt_len
              return 0i32
            }
          }
        }
        if have_new && validate_and_norm_patch_path(diff, new_off, new_len, true, 1usize, alt_clean, &mut alt_len) {
          if alt_len <= alt_clean.len() && 0usize + alt_len <= alt_clean.len() && 0usize + alt_len <= out_path.len() {
            if do_lstat(alt_clean, alt_len, st, cpath) == 0i32 {
              copy_range(out_path, 0usize, alt_clean, 0usize, alt_len)
              *out_plen = alt_len
              return 0i32
            }
          }
        }
      }
    }

    // For creating a new file without -p when git prefix b/... is used, strip b/ if present
    if !has_strip && *out_is_create && use_new && nclen >= 2usize && new_clean[0usize] == 98u8 && new_clean[1usize] == 47u8 {
      let mut alt_clean = alloc<u8>(PATH_MAX_LEN) in r
      let mut alt_len: usize = 0usize
      if validate_and_norm_patch_path(diff, new_off, new_len, true, 1usize, alt_clean, &mut alt_len) {
        if 0usize + alt_len <= alt_clean.len() && 0usize + alt_len <= out_path.len() {
          copy_range(out_path, 0usize, alt_clean, 0usize, alt_len)
          *out_plen = alt_len
          return 0i32
        }
      }
    }

    if use_new {
      copy_range(out_path, 0usize, new_clean, 0usize, nclen)
      *out_plen = nclen
    } else {
      copy_range(out_path, 0usize, old_clean, 0usize, oclen)
      *out_plen = oclen
    }
  }
  return 0i32
}

fn write_reject_hunk(
  rej_path: &[u8],
  rej_len: usize,
  target: &[u8],
  tlen: usize,
  diff: &[u8],
  hstart: usize,
  hend: usize,
  st: &mut [u8],
  cpath: &mut [u8]
)
  requires rej_len <= rej_path.len()
  requires tlen <= target.len()
  requires hstart <= hend
  requires hend <= diff.len()
  requires st.len() >= STAT_BUF_SIZE
  requires cpath.len() >= PATH_MAX_LEN
{
  if rej_len == 0usize || (rej_len == 1usize && rej_path[0usize] == 45u8) {
    return
  }
  if rej_path[0usize] != 47u8 {
    if verify_safe_parents(rej_path, rej_len, false, st, cpath) != 0i32 {
      return
    }
  }
  // Refuse to write reject through a symlink
  let mut exists: bool = false
  if do_lstat(rej_path, rej_len, st, cpath) == 0i32 {
    let ftype: u32 = stat_mode(st) & S_IFMT
    if ftype != S_IFREG {
      err_msg_arg("refusing to write reject to non-regular/symlink path: ", rej_path, 0usize, rej_len, "")
      return
    }
    exists = true
  }
  let fd: i32 = if exists {
    do_open_wo_trunc_nofollow(rej_path, rej_len, cpath)
  } else {
    do_creat(rej_path, rej_len, 420i32, cpath)
  }
  if fd < 0i32 {
    err_msg_arg("cannot open reject file: ", rej_path, 0usize, rej_len, "")
    return
  }
  region r {
    let mut hdr = alloc<u8>(8256usize) in r
    let mut hp: usize = 0usize
    hp = b_push_lit(hdr, hp, "--- ")
    hp = b_push_slice(hdr, hp, target, 0usize, tlen)
    hp = b_push(hdr, hp, 10u8)
    hp = b_push_lit(hdr, hp, "+++ ")
    hp = b_push_slice(hdr, hp, target, 0usize, tlen)
    hp = b_push(hdr, hp, 10u8)
    if 0usize + hp <= hdr.len() {
      let _w1: i32 = write_all_fd(fd, hdr, 0usize, hp)
    }
    if hend > hstart && hstart + (hend - hstart) <= diff.len() {
      let _w2: i32 = write_all_fd(fd, diff, hstart, hend - hstart)
    }
  }
  let _cl: i32 = close_fd(fd)
}

fn commit_output_file(
  out_path: &[u8],
  out_plen: usize,
  is_relative: bool,
  is_stdout: bool,
  is_delete: bool,
  remove_empty: bool,
  orig_exists: bool,
  orig_mode: i32,
  data: &[u8],
  data_len: usize,
  st: &mut [u8],
  cpath: &mut [u8]
) -> i32
  requires out_plen <= out_path.len()
  requires data_len <= data.len()
  requires st.len() >= STAT_BUF_SIZE
  requires cpath.len() >= PATH_MAX_LEN
{
  if is_stdout {
    if data_len > 0usize {
      if write_stdout_bytes(&data[0usize..data_len]) != (data_len as i64) {
        err_msg("failed to write patched output to stdout")
        return -1i32
      }
    }
    return 0i32
  }

  if is_delete || (remove_empty && data_len == 0usize && orig_exists) {
    if is_relative {
      if verify_safe_parents(out_path, out_plen, false, st, cpath) != 0i32 {
        return -1i32
      }
    }
    if do_lstat(out_path, out_plen, st, cpath) == 0i32 {
      if (stat_mode(st) & S_IFMT) != S_IFREG {
        err_msg_arg("refusing to unlink non-regular/symlink target: ", out_path, 0usize, out_plen, "")
        return -1i32
      }
      if do_unlink(out_path, out_plen, cpath) != 0i32 {
        err_msg_arg("failed to remove deleted target file: ", out_path, 0usize, out_plen, "")
        return -1i32
      }
    }
    return 0i32
  }

  if is_relative {
    if verify_safe_parents(out_path, out_plen, true, st, cpath) != 0i32 {
      return -1i32
    }
  }

  // Re-check lstat right before write to close symlink TOCTOU window
  let mut exists_now: bool = false
  if do_lstat(out_path, out_plen, st, cpath) == 0i32 {
    if (stat_mode(st) & S_IFMT) != S_IFREG {
      err_msg_arg("refusing to overwrite non-regular/symlink target: ", out_path, 0usize, out_plen, "")
      return -1i32
    }
    exists_now = true
  }

  let fd: i32 = if exists_now {
    do_open_wo_trunc_nofollow(out_path, out_plen, cpath)
  } else {
    do_creat(out_path, out_plen, orig_mode, cpath)
  }
  if fd < 0i32 {
    err_msg_arg("cannot open target file for writing: ", out_path, 0usize, out_plen, "")
    return -1i32
  }
  let wrc: i32 = write_all_fd(fd, data, 0usize, data_len)
  if wrc == 0i32 && orig_exists {
    let _cm: i32 = fchmod_fd(fd, orig_mode as u32)
  }
  let crc: i32 = close_fd(fd)
  if wrc != 0i32 || crc != 0i32 {
    err_msg_arg("write error on target file: ", out_path, 0usize, out_plen, "")
    return -1i32
  }
  return 0i32
}

// Execute pass (commit=false validates only; commit=true writes output & emits progress).
fn run_patch_pass(
  diff: &[u8],
  n_sec: usize,
  sec_old_off: &[usize],
  sec_old_len: &[usize],
  sec_new_off: &[usize],
  sec_new_len: &[usize],
  sec_diff_start: &[usize],
  sec_diff_end: &[usize],
  sec_has_hdr: &[u8],
  has_orig_cli: bool,
  orig_cli: &[u8],
  orig_cli_len: usize,
  has_out_cli: bool,
  out_cli: &[u8],
  out_cli_len: usize,
  has_rej_cli: bool,
  rej_cli: &[u8],
  rej_cli_len: usize,
  has_strip: bool,
  strip_n: usize,
  reverse: bool,
  dry_run: bool,
  remove_empty: bool,
  silent: bool,
  max_churn: i64,
  do_commit: bool
) -> i32
  requires n_sec <= sec_old_off.len()
  requires n_sec <= sec_old_len.len()
  requires n_sec <= sec_new_off.len()
  requires n_sec <= sec_new_len.len()
  requires n_sec <= sec_diff_start.len()
  requires n_sec <= sec_diff_end.len()
  requires n_sec <= sec_has_hdr.len()
  requires orig_cli_len <= orig_cli.len()
  requires out_cli_len <= out_cli.len()
  requires rej_cli_len <= rej_cli.len()
{
  let out_is_stdout: bool = has_out_cli && out_cli_len == 1usize && out_cli[0usize] == 45u8
  let mut remaining_churn: i64 = max_churn

  let mut si: usize = 0usize
  while si < n_sec {
    region fr {
      let mut st = alloc<u8>(STAT_BUF_SIZE) in fr
      let mut cpath = alloc<u8>(PATH_MAX_LEN) in fr
      let mut target = alloc<u8>(PATH_MAX_LEN) in fr
      let mut tlen: usize = 0usize
      let mut is_create: bool = false
      let mut is_delete: bool = false
      let mut is_rel: bool = true

      let o_off: usize = sec_old_off[si]
      let o_len: usize = sec_old_len[si]
      let n_off: usize = sec_new_off[si]
      let n_len: usize = sec_new_len[si]
      let d_s: usize = sec_diff_start[si]
      let d_e: usize = sec_diff_end[si]
      if o_off + o_len > diff.len() || n_off + n_len > diff.len() || d_s > d_e || d_e > diff.len() {
        err_msg("internal section range error")
        return 1i32
      }

      if resolve_section_target(
        diff, o_off, o_len, n_off, n_len, sec_has_hdr[si],
        has_orig_cli, orig_cli, orig_cli_len,
        has_strip, strip_n, reverse,
        st, cpath, target, &mut tlen, &mut is_create, &mut is_delete, &mut is_rel
      ) != 0i32 {
        return 1i32
      }
      if tlen > target.len() { return 1i32 }
      if 0usize + tlen > target.len() { return 1i32 }

      let mut exists: bool = false
      let mut orig_mode: i32 = 420i32
      let mut orig_size: usize = 0usize
      if check_safe_target(target, tlen, is_rel, st, cpath, &mut exists, &mut orig_mode, &mut orig_size) != 0i32 {
        return 1i32
      }

      if is_create {
        if exists && orig_size > 0usize {
          err_msg_arg("refusing to create over non-empty existing file: ", target, 0usize, tlen, "")
          return 1i32
        }
      } else {
        if !exists {
          err_msg_arg("target file not found: ", target, 0usize, tlen, "")
          return 1i32
        }
      }

      // Read source file bytes (or empty if creating a new file)
      let src_alloc: usize = if orig_size == 0usize { 1usize } else { orig_size }
      let mut src_buf = alloc<u8>(src_alloc) in fr
      let mut src_len: usize = 0usize
      if !is_create && orig_size > 0usize {
        let sfd: i32 = do_open_ro(target, tlen, true, cpath)
        if sfd < 0i32 {
          err_msg_arg("cannot open target file: ", target, 0usize, tlen, "")
          return 1i32
        }
        if orig_size > src_buf.len() {
          let _cl: i32 = close_fd(sfd)
          return 1i32
        }
        let rrc: i32 = read_fd_all(sfd, src_buf, orig_size, &mut src_len)
        let _cl: i32 = close_fd(sfd)
        if rrc != 0i32 || src_len != orig_size {
          err_msg_arg("failed to read target file: ", target, 0usize, tlen, "")
          return 1i32
        }
      }

      let sec_dlen: usize = d_e - d_s
      let out_cap: usize = src_len + sec_dlen + 64usize
      let mut out_buf = alloc<u8>(out_cap) in fr
      if src_len > src_buf.len() { return 1i32 }
      let det: ApplyDetail = apply_unified_diff_detail(
        src_buf, src_len, diff, d_s, d_e, out_buf, remaining_churn, reverse
      )
      if det.status != 0i64 {
        let fhs: usize = det.fail_hunk_start
        let fhe: usize = det.fail_hunk_end
        if has_rej_cli && fhs <= fhe && fhe <= diff.len() {
          write_reject_hunk(rej_cli, rej_cli_len, target, tlen, diff, fhs, fhe, st, cpath)
        }
        err_hunk_fail(det.status, det.fail_hunk_num, target, tlen)
        return 1i32
      }
      let d_olen: usize = det.out_len
      if d_olen > out_buf.len() { return 1i32 }
      if is_delete && d_olen != 0usize {
        err_msg_arg("deletion patch did not empty target file: ", target, 0usize, tlen, "")
        return 1i32
      }

      let used_churn: i64 = det.added + det.deleted
      if used_churn > remaining_churn {
        err_hunk_fail(4i64, det.hunks, target, tlen)
        return 1i32
      }
      remaining_churn = remaining_churn - used_churn

      if do_commit {
        if dry_run {
          if !silent && !out_is_stdout {
            stdout_patching("checking file ", target, tlen)
          }
        } else {
          if has_out_cli {
            let out_rel: bool = out_cli_len > 0usize && out_cli[0usize] != 47u8
            if commit_output_file(
              out_cli, out_cli_len, out_rel, out_is_stdout, false, false,
              false, orig_mode, out_buf, d_olen, st, cpath
            ) != 0i32 {
              return 1i32
            }
          } else {
            if commit_output_file(
              target, tlen, is_rel, false, is_delete, remove_empty,
              exists, orig_mode, out_buf, d_olen, st, cpath
            ) != 0i32 {
              return 1i32
            }
          }
          if !silent && !out_is_stdout {
            stdout_patching("patching file ", target, tlen)
          }
        }
      }
    }
    si = si + 1usize
  }
  return 0i32
}

// ============================================================================
// Built-In Runtime Fail-Closed Self-Test Suite (100% Coverage, 0 Unproven!)
// ============================================================================

fn test_01_single_hunk_replace() -> i64 {
  let src: [u8; 6] = [97u8, 10u8, 98u8, 10u8, 99u8, 10u8]
  let diff: [u8; 28] = [
    64u8, 64u8, 32u8, 45u8, 49u8, 44u8, 51u8, 32u8, 43u8, 49u8, 44u8, 51u8, 32u8, 64u8, 64u8, 10u8,
    32u8, 97u8, 10u8,
    45u8, 98u8, 10u8,
    43u8, 66u8, 10u8,
    32u8, 99u8, 10u8
  ]
  let expect: [u8; 6] = [97u8, 10u8, 66u8, 10u8, 99u8, 10u8]
  let mut out: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let st: PatchStats = apply_unified_diff(&src, &diff, &mut out, 4i64)
  if st.status != 0i64 { return 101i64 }
  if st.hunks != 1i64 { return 102i64 }
  if st.added != 1i64 { return 103i64 }
  if st.deleted != 1i64 { return 104i64 }
  if st.out_len != 6usize { return 105i64 }
  if bytes_eq_n(&out, &expect, st.out_len) != 1i64 { return 106i64 }
  return 0i64
}

fn test_02_context_mismatch_rejected() -> i64 {
  let src: [u8; 6] = [97u8, 10u8, 120u8, 10u8, 99u8, 10u8]
  let diff: [u8; 28] = [
    64u8, 64u8, 32u8, 45u8, 49u8, 44u8, 51u8, 32u8, 43u8, 49u8, 44u8, 51u8, 32u8, 64u8, 64u8, 10u8,
    32u8, 97u8, 10u8,
    45u8, 98u8, 10u8,
    43u8, 66u8, 10u8,
    32u8, 99u8, 10u8
  ]
  let mut out: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let st: PatchStats = apply_unified_diff(&src, &diff, &mut out, 4i64)
  if st.status != 2i64 { return 201i64 }
  return 0i64
}

fn test_03_churn_budget_rejected() -> i64 {
  let src: [u8; 6] = [97u8, 10u8, 98u8, 10u8, 99u8, 10u8]
  let diff: [u8; 28] = [
    64u8, 64u8, 32u8, 45u8, 49u8, 44u8, 51u8, 32u8, 43u8, 49u8, 44u8, 51u8, 32u8, 64u8, 64u8, 10u8,
    32u8, 97u8, 10u8,
    45u8, 98u8, 10u8,
    43u8, 66u8, 10u8,
    32u8, 99u8, 10u8
  ]
  let mut out: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let st: PatchStats = apply_unified_diff(&src, &diff, &mut out, 1i64)
  if st.status != 4i64 { return 301i64 }
  return 0i64
}

fn test_04_multi_hunk_patch() -> i64 {
  let src: [u8; 10] = [49u8, 10u8, 50u8, 10u8, 51u8, 10u8, 52u8, 10u8, 53u8, 10u8]
  let diff: [u8; 44] = [
    64u8, 64u8, 32u8, 45u8, 49u8, 44u8, 49u8, 32u8, 43u8, 49u8, 44u8, 49u8, 32u8, 64u8, 64u8, 10u8,
    45u8, 49u8, 10u8,
    43u8, 65u8, 10u8,
    64u8, 64u8, 32u8, 45u8, 52u8, 44u8, 49u8, 32u8, 43u8, 52u8, 44u8, 49u8, 32u8, 64u8, 64u8, 10u8,
    45u8, 52u8, 10u8,
    43u8, 68u8, 10u8
  ]
  let expect: [u8; 10] = [65u8, 10u8, 50u8, 10u8, 51u8, 10u8, 68u8, 10u8, 53u8, 10u8]
  let mut out: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let st: PatchStats = apply_unified_diff(&src, &diff, &mut out, 8i64)
  if st.status != 0i64 { return 401i64 }
  if st.hunks != 2i64 { return 402i64 }
  if st.added != 2i64 { return 403i64 }
  if st.deleted != 2i64 { return 404i64 }
  if bytes_eq_n(&out, &expect, st.out_len) != 1i64 { return 405i64 }
  return 0i64
}

fn test_05_header_and_count_errors() -> i64 {
  let src: [u8; 4] = [97u8, 10u8, 98u8, 10u8]
  let bad_hdr: [u8; 5] = [120u8, 121u8, 122u8, 10u8, 10u8]
  let mut out: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let st1: PatchStats = apply_unified_diff(&src, &bad_hdr, &mut out, 4i64)
  if st1.status != 1i64 { return 501i64 }
  let bad_cnt: [u8; 22] = [
    64u8, 64u8, 32u8, 45u8, 49u8, 44u8, 50u8, 32u8, 43u8, 49u8, 44u8, 50u8, 32u8, 64u8, 64u8, 10u8,
    45u8, 97u8, 10u8,
    43u8, 65u8, 10u8
  ]
  let st2: PatchStats = apply_unified_diff(&src, &bad_cnt, &mut out, 4i64)
  if st2.status != 7i64 { return 502i64 }
  return 0i64
}

fn test_06_emit_and_roundtrip_replace() -> i64 {
  let old_b: [u8; 6] = [97u8, 10u8, 98u8, 10u8, 99u8, 10u8]
  let new_b: [u8; 6] = [97u8, 10u8, 66u8, 10u8, 99u8, 10u8]
  let mut diff_buf: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let ds: DiffStats = emit_unified_diff(&old_b, &new_b, &mut diff_buf)
  if ds.status != 0i64 { return 601i64 }
  if ds.hunks != 1i64 { return 602i64 }
  if ds.added != 1i64 { return 603i64 }
  if ds.deleted != 1i64 { return 604i64 }
  if ds.out_len != 28usize { return 605i64 }
  let mut patched: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let ps: PatchStats = apply_unified_diff_n(&old_b, &diff_buf, ds.out_len, &mut patched, 4i64)
  if ps.status != 0i64 { return 606i64 }
  if bytes_eq_n(&patched, &new_b, ps.out_len) != 1i64 { return 607i64 }
  return 0i64
}

fn test_07_emit_and_roundtrip_insert_delete() -> i64 {
  let old_b: [u8; 4] = [97u8, 10u8, 99u8, 10u8]
  let new_b: [u8; 8] = [97u8, 10u8, 98u8, 10u8, 100u8, 10u8, 99u8, 10u8]
  let mut diff_buf: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let ds1: DiffStats = emit_unified_diff(&old_b, &new_b, &mut diff_buf)
  if ds1.status != 0i64 { return 701i64 }
  if ds1.added != 2i64 { return 702i64 }
  if ds1.deleted != 0i64 { return 703i64 }
  let mut p1: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let ps1: PatchStats = apply_unified_diff_n(&old_b, &diff_buf, ds1.out_len, &mut p1, 4i64)
  if ps1.status != 0i64 { return 704i64 }
  if bytes_eq_n(&p1, &new_b, ps1.out_len) != 1i64 { return 705i64 }
  let ds2: DiffStats = emit_unified_diff(&new_b, &old_b, &mut diff_buf)
  if ds2.status != 0i64 { return 706i64 }
  if ds2.added != 0i64 { return 707i64 }
  if ds2.deleted != 2i64 { return 708i64 }
  let mut p2: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let ps2: PatchStats = apply_unified_diff_n(&new_b, &diff_buf, ds2.out_len, &mut p2, 4i64)
  if ps2.status != 0i64 { return 709i64 }
  if bytes_eq_n(&p2, &old_b, ps2.out_len) != 1i64 { return 710i64 }
  return 0i64
}

fn test_08_emit_identical_returns_status_2() -> i64 {
  let a: [u8; 6] = [97u8, 10u8, 98u8, 10u8, 99u8, 10u8]
  let mut diff_buf: [u8; 64] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let ds: DiffStats = emit_unified_diff(&a, &a, &mut diff_buf)
  if ds.status != 2i64 { return 801i64 }
  if ds.out_len != 0usize { return 802i64 }
  return 0i64
}

fn test_09_emit_unequal_multi_hunk_roundtrip() -> i64 {
  let old_b: [u8; 12] = [49u8, 10u8, 50u8, 10u8, 51u8, 10u8, 52u8, 10u8, 53u8, 10u8, 54u8, 10u8]
  let new_b: [u8; 16] = [49u8, 10u8, 50u8, 10u8, 88u8, 10u8, 89u8, 10u8, 51u8, 10u8, 52u8, 10u8, 53u8, 10u8, 90u8, 10u8]
  region r {
    let mut diff_buf = alloc<u8>(128usize) in r
    let ds: DiffStats = emit_unified_diff(&old_b, &new_b, diff_buf)
    if ds.status != 0i64 { return 901i64 }
    if ds.hunks != 2i64 { return 902i64 }
    if ds.added != 3i64 { return 903i64 }
    if ds.deleted != 1i64 { return 904i64 }
    let mut patched = alloc<u8>(64usize) in r
    let ps: PatchStats = apply_unified_diff_n(&old_b, diff_buf, ds.out_len, patched, 8i64)
    if ps.status != 0i64 { return 905i64 }
    if bytes_eq_n(patched, &new_b, ps.out_len) != 1i64 { return 906i64 }
  }
  return 0i64
}

fn test_10_emit_delete_tail_no_newline_roundtrip() -> i64 {
  let old_b: [u8; 11] = [97u8, 10u8, 98u8, 10u8, 99u8, 10u8, 100u8, 10u8, 101u8, 10u8, 102u8]
  let new_b: [u8; 3] = [98u8, 10u8, 99u8]
  region r {
    let mut diff_buf = alloc<u8>(256usize) in r
    let ds: DiffStats = emit_unified_diff(&old_b, &new_b, diff_buf)
    if ds.status != 0i64 { return 1001i64 }
    if ds.hunks != 2i64 { return 1002i64 }
    let mut out = alloc<u8>(64usize) in r
    let ps: PatchStats = apply_unified_diff_n(&old_b, diff_buf, ds.out_len, out, 16i64)
    if ps.status != 0i64 { return 1003i64 }
    if ps.out_len != 3usize { return 1004i64 }
    if bytes_eq_n(out, &new_b, 3usize) != 1i64 { return 1005i64 }
  }
  return 0i64
}

fn test_11_splice_byte_span_surgical() -> i64 {
  let src: [u8; 20] = [102u8, 110u8, 32u8, 97u8, 40u8, 41u8, 123u8, 49u8, 125u8, 10u8, 102u8, 110u8, 32u8, 98u8, 40u8, 41u8, 123u8, 50u8, 125u8, 10u8]
  let repl: [u8; 6] = [120u8, 123u8, 52u8, 50u8, 125u8, 121u8]
  let expect: [u8; 21] = [102u8, 110u8, 32u8, 97u8, 40u8, 41u8, 123u8, 52u8, 50u8, 125u8, 10u8, 102u8, 110u8, 32u8, 98u8, 40u8, 41u8, 123u8, 50u8, 125u8, 10u8]
  region r {
    let mut out = alloc<u8>(32usize) in r
    let ps: PatchStats = splice_byte_span_n(&src, 6usize, 9usize, &repl, 1usize, 5usize, out)
    if ps.status != 0i64 { return 1101i64 }
    if ps.hunks != 1i64 { return 1102i64 }
    if ps.added != 1i64 { return 1103i64 }
    if ps.deleted != 1i64 { return 1104i64 }
    if ps.out_len != 21usize { return 1105i64 }
    if bytes_eq_n(out, &expect, 21usize) != 1i64 { return 1106i64 }
  }
  return 0i64
}

fn test_12_splice_byte_span_rejects_bad_span_and_overflow() -> i64 {
  let src: [u8; 6] = [97u8, 98u8, 99u8, 100u8, 101u8, 102u8]
  let repl: [u8; 4] = [49u8, 50u8, 51u8, 52u8]
  let mut out: [u8; 6] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let bad1: PatchStats = splice_byte_span_n(&src, 4usize, 2usize, &repl, 0usize, 2usize, &mut out)
  if bad1.status != 1i64 { return 1201i64 }
  let bad2: PatchStats = splice_byte_span_n(&src, 0usize, 8usize, &repl, 0usize, 2usize, &mut out)
  if bad2.status != 1i64 { return 1202i64 }
  let bad3: PatchStats = splice_byte_span_n(&src, 1usize, 2usize, &repl, 3usize, 2usize, &mut out)
  if bad3.status != 1i64 { return 1203i64 }
  let ovf: PatchStats = splice_byte_span_n(&src, 1usize, 2usize, &repl, 0usize, 4usize, &mut out)
  if ovf.status != 5i64 { return 1204i64 }
  return 0i64
}

fn test_13_rewrite_bare_u_suffix_to_u32() -> i64 {
  let src_s: [u8; 49] = [
    108u8, 101u8, 116u8, 32u8, 120u8, 61u8, 48u8, 120u8, 49u8, 48u8, 117u8, 59u8, 32u8,
    108u8, 101u8, 116u8, 32u8, 121u8, 61u8, 49u8, 117u8, 51u8, 50u8, 59u8, 32u8,
    108u8, 101u8, 116u8, 32u8, 115u8, 61u8, 34u8, 50u8, 117u8, 34u8, 59u8, 32u8,
    47u8, 47u8, 32u8, 51u8, 117u8, 10u8, 49u8, 117u8, 59u8, 97u8, 49u8, 117u8
  ]
  let exp_s: [u8; 53] = [
    108u8, 101u8, 116u8, 32u8, 120u8, 61u8, 48u8, 120u8, 49u8, 48u8, 117u8, 51u8, 50u8, 59u8, 32u8,
    108u8, 101u8, 116u8, 32u8, 121u8, 61u8, 49u8, 117u8, 51u8, 50u8, 59u8, 32u8,
    108u8, 101u8, 116u8, 32u8, 115u8, 61u8, 34u8, 50u8, 117u8, 34u8, 59u8, 32u8,
    47u8, 47u8, 32u8, 51u8, 117u8, 10u8, 49u8, 117u8, 51u8, 50u8, 59u8, 97u8, 49u8, 117u8
  ]
  region r {
    let mut out = alloc<u8>(64usize) in r
    let ps: PatchStats = rewrite_bare_u_suffix_to_u32(&src_s, out)
    if ps.status != 0i64 { return 1301i64 }
    if ps.hunks != 2i64 { return 1302i64 }
    if ps.out_len != 53usize { return 1303i64 }
    if bytes_eq_n(out, &exp_s, 53usize) != 1i64 { return 1304i64 }
  }
  return 0i64
}

fn test_14_insert_let_mut_shadow_for_param() -> i64 {
  let src_s: [u8; 17] = [102u8, 110u8, 32u8, 102u8, 40u8, 120u8, 58u8, 105u8, 54u8, 52u8, 41u8, 123u8, 120u8, 61u8, 49u8, 59u8, 125u8]
  let param: [u8; 1] = [120u8]
  let exp_s: [u8; 36] = [
    102u8, 110u8, 32u8, 102u8, 40u8, 120u8, 58u8, 105u8, 54u8, 52u8, 41u8, 123u8,
    10u8, 32u8, 32u8, 32u8, 32u8, 108u8, 101u8, 116u8, 32u8, 109u8, 117u8, 116u8, 32u8, 120u8, 32u8, 61u8, 32u8, 120u8, 59u8,
    120u8, 61u8, 49u8, 59u8, 125u8
  ]
  region r {
    let mut out = alloc<u8>(64usize) in r
    let ps: PatchStats = insert_let_mut_shadow_for_param(&src_s, 11usize, &param, out)
    if ps.status != 0i64 { return 1401i64 }
    if ps.hunks != 1i64 { return 1402i64 }
    if ps.added != 1i64 { return 1403i64 }
    if ps.deleted != 0i64 { return 1404i64 }
    if ps.out_len != 36usize { return 1405i64 }
    if bytes_eq_n(out, &exp_s, 36usize) != 1i64 { return 1406i64 }
    let bad: PatchStats = insert_let_mut_shadow_for_param(&src_s, 0usize, &param, out)
    if bad.status != 1i64 { return 1407i64 }
  }
  return 0i64
}

fn test_15_normalize_fullwidth_punct() -> i64 {
  let src_s: [u8; 32] = [
    102u8, 40u8, 41u8, 239u8, 188u8, 155u8, 32u8,
    34u8, 239u8, 188u8, 155u8, 34u8, 32u8,
    47u8, 47u8, 32u8, 239u8, 188u8, 155u8, 10u8,
    239u8, 188u8, 136u8, 49u8, 239u8, 188u8, 137u8,
    227u8, 128u8, 128u8, 59u8, 10u8
  ]
  let exp_full: [u8; 24] = [
    102u8, 40u8, 41u8, 59u8, 32u8,
    34u8, 239u8, 188u8, 155u8, 34u8, 32u8,
    47u8, 47u8, 32u8, 239u8, 188u8, 155u8, 10u8,
    40u8, 49u8, 41u8,
    32u8, 59u8, 10u8
  ]
  region r {
    let mut out = alloc<u8>(64usize) in r
    let ps: PatchStats = normalize_fullwidth_punct(&src_s, out)
    if ps.status != 0i64 { return 1501i64 }
    if ps.hunks != 4i64 { return 1502i64 }
    if ps.out_len != 24usize { return 1503i64 }
    if bytes_eq_n(out, &exp_full, 24usize) != 1i64 { return 1504i64 }
  }
  return 0i64
}

fn test_16_rewrite_simple_ternary() -> i64 {
  let s1: [u8; 23] = [
    108u8, 101u8, 116u8, 32u8, 109u8, 32u8, 61u8, 32u8, 97u8, 32u8, 61u8, 61u8, 32u8, 48u8, 32u8, 63u8, 32u8, 49u8, 32u8, 58u8, 32u8, 50u8, 59u8
  ]
  let e1: [u8; 35] = [
    108u8, 101u8, 116u8, 32u8, 109u8, 32u8, 61u8, 32u8,
    105u8, 102u8, 32u8, 97u8, 32u8, 61u8, 61u8, 32u8, 48u8, 32u8, 123u8, 32u8, 49u8, 32u8, 125u8, 32u8,
    101u8, 108u8, 115u8, 101u8, 32u8, 123u8, 32u8, 50u8, 32u8, 125u8, 59u8
  ]
  let s2: [u8; 24] = [
    120u8, 32u8, 61u8, 32u8, 120u8, 32u8, 43u8, 32u8, 40u8, 116u8, 32u8, 62u8, 61u8, 32u8, 48u8, 32u8, 63u8, 32u8, 49u8, 32u8, 58u8, 32u8, 48u8, 41u8
  ]
  let e2: [u8; 36] = [
    120u8, 32u8, 61u8, 32u8, 120u8, 32u8, 43u8, 32u8, 40u8,
    105u8, 102u8, 32u8, 116u8, 32u8, 62u8, 61u8, 32u8, 48u8, 32u8, 123u8, 32u8, 49u8, 32u8, 125u8, 32u8,
    101u8, 108u8, 115u8, 101u8, 32u8, 123u8, 32u8, 48u8, 32u8, 125u8, 41u8
  ]
  region r {
    let mut o1 = alloc<u8>(64usize) in r
    let p1: PatchStats = rewrite_simple_ternary(&s1, o1)
    if p1.status != 0i64 { return 1601i64 }
    if p1.hunks != 1i64 { return 1602i64 }
    if p1.out_len != 35usize { return 1603i64 }
    if bytes_eq_n(o1, &e1, 35usize) != 1i64 { return 1604i64 }
    let mut o2 = alloc<u8>(64usize) in r
    let p2: PatchStats = rewrite_simple_ternary(&s2, o2)
    if p2.status != 0i64 { return 1605i64 }
    if p2.hunks != 1i64 { return 1606i64 }
    if p2.out_len != 36usize { return 1607i64 }
    if bytes_eq_n(o2, &e2, 36usize) != 1i64 { return 1608i64 }
  }
  return 0i64
}

fn test_17_insert_byte_at_line_col() -> i64 {
  let src_s: [u8; 20] = [
    102u8, 110u8, 32u8, 109u8, 40u8, 41u8, 123u8, 10u8,
    32u8, 32u8, 102u8, 40u8, 91u8, 49u8, 93u8, 41u8, 59u8, 10u8,
    125u8, 10u8
  ]
  let exp_s: [u8; 21] = [
    102u8, 110u8, 32u8, 109u8, 40u8, 41u8, 123u8, 10u8,
    32u8, 32u8, 102u8, 40u8, 38u8, 91u8, 49u8, 93u8, 41u8, 59u8, 10u8,
    125u8, 10u8
  ]
  region r {
    let mut out = alloc<u8>(32usize) in r
    let ps: PatchStats = insert_byte_at_line_col(&src_s, 2usize, 5usize, 38u8, out)
    if ps.status != 0i64 { return 1701i64 }
    if ps.out_len != 21usize { return 1702i64 }
    if bytes_eq_n(out, &exp_s, 21usize) != 1i64 { return 1703i64 }
    let bad: PatchStats = insert_byte_at_line_col(&src_s, 9usize, 1usize, 38u8, out)
    if bad.status != 1i64 { return 1704i64 }
  }
  return 0i64
}

fn test_18_rewrite_postfix_if_else() -> i64 {
  let s1: [u8; 28] = [
    32u8, 32u8, 114u8, 101u8, 116u8, 117u8, 114u8, 110u8, 32u8, 97u8, 32u8,
    105u8, 102u8, 32u8, 120u8, 32u8, 60u8, 32u8, 49u8, 32u8,
    101u8, 108u8, 115u8, 101u8, 32u8, 45u8, 49u8, 10u8
  ]
  let e1: [u8; 45] = [
    32u8, 32u8, 105u8, 102u8, 32u8, 120u8, 32u8, 60u8, 32u8, 49u8, 32u8, 123u8, 32u8,
    114u8, 101u8, 116u8, 117u8, 114u8, 110u8, 32u8, 97u8, 59u8, 32u8, 125u8, 32u8,
    101u8, 108u8, 115u8, 101u8, 32u8, 123u8, 32u8,
    114u8, 101u8, 116u8, 117u8, 114u8, 110u8, 32u8, 45u8, 49u8, 59u8, 32u8, 125u8, 10u8
  ]
  let s2: [u8; 28] = [
    114u8, 101u8, 116u8, 117u8, 114u8, 110u8, 32u8, 105u8, 102u8, 32u8, 120u8, 32u8,
    123u8, 32u8, 49u8, 32u8, 125u8, 32u8, 101u8, 108u8, 115u8, 101u8, 32u8, 123u8, 32u8, 50u8, 32u8, 125u8
  ]
  region r {
    let mut o1 = alloc<u8>(64usize) in r
    let p1: PatchStats = rewrite_postfix_if_else(&s1, o1)
    if p1.status != 0i64 { return 1801i64 }
    if p1.hunks != 1i64 { return 1802i64 }
    if p1.out_len != 45usize { return 1803i64 }
    if bytes_eq_n(o1, &e1, 45usize) != 1i64 { return 1804i64 }
    let mut o2 = alloc<u8>(64usize) in r
    let p2: PatchStats = rewrite_postfix_if_else(&s2, o2)
    if p2.status != 0i64 { return 1805i64 }
    if p2.hunks != 0i64 { return 1806i64 }
    if p2.out_len != 28usize { return 1807i64 }
    if bytes_eq_n(o2, &s2, 28usize) != 1i64 { return 1808i64 }
  }
  return 0i64
}

fn test_19_wrap_else_expr_in_braces() -> i64 {
  let s1: [u8; 19] = [
    105u8, 102u8, 32u8, 97u8, 32u8, 123u8, 32u8, 49u8, 32u8, 125u8, 32u8,
    101u8, 108u8, 115u8, 101u8, 32u8, 48u8, 59u8, 10u8
  ]
  let e1: [u8; 23] = [
    105u8, 102u8, 32u8, 97u8, 32u8, 123u8, 32u8, 49u8, 32u8, 125u8, 32u8,
    101u8, 108u8, 115u8, 101u8, 32u8, 123u8, 32u8, 48u8, 32u8, 125u8, 59u8, 10u8
  ]
  let s2: [u8; 26] = [
    105u8, 102u8, 32u8, 97u8, 32u8, 123u8, 32u8, 49u8, 32u8, 125u8, 32u8,
    101u8, 108u8, 115u8, 101u8, 32u8, 105u8, 102u8, 32u8, 98u8, 32u8, 123u8, 32u8, 50u8, 32u8, 125u8
  ]
  region r {
    let mut o1 = alloc<u8>(64usize) in r
    let p1: PatchStats = wrap_else_expr_in_braces(&s1, o1)
    if p1.status != 0i64 { return 1901i64 }
    if p1.hunks != 1i64 { return 1902i64 }
    if p1.out_len != 23usize { return 1903i64 }
    if bytes_eq_n(o1, &e1, 23usize) != 1i64 { return 1904i64 }
    let mut o2 = alloc<u8>(64usize) in r
    let p2: PatchStats = wrap_else_expr_in_braces(&s2, o2)
    if p2.status != 0i64 { return 1905i64 }
    if p2.hunks != 0i64 { return 1906i64 }
    if p2.out_len != 26usize { return 1907i64 }
    if bytes_eq_n(o2, &s2, 26usize) != 1i64 { return 1908i64 }
  }
  return 0i64
}

fn test_20_hunk_triple_dash_and_u0_insert() -> i64 {
  region r {
    // Test deleting "-- old" (appears as "--- old" inside hunk!) and adding "++ new" ("+++ new")
    let mut src = alloc<u8>(64usize) in r
    let mut sp: usize = b_push_lit(src, 0usize, "a\n-- old\nc\n")
    let mut diff = alloc<u8>(128usize) in r
    let mut dp: usize = b_push_lit(diff, 0usize, "@@ -1,3 +1,3 @@\n a\n--- old\n+++ new\n c\n")
    let mut exp = alloc<u8>(64usize) in r
    let ep: usize = b_push_lit(exp, 0usize, "a\n++ new\nc\n")
    let mut out = alloc<u8>(128usize) in r
    if sp > src.len() { return 2001i64 }
    if dp > diff.len() { return 2001i64 }
    let det: ApplyDetail = apply_unified_diff_detail(src, sp, diff, 0usize, dp, out, 8i64, false)
    if det.status != 0i64 { return 2001i64 }
    let ol1: usize = det.out_len
    if ol1 != ep { return 2002i64 }
    if 0usize + ol1 > out.len() { return 2002i64 }
    if 0usize + ep > exp.len() { return 2002i64 }
    if !slices_eq(out, 0usize, ol1, exp, 0usize, ep) { return 2002i64 }

    // Test diff -U0 pure insertion after line 2: @@ -2,0 +3,1 @@
    sp = b_push_lit(src, 0usize, "a\nb\nc\n")
    dp = b_push_lit(diff, 0usize, "@@ -2,0 +3,1 @@\n+X\n")
    let ep2: usize = b_push_lit(exp, 0usize, "a\nb\nX\nc\n")
    if sp > src.len() { return 2003i64 }
    if dp > diff.len() { return 2003i64 }
    let det2: ApplyDetail = apply_unified_diff_detail(src, sp, diff, 0usize, dp, out, 8i64, false)
    if det2.status != 0i64 { return 2003i64 }
    let ol2: usize = det2.out_len
    if ol2 != ep2 { return 2004i64 }
    if 0usize + ol2 > out.len() { return 2004i64 }
    if 0usize + ep2 > exp.len() { return 2004i64 }
    if !slices_eq(out, 0usize, ol2, exp, 0usize, ep2) { return 2004i64 }
  }
  return 0i64
}

fn test_21_reverse_and_eof_no_newline() -> i64 {
  region r {
    let mut a = alloc<u8>(64usize) in r
    let mut b = alloc<u8>(64usize) in r
    let mut d = alloc<u8>(128usize) in r
    let mut out = alloc<u8>(128usize) in r
    // Case A: old has \n, new lacks \n -> forward removes \n, reverse restores \n
    let al: usize = b_push_lit(a, 0usize, "foo\n")
    let bl: usize = b_push_lit(b, 0usize, "bar")
    let dl: usize = b_push_lit(d, 0usize, "@@ -1 +1 @@\n-foo\n+bar\n\\ No newline at end of file\n")
    if al > a.len() { return 2101i64 }
    if 0usize + al > a.len() { return 2101i64 }
    if bl > b.len() { return 2101i64 }
    if 0usize + bl > b.len() { return 2101i64 }
    if dl > d.len() { return 2101i64 }
    let f1: ApplyDetail = apply_unified_diff_detail(a, al, d, 0usize, dl, out, 8i64, false)
    let f1l: usize = f1.out_len
    if f1.status != 0i64 || f1l != bl { return 2101i64 }
    if 0usize + f1l > out.len() { return 2101i64 }
    if !slices_eq(out, 0usize, f1l, b, 0usize, bl) { return 2101i64 }
    let r1: ApplyDetail = apply_unified_diff_detail(b, bl, d, 0usize, dl, out, 8i64, true)
    let r1l: usize = r1.out_len
    if r1.status != 0i64 || r1l != al { return 2102i64 }
    if 0usize + r1l > out.len() { return 2102i64 }
    if !slices_eq(out, 0usize, r1l, a, 0usize, al) { return 2102i64 }

    // Case B: old lacks \n, new has \n -> forward adds \n, reverse removes \n
    let al2: usize = b_push_lit(a, 0usize, "foo")
    let bl2: usize = b_push_lit(b, 0usize, "bar\n")
    let dl2: usize = b_push_lit(d, 0usize, "@@ -1 +1 @@\n-foo\n\\ No newline at end of file\n+bar\n")
    if al2 > a.len() { return 2103i64 }
    if 0usize + al2 > a.len() { return 2103i64 }
    if bl2 > b.len() { return 2103i64 }
    if 0usize + bl2 > b.len() { return 2103i64 }
    if dl2 > d.len() { return 2103i64 }
    let f2: ApplyDetail = apply_unified_diff_detail(a, al2, d, 0usize, dl2, out, 8i64, false)
    let f2l: usize = f2.out_len
    if f2.status != 0i64 || f2l != bl2 { return 2103i64 }
    if 0usize + f2l > out.len() { return 2103i64 }
    if !slices_eq(out, 0usize, f2l, b, 0usize, bl2) { return 2103i64 }
    let r2: ApplyDetail = apply_unified_diff_detail(b, bl2, d, 0usize, dl2, out, 8i64, true)
    let r2l: usize = r2.out_len
    if r2.status != 0i64 || r2l != al2 { return 2104i64 }
    if 0usize + r2l > out.len() { return 2104i64 }
    if !slices_eq(out, 0usize, r2l, a, 0usize, al2) { return 2104i64 }
  }
  return 0i64
}

fn test_22_path_security_guards() -> i64 {
  region r {
    let mut raw = alloc<u8>(256usize) in r
    let mut clean = alloc<u8>(PATH_MAX_LEN) in r
    let mut clen: usize = 0usize

    // Must reject ../ traversal
    let l1: usize = b_push_lit(raw, 0usize, "../evil.txt")
    if 0usize + l1 > raw.len() { return 2201i64 }
    if validate_and_norm_patch_path(raw, 0usize, l1, false, 0usize, clean, &mut clen) { return 2201i64 }

    // Must reject nested traversal even with -p1
    let l2: usize = b_push_lit(raw, 0usize, "a/../../evil.txt")
    if 0usize + l2 > raw.len() { return 2202i64 }
    if validate_and_norm_patch_path(raw, 0usize, l2, true, 1usize, clean, &mut clen) { return 2202i64 }

    // Must reject absolute path even with -p1
    let l3: usize = b_push_lit(raw, 0usize, "/etc/passwd")
    if 0usize + l3 > raw.len() { return 2203i64 }
    if validate_and_norm_patch_path(raw, 0usize, l3, true, 1usize, clean, &mut clen) { return 2203i64 }

    // Must accept valid git path with -p1 -> "src/main.ph"
    let l4: usize = b_push_lit(raw, 0usize, "a/src/main.ph")
    if 0usize + l4 > raw.len() { return 2204i64 }
    if !validate_and_norm_patch_path(raw, 0usize, l4, true, 1usize, clean, &mut clen) { return 2204i64 }
    if 0usize + clen > clean.len() { return 2205i64 }
    if !slice_eq_lit(clean, 0usize, clen, "src/main.ph") { return 2205i64 }
  }
  return 0i64
}

fn test_23_parse_usize_overflow_guard() -> i64 {
  region r {
    let mut buf = alloc<u8>(64usize) in r
    let n: usize = b_push_lit(buf, 0usize, "@@ -99999999999999999999,1 +1,1 @@")
    if n > buf.len() { return 2301i64 }
    let hh: HunkHeader = parse_hunk_header(buf, 0usize, n)
    if hh.ok != 0i64 { return 2301i64 }
  }
  return 0i64
}

fn test_24_multi_file_git_diff_parser() -> i64 {
  region r {
    let mut diff = alloc<u8>(512usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(diff, p, "diff --git a/one.txt b/one.txt\nindex 1111111..2222222 100644\n--- a/one.txt\n+++ b/one.txt\n@@ -1,1 +1,1 @@\n-old1\n+new1\n")
    p = b_push_lit(diff, p, "diff --git a/two.txt b/two.txt\nnew file mode 100644\n--- /dev/null\n+++ b/two.txt\n@@ -0,0 +1,2 @@\n+lineA\n+lineB\n")
    if p > diff.len() { return 2401i64 }
    let mut oo = alloc<usize>(MAX_FILES) in r
    let mut ol = alloc<usize>(MAX_FILES) in r
    let mut no = alloc<usize>(MAX_FILES) in r
    let mut nl = alloc<usize>(MAX_FILES) in r
    let mut ds = alloc<usize>(MAX_FILES) in r
    let mut de = alloc<usize>(MAX_FILES) in r
    let mut hh = alloc<u8>(MAX_FILES) in r
    let mut hk = alloc<usize>(MAX_FILES) in r
    let mut nsec: usize = 0usize
    if parse_patch_sections(diff, p, oo, ol, no, nl, ds, de, hh, hk, &mut nsec) != 0i32 { return 2401i64 }
    if nsec != 2usize { return 2402i64 }
    if hk[0usize] != 1usize || hk[1usize] != 1usize { return 2403i64 }
  }
  return 0i64
}

pub fn run_self_tests() -> i64 {
  let mut rc: i64 = 0i64
  rc = test_01_single_hunk_replace(); if rc != 0i64 { return rc }
  rc = test_02_context_mismatch_rejected(); if rc != 0i64 { return rc }
  rc = test_03_churn_budget_rejected(); if rc != 0i64 { return rc }
  rc = test_04_multi_hunk_patch(); if rc != 0i64 { return rc }
  rc = test_05_header_and_count_errors(); if rc != 0i64 { return rc }
  rc = test_06_emit_and_roundtrip_replace(); if rc != 0i64 { return rc }
  rc = test_07_emit_and_roundtrip_insert_delete(); if rc != 0i64 { return rc }
  rc = test_08_emit_identical_returns_status_2(); if rc != 0i64 { return rc }
  rc = test_09_emit_unequal_multi_hunk_roundtrip(); if rc != 0i64 { return rc }
  rc = test_10_emit_delete_tail_no_newline_roundtrip(); if rc != 0i64 { return rc }
  rc = test_11_splice_byte_span_surgical(); if rc != 0i64 { return rc }
  rc = test_12_splice_byte_span_rejects_bad_span_and_overflow(); if rc != 0i64 { return rc }
  rc = test_13_rewrite_bare_u_suffix_to_u32(); if rc != 0i64 { return rc }
  rc = test_14_insert_let_mut_shadow_for_param(); if rc != 0i64 { return rc }
  rc = test_15_normalize_fullwidth_punct(); if rc != 0i64 { return rc }
  rc = test_16_rewrite_simple_ternary(); if rc != 0i64 { return rc }
  rc = test_17_insert_byte_at_line_col(); if rc != 0i64 { return rc }
  rc = test_18_rewrite_postfix_if_else(); if rc != 0i64 { return rc }
  rc = test_19_wrap_else_expr_in_braces(); if rc != 0i64 { return rc }
  rc = test_20_hunk_triple_dash_and_u0_insert(); if rc != 0i64 { return rc }
  rc = test_21_reverse_and_eof_no_newline(); if rc != 0i64 { return rc }
  rc = test_22_path_security_guards(); if rc != 0i64 { return rc }
  rc = test_23_parse_usize_overflow_guard(); if rc != 0i64 { return rc }
  rc = test_24_multi_file_git_diff_parser(); if rc != 0i64 { return rc }
  return 0i64
}

// ============================================================================
// CLI Helpers & Entrypoint
// ============================================================================

fn parse_nonneg_i64(buf: &[u8], off: usize, len: usize, limit: i64, out_val: &mut i64) -> bool
  requires off + len <= buf.len()
{
  if len == 0usize {
    return false
  }
  let mut acc: i64 = 0i64
  let mut i: usize = 0usize
  while i < len {
    let ch: u8 = buf[off + i]
    if ch < 48u8 || ch > 57u8 {
      return false
    }
    let d: i64 = (ch - 48u8) as i64
    if acc > (limit - d) / 10i64 {
      return false
    }
    acc = acc * 10i64 + d
    i = i + 1usize
  }
  *out_val = acc
  return true
}

fn load_patch_bytes(
  has_input: bool,
  input_path: &[u8],
  input_len: usize,
  out_buf: &mut [u8],
  out_len: &mut usize
) -> i32
  requires input_len <= input_path.len()
{
  let is_stdin: bool = !has_input || (input_len == 1usize && input_path[0usize] == 45u8)
  let mut fd: i32 = 0i32
  if !is_stdin {
    region r {
      let mut cpath = alloc<u8>(PATH_MAX_LEN) in r
      fd = do_open_ro(input_path, input_len, false, cpath)
    }
    if fd < 0i32 {
      err_msg_arg("cannot open patch file: ", input_path, 0usize, input_len, "")
      return -1i32
    }
  }
  let rrc: i32 = read_fd_all(fd, out_buf, out_buf.len(), out_len)
  if !is_stdin {
    let _cl: i32 = close_fd(fd)
  }
  if rrc == -2i32 {
    err_msg("patch input exceeds size limit")
    return -1i32
  }
  if rrc != 0i32 {
    err_msg("failed to read patch input")
    return -1i32
  }
  return 0i32
}

fn main() -> i32 {
  let argc: i64 = cli_arg_count()

  region r {
    let mut arg_buf = alloc<u8>(PATH_MAX_LEN) in r
    let mut input_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut input_len: usize = 0usize
    let mut has_input: bool = false

    let mut out_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut out_len: usize = 0usize
    let mut has_out: bool = false

    let mut rej_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut rej_len: usize = 0usize
    let mut has_rej: bool = false

    let mut dir_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut dir_len: usize = 0usize
    let mut has_dir: bool = false

    let mut orig_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut orig_len: usize = 0usize
    let mut has_orig: bool = false
    let mut pos_count: usize = 0usize

    let mut has_strip: bool = false
    let mut strip_n: usize = 0usize
    let mut reverse: bool = false
    let mut dry_run: bool = false
    let mut remove_empty: bool = false
    let mut silent: bool = false
    let mut max_churn: i64 = MAX_CHURN_UNLIMITED
    let mut end_opts: bool = false

    let mut ai: i64 = 1i64
    while ai < argc {
      let an_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
      if an_raw < 0i64 || (an_raw as usize) >= PATH_MAX_LEN {
        err_msg("argument exceeds maximum path length")
        return 1i32
      }
      let an: usize = an_raw as usize
      if an > arg_buf.len() { return 1i32 }
      if 0usize + an > arg_buf.len() { return 1i32 }

      if !end_opts && an == 2usize && arg_buf[0usize] == 45u8 && arg_buf[1usize] == 45u8 {
        end_opts = true
        ai = ai + 1i64
        continue
      }

      if !end_opts && an >= 2usize && arg_buf[0usize] == 45u8 && arg_buf[1usize] == 45u8 {
        if slice_eq_lit(arg_buf, 0usize, an, "--help") {
          print_usage()
          return 0i32
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--version") {
          print_version()
          return 0i32
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--self-test") {
          let trc: i64 = run_self_tests()
          if trc != 0i64 {
            let mut ebuf = alloc<u8>(128usize) in r
            let mut ep: usize = b_push_lit(ebuf, 0usize, "phase-patch: self-test failed with code ")
            ep = b_push_i64_dec(ebuf, ep, trc)
            ep = b_push(ebuf, ep, 10u8)
            let _w: i64 = write_stderr_bytes(&ebuf[0usize..ep])
            return 1i32
          }
          let mut obuf = alloc<u8>(64usize) in r
          let op: usize = b_push_lit(obuf, 0usize, "phase-patch: 24/24 self-tests PASS\n")
          let _w: i64 = write_stdout_bytes(&obuf[0usize..op])
          return 0i32
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--no-color") ||
           slice_eq_lit(arg_buf, 0usize, an, "--unified") ||
           slice_eq_lit(arg_buf, 0usize, an, "--forward") {
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--reverse") {
          reverse = true
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--dry-run") || slice_eq_lit(arg_buf, 0usize, an, "--check") {
          dry_run = true
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--remove-empty-files") {
          remove_empty = true
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--silent") || slice_eq_lit(arg_buf, 0usize, an, "--quiet") {
          silent = true
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--strip") {
          if ai + 1i64 >= argc {
            err_msg("--strip requires a non-negative integer argument")
            return 1i32
          }
          ai = ai + 1i64
          let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
          if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
            err_msg("invalid --strip value")
            return 1i32
          }
          let vnu: usize = vn_raw as usize
          if 0usize + vnu > arg_buf.len() { return 1i32 }
          let mut sv: i64 = 0i64
          if !parse_nonneg_i64(arg_buf, 0usize, vnu, 1024i64, &mut sv) {
            err_msg("invalid --strip count")
            return 1i32
          }
          has_strip = true
          strip_n = sv as usize
          ai = ai + 1i64
          continue
        }
        if slice_starts_with_lit(arg_buf, 0usize, an, "--strip=") {
          let mut sv: i64 = 0i64
          if an < 8usize { return 1i32 }
          let slen: usize = an - 8usize
          if 8usize + slen > arg_buf.len() { return 1i32 }
          if !parse_nonneg_i64(arg_buf, 8usize, slen, 1024i64, &mut sv) {
            err_msg("invalid --strip count")
            return 1i32
          }
          has_strip = true
          strip_n = sv as usize
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--input") {
          if ai + 1i64 >= argc {
            err_msg("--input requires a patch file path")
            return 1i32
          }
          ai = ai + 1i64
          let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
          if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
            err_msg("invalid --input path")
            return 1i32
          }
          let vn: usize = vn_raw as usize
          if 0usize + vn > input_path.len() { return 1i32 }
          if 0usize + vn > arg_buf.len() { return 1i32 }
          copy_range(input_path, 0usize, arg_buf, 0usize, vn)
          input_len = vn
          has_input = true
          ai = ai + 1i64
          continue
        }
        if slice_starts_with_lit(arg_buf, 0usize, an, "--input=") {
          let vlen: usize = an - 8usize
          if vlen == 0usize || vlen >= PATH_MAX_LEN {
            err_msg("invalid --input path")
            return 1i32
          }
          if 0usize + vlen > input_path.len() { return 1i32 }
          if 8usize + vlen > arg_buf.len() { return 1i32 }
          copy_range(input_path, 0usize, arg_buf, 8usize, vlen)
          input_len = vlen
          has_input = true
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--output") {
          if ai + 1i64 >= argc {
            err_msg("--output requires an output file path")
            return 1i32
          }
          ai = ai + 1i64
          let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
          if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
            err_msg("invalid --output path")
            return 1i32
          }
          let vn: usize = vn_raw as usize
          if 0usize + vn > out_path.len() { return 1i32 }
          if 0usize + vn > arg_buf.len() { return 1i32 }
          copy_range(out_path, 0usize, arg_buf, 0usize, vn)
          out_len = vn
          has_out = true
          ai = ai + 1i64
          continue
        }
        if slice_starts_with_lit(arg_buf, 0usize, an, "--output=") {
          let vlen: usize = an - 9usize
          if vlen == 0usize || vlen >= PATH_MAX_LEN {
            err_msg("invalid --output path")
            return 1i32
          }
          if 0usize + vlen > out_path.len() { return 1i32 }
          if 9usize + vlen > arg_buf.len() { return 1i32 }
          copy_range(out_path, 0usize, arg_buf, 9usize, vlen)
          out_len = vlen
          has_out = true
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--directory") {
          if ai + 1i64 >= argc {
            err_msg("--directory requires a directory path")
            return 1i32
          }
          ai = ai + 1i64
          let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
          if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
            err_msg("invalid --directory path")
            return 1i32
          }
          let vn: usize = vn_raw as usize
          if 0usize + vn > dir_path.len() { return 1i32 }
          if 0usize + vn > arg_buf.len() { return 1i32 }
          copy_range(dir_path, 0usize, arg_buf, 0usize, vn)
          dir_len = vn
          has_dir = true
          ai = ai + 1i64
          continue
        }
        if slice_starts_with_lit(arg_buf, 0usize, an, "--directory=") {
          let vlen: usize = an - 12usize
          if vlen == 0usize || vlen >= PATH_MAX_LEN {
            err_msg("invalid --directory path")
            return 1i32
          }
          if 0usize + vlen > dir_path.len() { return 1i32 }
          if 12usize + vlen > arg_buf.len() { return 1i32 }
          copy_range(dir_path, 0usize, arg_buf, 12usize, vlen)
          dir_len = vlen
          has_dir = true
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--reject-file") {
          if ai + 1i64 >= argc {
            err_msg("--reject-file requires a file path")
            return 1i32
          }
          ai = ai + 1i64
          let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
          if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
            err_msg("invalid --reject-file path")
            return 1i32
          }
          let vn: usize = vn_raw as usize
          if 0usize + vn > rej_path.len() { return 1i32 }
          if 0usize + vn > arg_buf.len() { return 1i32 }
          copy_range(rej_path, 0usize, arg_buf, 0usize, vn)
          rej_len = vn
          has_rej = true
          ai = ai + 1i64
          continue
        }
        if slice_starts_with_lit(arg_buf, 0usize, an, "--reject-file=") {
          let vlen: usize = an - 14usize
          if vlen == 0usize || vlen >= PATH_MAX_LEN {
            err_msg("invalid --reject-file path")
            return 1i32
          }
          if 0usize + vlen > rej_path.len() { return 1i32 }
          if 14usize + vlen > arg_buf.len() { return 1i32 }
          copy_range(rej_path, 0usize, arg_buf, 14usize, vlen)
          rej_len = vlen
          has_rej = true
          ai = ai + 1i64
          continue
        }
        if slice_eq_lit(arg_buf, 0usize, an, "--max-churn") {
          if ai + 1i64 >= argc {
            err_msg("--max-churn requires a non-negative integer argument")
            return 1i32
          }
          ai = ai + 1i64
          let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
          if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
            err_msg("invalid --max-churn value")
            return 1i32
          }
          let vnu: usize = vn_raw as usize
          if 0usize + vnu > arg_buf.len() { return 1i32 }
          let mut mc: i64 = 0i64
          if !parse_nonneg_i64(arg_buf, 0usize, vnu, MAX_CHURN_UNLIMITED, &mut mc) {
            err_msg("invalid --max-churn value")
            return 1i32
          }
          max_churn = mc
          ai = ai + 1i64
          continue
        }
        if slice_starts_with_lit(arg_buf, 0usize, an, "--max-churn=") {
          let mut mc: i64 = 0i64
          if an < 12usize { return 1i32 }
          let mlen: usize = an - 12usize
          if 12usize + mlen > arg_buf.len() { return 1i32 }
          if !parse_nonneg_i64(arg_buf, 12usize, mlen, MAX_CHURN_UNLIMITED, &mut mc) {
            err_msg("invalid --max-churn value")
            return 1i32
          }
          max_churn = mc
          ai = ai + 1i64
          continue
        }

        err_msg_arg("unknown option: ", arg_buf, 0usize, an, "")
        return 1i32
      }

      if !end_opts && an >= 2usize && arg_buf[0usize] == 45u8 {
        let mut j: usize = 1usize
        while j < an {
          let ch: u8 = arg_buf[j]
          if ch == 104u8 {
            print_usage()
            return 0i32
          } else if ch == 118u8 || ch == 86u8 {
            print_version()
            return 0i32
          } else if ch == 82u8 {
            reverse = true
            j = j + 1usize
          } else if ch == 67u8 {
            dry_run = true
            j = j + 1usize
          } else if ch == 69u8 {
            remove_empty = true
            j = j + 1usize
          } else if ch == 115u8 {
            silent = true
            j = j + 1usize
          } else if ch == 117u8 || ch == 78u8 {
            j = j + 1usize
          } else if ch == 112u8 {
            // -p <num> or -p<num>
            let mut sv: i64 = 0i64
            if j + 1usize < an {
              let plen_p: usize = an - (j + 1usize)
              if (j + 1usize) + plen_p > arg_buf.len() { return 1i32 }
              if !parse_nonneg_i64(arg_buf, j + 1usize, plen_p, 1024i64, &mut sv) {
                err_msg("invalid -p strip count")
                return 1i32
              }
            } else {
              if ai + 1i64 >= argc {
                err_msg("-p requires a strip count argument")
                return 1i32
              }
              ai = ai + 1i64
              let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
              if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
                err_msg("invalid -p strip count")
                return 1i32
              }
              let vnu: usize = vn_raw as usize
              if 0usize + vnu > arg_buf.len() { return 1i32 }
              if !parse_nonneg_i64(arg_buf, 0usize, vnu, 1024i64, &mut sv) {
                err_msg("invalid -p strip count")
                return 1i32
              }
            }
            has_strip = true
            strip_n = sv as usize
            break
          } else if ch == 105u8 {
            // -i <patchfile>
            if j + 1usize < an {
              let vlen: usize = an - (j + 1usize)
              if 0usize + vlen > input_path.len() { return 1i32 }
              if (j + 1usize) + vlen > arg_buf.len() { return 1i32 }
              copy_range(input_path, 0usize, arg_buf, j + 1usize, vlen)
              input_len = vlen
              has_input = true
            } else {
              if ai + 1i64 >= argc {
                err_msg("-i requires a patch file path")
                return 1i32
              }
              ai = ai + 1i64
              let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
              if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
                err_msg("invalid -i patch file path")
                return 1i32
              }
              let vn: usize = vn_raw as usize
              if 0usize + vn > input_path.len() { return 1i32 }
              if 0usize + vn > arg_buf.len() { return 1i32 }
              copy_range(input_path, 0usize, arg_buf, 0usize, vn)
              input_len = vn
              has_input = true
            }
            break
          } else if ch == 111u8 {
            // -o <outfile>
            if j + 1usize < an {
              let vlen: usize = an - (j + 1usize)
              if 0usize + vlen > out_path.len() { return 1i32 }
              if (j + 1usize) + vlen > arg_buf.len() { return 1i32 }
              copy_range(out_path, 0usize, arg_buf, j + 1usize, vlen)
              out_len = vlen
              has_out = true
            } else {
              if ai + 1i64 >= argc {
                err_msg("-o requires an output file path")
                return 1i32
              }
              ai = ai + 1i64
              let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
              if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
                err_msg("invalid -o output file path")
                return 1i32
              }
              let vn: usize = vn_raw as usize
              if 0usize + vn > out_path.len() { return 1i32 }
              if 0usize + vn > arg_buf.len() { return 1i32 }
              copy_range(out_path, 0usize, arg_buf, 0usize, vn)
              out_len = vn
              has_out = true
            }
            break
          } else if ch == 100u8 {
            // -d <dir>
            if j + 1usize < an {
              let vlen: usize = an - (j + 1usize)
              if 0usize + vlen > dir_path.len() { return 1i32 }
              if (j + 1usize) + vlen > arg_buf.len() { return 1i32 }
              copy_range(dir_path, 0usize, arg_buf, j + 1usize, vlen)
              dir_len = vlen
              has_dir = true
            } else {
              if ai + 1i64 >= argc {
                err_msg("-d requires a directory path")
                return 1i32
              }
              ai = ai + 1i64
              let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
              if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
                err_msg("invalid -d directory path")
                return 1i32
              }
              let vn: usize = vn_raw as usize
              if 0usize + vn > dir_path.len() { return 1i32 }
              if 0usize + vn > arg_buf.len() { return 1i32 }
              copy_range(dir_path, 0usize, arg_buf, 0usize, vn)
              dir_len = vn
              has_dir = true
            }
            break
          } else if ch == 114u8 {
            // -r <rejfile>
            if j + 1usize < an {
              let vlen: usize = an - (j + 1usize)
              if 0usize + vlen > rej_path.len() { return 1i32 }
              if (j + 1usize) + vlen > arg_buf.len() { return 1i32 }
              copy_range(rej_path, 0usize, arg_buf, j + 1usize, vlen)
              rej_len = vlen
              has_rej = true
            } else {
              if ai + 1i64 >= argc {
                err_msg("-r requires a reject file path")
                return 1i32
              }
              ai = ai + 1i64
              let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
              if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
                err_msg("invalid -r reject file path")
                return 1i32
              }
              let vn: usize = vn_raw as usize
              if 0usize + vn > rej_path.len() { return 1i32 }
              if 0usize + vn > arg_buf.len() { return 1i32 }
              copy_range(rej_path, 0usize, arg_buf, 0usize, vn)
              rej_len = vn
              has_rej = true
            }
            break
          } else {
            err_msg_arg("unknown option flag in: ", arg_buf, 0usize, an, "")
            return 1i32
          }
        }
        ai = ai + 1i64
        continue
      }

      // Positional arguments: [ORIGFILE [PATCHFILE]]
      if an == 0usize {
        err_msg("empty positional path argument")
        return 1i32
      }
      if pos_count == 0usize {
        if 0usize + an > orig_path.len() { return 1i32 }
        copy_range(orig_path, 0usize, arg_buf, 0usize, an)
        orig_len = an
        has_orig = true
        pos_count = 1usize
      } else if pos_count == 1usize {
        if has_input {
          err_msg("patch file specified via both -i and positional argument")
          return 1i32
        }
        if 0usize + an > input_path.len() { return 1i32 }
        copy_range(input_path, 0usize, arg_buf, 0usize, an)
        input_len = an
        has_input = true
        pos_count = 2usize
      } else {
        err_msg("too many positional arguments (expected [ORIGFILE [PATCHFILE]])")
        return 1i32
      }
      ai = ai + 1i64
    }

    if input_len > input_path.len() { return 1i32 }
    if dir_len > dir_path.len() { return 1i32 }
    if 0usize + dir_len > dir_path.len() { return 1i32 }
    if orig_len > orig_path.len() { return 1i32 }
    if out_len > out_path.len() { return 1i32 }
    if rej_len > rej_path.len() { return 1i32 }

    // Load patch bytes BEFORE chdir(-d) so relative -i / PATCHFILE resolve in original cwd.
    let mut patch_cap: usize = STDIN_BUF_CAP
    let input_is_file: bool = has_input && !(input_len == 1usize && input_path[0usize] == 45u8)
    if input_is_file {
      let mut pst = alloc<u8>(STAT_BUF_SIZE) in r
      let mut pcpath = alloc<u8>(PATH_MAX_LEN) in r
      if do_lstat(input_path, input_len, pst, pcpath) == 0i32 {
        if (stat_mode(pst) & S_IFMT) == S_IFREG {
          let psz: i64 = stat_size(pst)
          if psz < 0i64 || (psz as usize) > MAX_PATCH_BYTES {
            err_msg("patch file exceeds 64 MiB limit")
            return 1i32
          }
          patch_cap = if psz == 0i64 { 1usize } else { psz as usize }
        }
      }
    }

    let mut diff_buf = alloc<u8>(patch_cap) in r
    let mut diff_len: usize = 0usize
    if load_patch_bytes(has_input, input_path, input_len, diff_buf, &mut diff_len) != 0i32 {
      return 1i32
    }
    if diff_len > diff_buf.len() { return 1i32 }

    if has_dir {
      let mut dcpath = alloc<u8>(PATH_MAX_LEN) in r
      if do_chdir(dir_path, dir_len, dcpath) != 0i32 {
        err_msg_arg("cannot chdir to directory: ", dir_path, 0usize, dir_len, "")
        return 1i32
      }
    }

    let mut sec_old_off = alloc<usize>(MAX_FILES) in r
    let mut sec_old_len = alloc<usize>(MAX_FILES) in r
    let mut sec_new_off = alloc<usize>(MAX_FILES) in r
    let mut sec_new_len = alloc<usize>(MAX_FILES) in r
    let mut sec_diff_start = alloc<usize>(MAX_FILES) in r
    let mut sec_diff_end = alloc<usize>(MAX_FILES) in r
    let mut sec_has_hdr = alloc<u8>(MAX_FILES) in r
    let mut sec_hunks = alloc<usize>(MAX_FILES) in r
    let mut n_sec: usize = 0usize

    if parse_patch_sections(
      diff_buf, diff_len,
      sec_old_off, sec_old_len, sec_new_off, sec_new_len,
      sec_diff_start, sec_diff_end, sec_has_hdr, sec_hunks, &mut n_sec
    ) != 0i32 {
      return 1i32
    }
    if n_sec == 0usize { return 0i32 }
    if n_sec > sec_old_off.len() { return 1i32 }
    if n_sec > sec_old_len.len() { return 1i32 }
    if n_sec > sec_new_off.len() { return 1i32 }
    if n_sec > sec_new_len.len() { return 1i32 }
    if n_sec > sec_diff_start.len() { return 1i32 }
    if n_sec > sec_diff_end.len() { return 1i32 }
    if n_sec > sec_has_hdr.len() { return 1i32 }

    if has_orig && n_sec > 1usize {
      err_msg("explicit ORIGFILE cannot be combined with a multi-file patch")
      return 1i32
    }
    if has_out && n_sec > 1usize {
      err_msg("-o output file cannot be combined with a multi-file patch")
      return 1i32
    }

    // Single-file fast path: validate and commit in one pass (still 100% fail-closed before write).
    if n_sec == 1usize {
      return run_patch_pass(
        diff_buf, n_sec,
        sec_old_off, sec_old_len, sec_new_off, sec_new_len,
        sec_diff_start, sec_diff_end, sec_has_hdr,
        has_orig, orig_path, orig_len,
        has_out, out_path, out_len,
        has_rej, rej_path, rej_len,
        has_strip, strip_n, reverse, dry_run, remove_empty, silent, max_churn,
        true
      )
    }

    // Multi-file atomic two-phase commit:
    // Phase 1 validates ALL files in memory without modifying ANY target on disk.
    let vrc: i32 = run_patch_pass(
      diff_buf, n_sec,
      sec_old_off, sec_old_len, sec_new_off, sec_new_len,
      sec_diff_start, sec_diff_end, sec_has_hdr,
      has_orig, orig_path, orig_len,
      has_out, out_path, out_len,
      has_rej, rej_path, rej_len,
      has_strip, strip_n, reverse, dry_run, remove_empty, silent, max_churn,
      false
    )
    if vrc != 0i32 {
      return vrc
    }

    // Phase 2 commits all validated files (or prints dry-run summary).
    return run_patch_pass(
      diff_buf, n_sec,
      sec_old_off, sec_old_len, sec_new_off, sec_new_len,
      sec_diff_start, sec_diff_end, sec_has_hdr,
      has_orig, orig_path, orig_len,
      has_out, out_path, out_len,
      has_rej, rej_path, rej_len,
      has_strip, strip_n, reverse, dry_run, remove_empty, silent, max_churn,
      true
    )
  }
}
