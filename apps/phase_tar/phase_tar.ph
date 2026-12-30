// phase_tar.ph - Pure safe Phase POSIX ustar archiver & extractor.
// Drop-in replacement for /usr/bin/tar on uncompressed POSIX ustar archives
// (plus POSIX PAX 'x'/'g' extended header read support and automatic PAX 'x'
// emission for paths > 255 bytes or linknames > 100 bytes).
//
// Features:
//   - Modes: -c (create), -t (list), -x (extract), -h / --help, --version
//   - Options: -f <archive> ("-" for stdin/stdout), -C <dir>, -v (verbose),
//              --no-color, -- (end-of-options), combined short flags
//              (-cf, -tf, -xf, -cvf, -xvf, -tvf, -Cdir, -ffile)
//   - Recursive directory archival with O(1)-reclaim LIFO DFS stack
//   - Full POSIX ustar (prefix + name up to 255/256 B), regular files,
//     directories, symlinks, file modes, mtimes, unsigned+signed checksums
//   - POSIX PAX 'x' and 'g' extended header read support (path, linkpath,
//     size, mtime)
//   - Streaming O(1) RSS via 64 KiB read/write chunk buffers inside one region
//   - Strict security & fail-closed guarantees (rc != 0, stdout = 0 B,
//     clear stderr): rejects '..' traversal, leading '/' absolute paths,
//     symlink-escape targets and intermediate symlink traversal, bad header
//     checksums, truncated archives, non-regular/corrupt sizes, unsupported
//     entry types, missing archive/source, conflicting modes, unknown flags
//   - Zero unsafe, zero unproven phasec verify contracts, libSystem.B.dylib
//     only, NO_COLOR=1 clean, pure ASCII LF

use std::fs::{
  name_means_the_same_here,
  open_rw,
  open_flag_rdonly,
  creat_file,
  read_fd_range,
  write_fd_range,
  lseek_fd,
  close_fd,
  lstat_full_fields,
  fstat_full_fields,
  mkdir_path,
  chmod_path,
  fchmod_fd,
  symlink_path,
  readlink_path,
  unlink_path,
  chdir_path,
  utimens_fd,
  utimens_path_nofollow,
  dir_open_bytes,
  dir_next_entry,
  dir_close
};

fn tar_pack_stat(stf: &[u64], st: &mut [u8])
  requires stf.len() >= 15usize
  requires st.len() >= STAT_BUF_SIZE
{
  write_u32_le(st, 0usize, stf[0usize] as u32)
  write_u16_le(st, 4usize, stf[1usize] as u16)
  write_u64_le(st, 8usize, stf[3usize])
  write_u32_le(st, 16usize, stf[4usize] as u32)
  write_u32_le(st, 20usize, stf[5usize] as u32)
  write_u64_le(st, 48usize, stf[8usize])
  write_u64_le(st, 96usize, stf[11usize])
}

fn write_u16_le(buf: &mut [u8], off: usize, v: u16)
  requires off + 2usize <= buf.len()
{
  buf[off] = (v & 255u16) as u8
  buf[off + 1usize] = ((v >> 8u16) & 255u16) as u8
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32)
  requires off + 4usize <= buf.len()
{
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

// ============================================================================
// Constants (POSIX ustar + Darwin ARM64 ABI)
// ============================================================================

const BLOCK_SIZE: usize = 512usize
const IO_BUF_SIZE: usize = 65536usize
const PATH_MAX_LEN: usize = 4096usize
const PAX_MAX_SIZE: usize = 262144usize
const STAT_BUF_SIZE: usize = 144usize
const DIRENT_COPY_SIZE: usize = 512usize
const DIR_ARENA_CAP: usize = 524288usize
const MAX_DFS_STACK: usize = 8192usize
const MAX_ROOTS: usize = 256usize
const ROOT_ARENA_CAP: usize = 65536usize
const DEFER_DIR_CAP: usize = 4096usize
const DEFER_ARENA_CAP: usize = 262144usize
const MAX_USTAR_SIZE: i64 = 8589934591i64

// Darwin ARM64 POSIX constants
const O_RDONLY: i32 = 0i32
const O_NOFOLLOW: i32 = 256i32
const SEEK_CUR: i32 = 1i32
const AT_FDCWD: i32 = -2i32
const AT_SYMLINK_NOFOLLOW: i32 = 32i32

// Darwin struct stat mode masks
const S_IFMT: u32 = 61440u32
const S_IFDIR: u32 = 16384u32
const S_IFREG: u32 = 32768u32
const S_IFLNK: u32 = 40960u32

// CLI operating modes
const MODE_NONE: u8 = 0u8
const MODE_CREATE: u8 = 1u8
const MODE_LIST: u8 = 2u8
const MODE_EXTRACT: u8 = 3u8

// ============================================================================
// Low-Level Byte, Error & Little-Endian Helpers
// ============================================================================

fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1usize
  }
  return pos
}

fn b_push_lit(out: &mut [u8], pos: usize, lit: str) -> usize {
  let mut p: usize = pos
  let n: usize = lit.len()
  let mut i: usize = 0usize
  while i < n && p < out.len() {
    out[p] = str_byte(lit, i)
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_slice(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize
  requires off + len <= src.len()
{
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < len && p < out.len() {
    out[p] = src[off + i]
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_u64_dec(out: &mut [u8], pos: usize, val: u64) -> usize {
  if val == 0u64 {
    return b_push(out, pos, 48u8)
  }
  let start: usize = pos
  let mut p: usize = pos
  let mut v: u64 = val
  while v > 0u64 && p < out.len() {
    out[p] = ((v % 10u64) as u8) + 48u8
    p = p + 1usize
    v = v / 10u64
  }
  let mut lo: usize = start
  let mut hi: usize = p
  while lo + 1usize < hi {
    hi = hi - 1usize
    let tmp: u8 = out[lo]
    out[lo] = out[hi]
    out[hi] = tmp
    lo = lo + 1usize
  }
  return p
}

fn b_push_2dec(out: &mut [u8], pos: usize, val: i64) -> usize {
  let v: i64 = if val < 0i64 { 0i64 } else { val }
  let d1: u8 = (((v / 10i64) % 10i64) as u8) + 48u8
  let d0: u8 = ((v % 10i64) as u8) + 48u8
  let mut p: usize = b_push(out, pos, d1)
  p = b_push(out, p, d0)
  return p
}

fn b_push_4dec(out: &mut [u8], pos: usize, val: i64) -> usize {
  let v: i64 = if val < 0i64 { 0i64 } else { val }
  let mut p: usize = b_push(out, pos, (((v / 1000i64) % 10i64) as u8) + 48u8)
  p = b_push(out, p, (((v / 100i64) % 10i64) as u8) + 48u8)
  p = b_push(out, p, (((v / 10i64) % 10i64) as u8) + 48u8)
  p = b_push(out, p, ((v % 10i64) as u8) + 48u8)
  return p
}

fn zero_slice(buf: &mut [u8], off: usize, len: usize)
  requires off + len <= buf.len()
{
  let mut i: usize = 0usize
  while i < len {
    buf[off + i] = 0u8
    i = i + 1usize
  }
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

fn err_msg(msg: str) {
  region r {
    let mut buf = alloc<u8>(512usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase_tar: ")
    p = b_push_lit(buf, p, msg)
    p = b_push(buf, p, 10u8)
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

fn err_msg_arg(prefix: str, arg: &[u8], alen: usize, suffix: str)
  requires alen <= arg.len()
{
  region r {
    let mut buf = alloc<u8>(4608usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase_tar: ")
    p = b_push_lit(buf, p, prefix)
    p = b_push_slice(buf, p, arg, 0usize, alen)
    p = b_push_lit(buf, p, suffix)
    p = b_push(buf, p, 10u8)
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

fn stderr_verbose(prefix: str, path: &[u8], plen: usize)
  requires plen <= path.len()
{
  region r {
    let mut buf = alloc<u8>(4608usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, prefix)
    p = b_push_slice(buf, p, path, 0usize, plen)
    p = b_push(buf, p, 10u8)
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

fn print_usage() {
  region r {
    let mut buf = alloc<u8>(1024usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "usage: phase_tar [-c|-t|-x] [-v] [-f archive] [-C dir] [--] [path ...]\n")
    p = b_push_lit(buf, p, "modes (mutually exclusive):\n")
    p = b_push_lit(buf, p, "  -c            create uncompressed POSIX ustar archive\n")
    p = b_push_lit(buf, p, "  -t            list archive entries\n")
    p = b_push_lit(buf, p, "  -x            extract archive entries safely\n")
    p = b_push_lit(buf, p, "options:\n")
    p = b_push_lit(buf, p, "  -f <archive>  archive path (use '-' for stdin/stdout)\n")
    p = b_push_lit(buf, p, "  -C <dir>      change directory before archiving or extracting\n")
    p = b_push_lit(buf, p, "  -v            verbose output\n")
    p = b_push_lit(buf, p, "  --            end of options\n")
    p = b_push_lit(buf, p, "  --no-color    plain ASCII output (always enabled)\n")
    p = b_push_lit(buf, p, "  -h, --help    show this help message\n")
    p = b_push_lit(buf, p, "  --version     show version\n")
    let _w: i64 = write_stdout_bytes(&buf[0usize..p])
  }
}

fn print_version() {
  region r {
    let mut buf = alloc<u8>(128usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase_tar 0.1.0 (Phase POSIX ustar/PAX)\n")
    let _w: i64 = write_stdout_bytes(&buf[0usize..p])
  }
}

// ============================================================================
// Darwin ARM64 struct stat & timespec Helpers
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
  let b0: u64 = buf[off] as u64
  let b1: u64 = buf[off + 1usize] as u64
  let b2: u64 = buf[off + 2usize] as u64
  let b3: u64 = buf[off + 3usize] as u64
  let b4: u64 = buf[off + 4usize] as u64
  let b5: u64 = buf[off + 5usize] as u64
  let b6: u64 = buf[off + 6usize] as u64
  let b7: u64 = buf[off + 7usize] as u64
  return b0 | (b1 << 8u64) | (b2 << 16u64) | (b3 << 24u64) | (b4 << 32u64) | (b5 << 40u64) | (b6 << 48u64) | (b7 << 56u64)
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64)
  requires off + 8usize <= buf.len()
{
  buf[off] = (v & 255u64) as u8
  buf[off + 1usize] = ((v >> 8u64) & 255u64) as u8
  buf[off + 2usize] = ((v >> 16u64) & 255u64) as u8
  buf[off + 3usize] = ((v >> 24u64) & 255u64) as u8
  buf[off + 4usize] = ((v >> 32u64) & 255u64) as u8
  buf[off + 5usize] = ((v >> 40u64) & 255u64) as u8
  buf[off + 6usize] = ((v >> 48u64) & 255u64) as u8
  buf[off + 7usize] = ((v >> 56u64) & 255u64) as u8
}

fn stat_dev(st: &[u8]) -> u32
  requires st.len() >= STAT_BUF_SIZE
{
  if 0usize + 4usize <= st.len() {
    return read_u32_le(st, 0usize)
  }
  return 0u32
}

fn stat_mode(st: &[u8]) -> u32
  requires st.len() >= STAT_BUF_SIZE
{
  if 4usize + 2usize <= st.len() {
    return read_u16_le(st, 4usize)
  }
  return 0u32
}

fn stat_ino(st: &[u8]) -> u64
  requires st.len() >= STAT_BUF_SIZE
{
  if 8usize + 8usize <= st.len() {
    return read_u64_le(st, 8usize)
  }
  return 0u64
}

fn stat_uid(st: &[u8]) -> u32
  requires st.len() >= STAT_BUF_SIZE
{
  if 16usize + 4usize <= st.len() {
    return read_u32_le(st, 16usize)
  }
  return 0u32
}

fn stat_gid(st: &[u8]) -> u32
  requires st.len() >= STAT_BUF_SIZE
{
  if 20usize + 4usize <= st.len() {
    return read_u32_le(st, 20usize)
  }
  return 0u32
}

fn stat_mtime(st: &[u8]) -> i64
  requires st.len() >= STAT_BUF_SIZE
{
  if 48usize + 8usize <= st.len() {
    return read_u64_le(st, 48usize) as i64
  }
  return 0i64
}

fn stat_size(st: &[u8]) -> i64
  requires st.len() >= STAT_BUF_SIZE
{
  if 96usize + 8usize <= st.len() {
    return read_u64_le(st, 96usize) as i64
  }
  return 0i64
}

fn fill_timespec_pair(ts: &mut [u8], mtime_sec: i64)
  requires ts.len() >= 32usize
{
  let sec: u64 = mtime_sec as u64
  // atime = { mtime_sec, 0 }, mtime = { mtime_sec, 0 }
  write_u64_le(ts, 0usize, sec)
  write_u64_le(ts, 8usize, 0u64)
  write_u64_le(ts, 16usize, sec)
  write_u64_le(ts, 24usize, 0u64)
}

// ============================================================================
// POSIX C-String Wrappers (Zero Unsafe, Zero Per-Call Region Allocation)
// ============================================================================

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
  tar_pack_stat(&stf, st)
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

fn do_chmod(path: &[u8], plen: usize, mode: i32, _cpath: &mut [u8]) -> i32
  requires plen <= path.len()
  requires _cpath.len() >= PATH_MAX_LEN
{
  if plen == 0usize { return -1i32 }
  return chmod_path(&path[0usize..plen], mode as u32)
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

fn do_symlink(
  target: &[u8],
  tlen: usize,
  linkpath: &[u8],
  llen: usize,
  _ctarget: &mut [u8],
  _clink: &mut [u8]
) -> i32
  requires tlen <= target.len()
  requires llen <= linkpath.len()
  requires _ctarget.len() >= PATH_MAX_LEN
  requires _clink.len() >= PATH_MAX_LEN
{
  if tlen == 0usize || llen == 0usize { return -1i32 }
  return symlink_path(&target[0usize..tlen], &linkpath[0usize..llen])
}

fn do_readlink(path: &[u8], plen: usize, out: &mut [u8], _cpath: &mut [u8]) -> i64
  requires plen <= path.len()
  requires out.len() >= 1usize
  requires _cpath.len() >= PATH_MAX_LEN
{
  if plen == 0usize { return -1i64 }
  return readlink_path(&path[0usize..plen], out)
}

fn do_utimensat_nofollow(
  path: &[u8],
  plen: usize,
  mtime_sec: i64,
  _cpath: &mut [u8],
  _ts: &mut [u8]
) -> i32
  requires plen <= path.len()
  requires _cpath.len() >= PATH_MAX_LEN
  requires _ts.len() >= 32usize
{
  if plen == 0usize { return -1i32 }
  return utimens_path_nofollow(&path[0usize..plen], mtime_sec, 0i64, mtime_sec, 0i64)
}

// ============================================================================
// Streaming Buffered I/O (64 KiB O(1) Memory)
// ============================================================================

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

fn sw_flush(fd: i32, wbuf: &mut [u8], wpos: &mut usize) -> i32
  requires wbuf.len() >= IO_BUF_SIZE
{
  let p: usize = *wpos
  if p == 0usize {
    return 0i32
  }
  if p > wbuf.len() {
    return -1i32
  }
  let rc: i32 = write_all_fd(fd, wbuf, 0usize, p)
  *wpos = 0usize
  return rc
}

fn sw_write(fd: i32, wbuf: &mut [u8], wpos: &mut usize, src: &[u8], soff: usize, len: usize) -> i32
  requires wbuf.len() >= IO_BUF_SIZE
  requires soff + len <= src.len()
{
  if len == 0usize {
    return 0i32
  }
  let p: usize = *wpos
  if p > IO_BUF_SIZE {
    return -1i32
  }
  if p + len <= IO_BUF_SIZE {
    copy_range(wbuf, p, src, soff, len)
    *wpos = p + len
    if *wpos == IO_BUF_SIZE {
      return sw_flush(fd, wbuf, wpos)
    }
    return 0i32
  }
  if p > 0usize {
    if sw_flush(fd, wbuf, wpos) != 0i32 {
      return -1i32
    }
  }
  if len >= IO_BUF_SIZE {
    return write_all_fd(fd, src, soff, len)
  }
  copy_range(wbuf, 0usize, src, soff, len)
  *wpos = len
  return 0i32
}

fn sw_write_zeros(fd: i32, wbuf: &mut [u8], wpos: &mut usize, count: usize) -> i32
  requires wbuf.len() >= IO_BUF_SIZE
{
  if count == 0usize {
    return 0i32
  }
  let mut rem: usize = count
  while rem > 0usize {
    let p: usize = *wpos
    if p >= IO_BUF_SIZE {
      if sw_flush(fd, wbuf, wpos) != 0i32 {
        return -1i32
      }
      continue
    }
    let space: usize = IO_BUF_SIZE - p
    let take: usize = if rem < space { rem } else { space }
    if p + take > wbuf.len() {
      return -1i32
    }
    zero_slice(wbuf, p, take)
    *wpos = p + take
    rem = rem - take
    if *wpos == IO_BUF_SIZE {
      if sw_flush(fd, wbuf, wpos) != 0i32 {
        return -1i32
      }
    }
  }
  return 0i32
}

// Buffered reader: returns need as i64 on full read, 0i64 ONLY on clean EOF
// at 0 bytes read, or -1i64 on truncated read or I/O error.
fn sr_read_exact(
  fd: i32,
  rbuf: &mut [u8],
  rpos: &mut usize,
  rlen: &mut usize,
  dst: &mut [u8],
  need: usize
) -> i64
  requires rbuf.len() >= IO_BUF_SIZE
  requires need <= dst.len()
{
  if need == 0usize {
    return 0i64
  }
  let mut got: usize = 0usize
  while got < need {
    let p: usize = *rpos
    let l: usize = *rlen
    if p < l && l <= IO_BUF_SIZE {
      let avail: usize = l - p
      let rem: usize = need - got
      let take: usize = if avail < rem { avail } else { rem }
      if got + take <= dst.len() && p + take <= rbuf.len() {
        copy_range(dst, got, rbuf, p, take)
      } else {
        return -1i64
      }
      *rpos = p + take
      got = got + take
      continue
    }
    *rpos = 0usize
    *rlen = 0usize
    let nr: i64 = read_fd_range(fd, rbuf, IO_BUF_SIZE)
    if nr < 0i64 {
      return -1i64
    }
    if nr == 0i64 {
      if got == 0usize {
        return 0i64
      }
      return -1i64
    }
    if (nr as usize) > IO_BUF_SIZE {
      return -1i64
    }
    *rlen = nr as usize
  }
  return got as i64
}

fn sr_skip_exact(
  fd: i32,
  rbuf: &mut [u8],
  rpos: &mut usize,
  rlen: &mut usize,
  n_bytes: i64,
  is_seekable: bool,
  file_total_size: i64
) -> i32
  requires rbuf.len() >= IO_BUF_SIZE
{
  if n_bytes < 0i64 {
    return -1i32
  }
  let mut rem: i64 = n_bytes
  let p0: usize = *rpos
  let l0: usize = *rlen
  if p0 < l0 && l0 <= IO_BUF_SIZE {
    let avail: i64 = (l0 - p0) as i64
    if rem <= avail {
      *rpos = p0 + (rem as usize)
      return 0i32
    }
    rem = rem - avail
    *rpos = 0usize
    *rlen = 0usize
  }
  if is_seekable && rem > 0i64 {
    let new_pos: i64 = lseek_fd(fd, rem, SEEK_CUR)
    if new_pos < 0i64 || new_pos > file_total_size {
      return -1i32
    }
    return 0i32
  }
  while rem > 0i64 {
    let nr: i64 = read_fd_range(fd, rbuf, IO_BUF_SIZE)
    if nr <= 0i64 {
      return -1i32
    }
    if (nr as usize) > IO_BUF_SIZE {
      return -1i32
    }
    if nr >= rem {
      *rpos = rem as usize
      *rlen = nr as usize
      return 0i32
    }
    rem = rem - nr
  }
  return 0i32
}

fn sr_copy_to_fd(
  in_fd: i32,
  rbuf: &mut [u8],
  rpos: &mut usize,
  rlen: &mut usize,
  out_fd: i32,
  n_bytes: i64
) -> i32
  requires rbuf.len() >= IO_BUF_SIZE
{
  if n_bytes < 0i64 {
    return -1i32
  }
  let mut rem: i64 = n_bytes
  while rem > 0i64 {
    let p: usize = *rpos
    let l: usize = *rlen
    if p < l && l <= IO_BUF_SIZE {
      let avail: i64 = (l - p) as i64
      let take: usize = if avail < rem { avail as usize } else { rem as usize }
      if p + take > rbuf.len() {
        return -1i32
      }
      if write_all_fd(out_fd, rbuf, p, take) != 0i32 {
        return -1i32
      }
      *rpos = p + take
      rem = rem - (take as i64)
      continue
    }
    *rpos = 0usize
    *rlen = 0usize
    let nr: i64 = read_fd_range(in_fd, rbuf, IO_BUF_SIZE)
    if nr <= 0i64 {
      return -1i32
    }
    if (nr as usize) > IO_BUF_SIZE {
      return -1i32
    }
    *rlen = nr as usize
  }
  return 0i32
}

// ============================================================================
// POSIX ustar Header Parsing, Formatting & Checksum Validation
// ============================================================================

fn is_zero_block(blk: &[u8]) -> bool
  requires blk.len() >= 512usize
{
  let n: usize = 512usize
  let mut i: usize = 0usize
  while i < n {
    if blk[i] != 0u8 {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn cstr_field_len(blk: &[u8], off: usize, max_len: usize) -> usize
  requires off + max_len <= blk.len()
{
  let mut i: usize = 0usize
  while i < max_len {
    if blk[off + i] == 0u8 {
      return i
    }
    i = i + 1usize
  }
  return max_len
}

fn parse_octal_strict(
  blk: &[u8],
  off: usize,
  width: usize,
  allow_empty_zero: bool,
  allow_base256: bool,
  out_val: &mut i64
) -> bool
  requires off + width <= blk.len()
{
  if width == 0usize {
    return false
  }
  // Optional GNU/POSIX base-256 positive binary integer encoding for size
  if allow_base256 && blk[off] == 128u8 {
    // Upper bytes must be 0 so it fits non-negative i64
    let mut k: usize = 1usize
    let mut v: u64 = 0u64
    while k < width {
      if k + 8usize <= width {
        if blk[off + k] != 0u8 {
          return false
        }
      } else {
        v = (v << 8u64) | (blk[off + k] as u64)
      }
      k = k + 1usize
    }
    if (v & 9223372036854775808u64) != 0u64 {
      return false
    }
    *out_val = v as i64
    return true
  }
  if allow_base256 && blk[off] == 255u8 {
    // Negative base-256 size is invalid
    return false
  }

  let mut i: usize = 0usize
  // Skip leading ASCII spaces
  while i < width && blk[off + i] == 32u8 {
    i = i + 1usize
  }
  let mut digits: usize = 0usize
  let mut val: i64 = 0i64
  while i < width {
    let b: u8 = blk[off + i]
    if b >= 48u8 && b <= 55u8 {
      if val > 1152921504606846975i64 {
        return false
      }
      val = (val * 8i64) + ((b - 48u8) as i64)
      digits = digits + 1usize
      i = i + 1usize
    } else {
      break
    }
  }
  // Trailing bytes must be spaces or NULs (once NUL is hit, stop checking)
  while i < width {
    let b: u8 = blk[off + i]
    if b == 0u8 {
      break
    }
    if b != 32u8 {
      return false
    }
    i = i + 1usize
  }
  if digits == 0usize {
    if allow_empty_zero {
      *out_val = 0i64
      return true
    }
    return false
  }
  *out_val = val
  return true
}

fn verify_header_checksum(hdr: &[u8]) -> bool
  requires hdr.len() >= 512usize
{
  let mut stored: i64 = 0i64
  if !parse_octal_strict(hdr, 148usize, 8usize, false, false, &mut stored) {
    return false
  }
  let mut usum: i64 = 0i64
  let mut ssum: i64 = 0i64
  let n: usize = 512usize
  let mut i: usize = 0usize
  while i < n {
    let b: u8 = if i >= 148usize && i < 156usize { 32u8 } else { hdr[i] }
    usum = usum + (b as i64)
    if b >= 128u8 {
      ssum = ssum + ((b as i64) - 256i64)
    } else {
      ssum = ssum + (b as i64)
    }
    i = i + 1usize
  }
  if stored == usum {
    return true
  }
  if ssum >= 0i64 && stored == ssum {
    return true
  }
  return false
}

fn format_octal(hdr: &mut [u8], off: usize, width: usize, val: u64, chksum_style: bool)
  requires off + width <= hdr.len()
  requires width >= 2usize
{
  if chksum_style && width == 8usize {
    // Standard POSIX ustar checksum: 6 octal digits + NUL + space
    let mut v: u64 = val
    let mut idx: usize = 6usize
    while idx > 0usize {
      idx = idx - 1usize
      hdr[off + idx] = ((v & 7u64) as u8) + 48u8
      v = v >> 3u64
    }
    hdr[off + 6usize] = 0u8
    hdr[off + 7usize] = 32u8
    return
  }
  // Standard POSIX ustar numeric field: (width - 1) octal digits + NUL
  let mut v: u64 = val
  let mut idx: usize = width - 1usize
  hdr[off + idx] = 0u8
  while idx > 0usize {
    idx = idx - 1usize
    hdr[off + idx] = ((v & 7u64) as u8) + 48u8
    v = v >> 3u64
  }
}

fn write_ustar_header_checksum(hdr: &mut [u8])
  requires hdr.len() >= 512usize
{
  let mut i: usize = 148usize
  while i < 156usize {
    hdr[i] = 32u8
    i = i + 1usize
  }
  let mut sum: u64 = 0u64
  let n: usize = 512usize
  i = 0usize
  while i < n {
    sum = sum + (hdr[i] as u64)
    i = i + 1usize
  }
  format_octal(hdr, 148usize, 8usize, sum, true)
}

fn has_ustar_magic(hdr: &[u8]) -> bool
  requires hdr.len() >= BLOCK_SIZE
{
  // Accepts "ustar\0" (POSIX) and "ustar " (GNU)
  if hdr[257usize] != 117u8 { return false }
  if hdr[258usize] != 115u8 { return false }
  if hdr[259usize] != 116u8 { return false }
  if hdr[260usize] != 97u8 { return false }
  if hdr[261usize] != 114u8 { return false }
  return hdr[262usize] == 0u8 || hdr[262usize] == 32u8
}

// ============================================================================
// PAX Extended Header Parsing & Formatting ('x' and 'g')
// ============================================================================

fn parse_dec_i64(buf: &[u8], off: usize, len: usize, allow_neg: bool, out_val: &mut i64) -> bool
  requires off + len <= buf.len()
{
  if len == 0usize {
    return false
  }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if allow_neg && buf[off] == 45u8 {
    neg = true
    i = 1usize
    if i >= len {
      return false
    }
  }
  let mut val: i64 = 0i64
  while i < len {
    let b: u8 = buf[off + i]
    if b < 48u8 || b > 57u8 {
      return false
    }
    let d: i64 = (b - 48u8) as i64
    if val > 922337203685477580i64 {
      return false
    }
    if val == 922337203685477580i64 && d > 7i64 {
      return false
    }
    val = val * 10i64 + d
    i = i + 1usize
  }
  *out_val = if neg { 0i64 - val } else { val }
  return true
}

fn parse_pax_mtime(buf: &[u8], off: usize, len: usize, out_val: &mut i64) -> bool
  requires off + len <= buf.len()
{
  if len == 0usize {
    return false
  }
  // Split at optional '.' fractional seconds
  let mut dot: usize = len
  let mut i: usize = 0usize
  while i < len {
    if buf[off + i] == 46u8 {
      dot = i
      break
    }
    i = i + 1usize
  }
  // Validate fractional digits if present
  if dot < len {
    let mut j: usize = dot + 1usize
    while j < len {
      let b: u8 = buf[off + j]
      if b < 48u8 || b > 57u8 {
        return false
      }
      j = j + 1usize
    }
  }
  if off + dot > buf.len() {
    return false
  }
  return parse_dec_i64(buf, off, dot, true, out_val)
}

fn parse_pax_payload(
  data: &[u8],
  dlen: usize,
  pax_path: &mut [u8],
  pax_path_len: &mut usize,
  has_pax_path: &mut bool,
  pax_link: &mut [u8],
  pax_link_len: &mut usize,
  has_pax_link: &mut bool,
  pax_size: &mut i64,
  has_pax_size: &mut bool,
  pax_mtime: &mut i64,
  has_pax_mtime: &mut bool
) -> bool
  requires dlen <= data.len()
  requires pax_path.len() >= PATH_MAX_LEN
  requires pax_link.len() >= PATH_MAX_LEN
{
  let mut pos: usize = 0usize
  while pos < dlen {
    // Parse decimal length up to space
    let mut sp: usize = pos
    while sp < dlen && data[sp] != 32u8 {
      sp = sp + 1usize
    }
    if sp == pos || sp >= dlen {
      return false
    }
    let mut rec_len_i64: i64 = 0i64
    if pos + (sp - pos) > data.len() {
      return false
    }
    if !parse_dec_i64(data, pos, sp - pos, false, &mut rec_len_i64) {
      return false
    }
    if rec_len_i64 < 5i64 {
      return false
    }
    let rec_len: usize = rec_len_i64 as usize
    if rec_len > dlen - pos {
      return false
    }
    let rec_end: usize = pos + rec_len
    if data[rec_end - 1usize] != 10u8 {
      return false
    }
    // Find '=' between sp+1 and rec_end-1
    let key_start: usize = sp + 1usize
    let mut eq: usize = key_start
    while eq < rec_end - 1usize && data[eq] != 61u8 {
      eq = eq + 1usize
    }
    if eq == key_start || eq >= rec_end - 1usize {
      return false
    }
    let key_len: usize = eq - key_start
    let val_start: usize = eq + 1usize
    let val_len: usize = (rec_end - 1usize) - val_start
    if key_start + key_len > data.len() {
      return false
    }
    if val_start + val_len > data.len() {
      return false
    }

    if slice_eq_lit(data, key_start, key_len, "path") {
      if val_len == 0usize || val_len >= PATH_MAX_LEN {
        return false
      }
      let mut ci: usize = 0usize
      while ci < val_len {
        if data[val_start + ci] == 0u8 {
          return false
        }
        pax_path[ci] = data[val_start + ci]
        ci = ci + 1usize
      }
      *pax_path_len = val_len
      *has_pax_path = true
    } else if slice_eq_lit(data, key_start, key_len, "linkpath") {
      if val_len == 0usize || val_len >= PATH_MAX_LEN {
        return false
      }
      let mut ci: usize = 0usize
      while ci < val_len {
        if data[val_start + ci] == 0u8 {
          return false
        }
        pax_link[ci] = data[val_start + ci]
        ci = ci + 1usize
      }
      *pax_link_len = val_len
      *has_pax_link = true
    } else if slice_eq_lit(data, key_start, key_len, "size") {
      let mut sz: i64 = 0i64
      if !parse_dec_i64(data, val_start, val_len, false, &mut sz) {
        return false
      }
      *pax_size = sz
      *has_pax_size = true
    } else if slice_eq_lit(data, key_start, key_len, "mtime") {
      let mut mt: i64 = 0i64
      if !parse_pax_mtime(data, val_start, val_len, &mut mt) {
        return false
      }
      *pax_mtime = mt
      *has_pax_mtime = true
    }

    pos = rec_end
  }
  return true
}

fn dec_digits_u64(v: u64) -> usize {
  if v == 0u64 { return 1usize }
  let mut x: u64 = v
  let mut d: usize = 0usize
  while x > 0u64 {
    d = d + 1usize
    x = x / 10u64
  }
  return d
}

fn append_pax_record(
  out: &mut [u8],
  pos: usize,
  key: str,
  val: &[u8],
  vlen: usize
) -> usize
  requires vlen <= val.len()
{
  // "<len> <key>=<val>\n"
  let body_len: usize = 1usize + key.len() + 1usize + vlen + 1usize
  let mut total_len: usize = body_len + dec_digits_u64(body_len as u64)
  if dec_digits_u64(total_len as u64) + body_len != total_len {
    total_len = body_len + dec_digits_u64(total_len as u64)
  }
  let mut p: usize = b_push_u64_dec(out, pos, total_len as u64)
  p = b_push(out, p, 32u8)
  p = b_push_lit(out, p, key)
  p = b_push(out, p, 61u8)
  p = b_push_slice(out, p, val, 0usize, vlen)
  p = b_push(out, p, 10u8)
  return p
}

// ============================================================================
// Security: Path Normalization, Traversal & Symlink-Escape Guards
// ============================================================================

// Validates and normalizes an archive entry path for extraction:
//   - Rejects empty paths, NUL bytes, leading '/' absolute paths, and ANY '..'
//     component anywhere in the path.
//   - Strips redundant leading './', repeated '/', and trailing '/'.
//   - Sets *out_is_dot = true if the path normalizes to '.' (allowed only for dir).
fn validate_and_norm_extract_path(
  raw: &[u8],
  rlen: usize,
  clean: &mut [u8],
  out_clen: &mut usize,
  out_is_dot: &mut bool
) -> bool
  requires rlen <= raw.len()
  requires clean.len() >= PATH_MAX_LEN
{
  if rlen == 0usize || rlen >= PATH_MAX_LEN {
    return false
  }
  // Reject leading '/' (absolute path), and what only Windows reads as a way out
  if raw[0usize] == 47u8 || !name_means_the_same_here(raw, 0usize, rlen) {
    return false
  }
  // Check for NUL bytes anywhere
  let mut i: usize = 0usize
  while i < rlen {
    if raw[i] == 0u8 {
      return false
    }
    i = i + 1usize
  }

  let mut out_pos: usize = 0usize
  let mut pos: usize = 0usize
  while pos < rlen {
    while pos < rlen && raw[pos] == 47u8 {
      pos = pos + 1usize
    }
    if pos >= rlen {
      break
    }
    let start: usize = pos
    while pos < rlen && raw[pos] != 47u8 {
      pos = pos + 1usize
    }
    let clen: usize = pos - start
    // Reject '..' component anywhere
    if clen == 2usize && raw[start] == 46u8 && raw[start + 1usize] == 46u8 {
      return false
    }
    // Skip '.' component
    if clen == 1usize && raw[start] == 46u8 {
      continue
    }
    if out_pos > 0usize {
      if out_pos + 1usize >= PATH_MAX_LEN {
        return false
      }
      clean[out_pos] = 47u8
      out_pos = out_pos + 1usize
    }
    if out_pos + clen >= PATH_MAX_LEN {
      return false
    }
    let mut k: usize = 0usize
    while k < clen {
      clean[out_pos + k] = raw[start + k]
      k = k + 1usize
    }
    out_pos = out_pos + clen
  }

  if out_pos == 0usize {
    *out_clen = 0usize
    *out_is_dot = true
    return true
  }
  *out_clen = out_pos
  *out_is_dot = false
  return true
}

// Validates that a symlink at `clean_path` pointing to `target` cannot escape
// the extraction root:
//   - Rejects empty targets, NUL bytes, and absolute targets (leading '/').
//   - Tracks depth starting from parent directory depth of `clean_path` and
//     rejects if any '..' drops depth below 0.
fn validate_symlink_target(
  clean_path: &[u8],
  clen: usize,
  target: &[u8],
  tlen: usize
) -> bool
  requires clen <= clean_path.len()
  requires tlen <= target.len()
{
  if tlen == 0usize || tlen >= PATH_MAX_LEN {
    return false
  }
  if target[0usize] == 47u8 || !name_means_the_same_here(target, 0usize, tlen) {
    return false
  }
  let mut i: usize = 0usize
  while i < tlen {
    if target[i] == 0u8 {
      return false
    }
    i = i + 1usize
  }
  // Parent directory depth = number of '/' in normalized clean_path
  let mut depth: i64 = 0i64
  i = 0usize
  while i < clen {
    if clean_path[i] == 47u8 {
      depth = depth + 1i64
    }
    i = i + 1usize
  }

  let mut pos: usize = 0usize
  while pos < tlen {
    while pos < tlen && target[pos] == 47u8 {
      pos = pos + 1usize
    }
    if pos >= tlen {
      break
    }
    let start: usize = pos
    while pos < tlen && target[pos] != 47u8 {
      pos = pos + 1usize
    }
    let part_len: usize = pos - start
    if part_len == 1usize && target[start] == 46u8 {
      continue
    }
    if part_len == 2usize && target[start] == 46u8 && target[start + 1usize] == 46u8 {
      depth = depth - 1i64
      if depth < 0i64 {
        return false
      }
    } else {
      depth = depth + 1i64
    }
  }
  return true
}

// Ensures every parent component of `clean_path` exists as a real directory
// (NEVER a symlink or regular file). Creates missing parent dirs with 0755.
fn ensure_safe_parents(
  clean_path: &[u8],
  clen: usize,
  st: &mut [u8],
  cpath: &mut [u8]
) -> i32
  requires clen <= clean_path.len()
  requires st.len() >= STAT_BUF_SIZE
  requires cpath.len() >= PATH_MAX_LEN
{
  let mut i: usize = 0usize
  while i < clen {
    if clean_path[i] == 47u8 && i > 0usize {
      if i > clean_path.len() {
        return -1i32
      }
      if do_lstat(clean_path, i, st, cpath) == 0i32 {
        let ftype: u32 = stat_mode(st) & S_IFMT
        if ftype == S_IFLNK {
          err_msg_arg("refusing to traverse symlink parent: ", clean_path, i, "")
          return -1i32
        }
        if ftype != S_IFDIR {
          err_msg_arg("parent component is not a directory: ", clean_path, i, "")
          return -1i32
        }
      } else {
        // 0755 = 493
        if do_mkdir(clean_path, i, 493i32, cpath) != 0i32 {
          err_msg_arg("cannot create parent directory: ", clean_path, i, "")
          return -1i32
        }
      }
    }
    i = i + 1usize
  }
  return 0i32
}

// ============================================================================
// Verbose Listing Formatter (-tv)
// ============================================================================

fn format_mode_chars(out: &mut [u8], pos: usize, typeflag: u8, mode: u32) -> usize {
  let mut p: usize = pos
  let tc: u8 = if typeflag == 53u8 {
    100u8
  } else if typeflag == 50u8 {
    108u8
  } else {
    45u8
  }
  p = b_push(out, p, tc)
  p = b_push(out, p, if (mode & 256u32) != 0u32 { 114u8 } else { 45u8 })
  p = b_push(out, p, if (mode & 128u32) != 0u32 { 119u8 } else { 45u8 })
  p = b_push(out, p, if (mode & 64u32) != 0u32 { 120u8 } else { 45u8 })
  p = b_push(out, p, if (mode & 32u32) != 0u32 { 114u8 } else { 45u8 })
  p = b_push(out, p, if (mode & 16u32) != 0u32 { 119u8 } else { 45u8 })
  p = b_push(out, p, if (mode & 8u32) != 0u32 { 120u8 } else { 45u8 })
  p = b_push(out, p, if (mode & 4u32) != 0u32 { 114u8 } else { 45u8 })
  p = b_push(out, p, if (mode & 2u32) != 0u32 { 119u8 } else { 45u8 })
  p = b_push(out, p, if (mode & 1u32) != 0u32 { 120u8 } else { 45u8 })
  return p
}

// Howard Hinnant civil-from-days UTC formatter: "YYYY-MM-DD HH:MM"
fn format_utc_mtime(out: &mut [u8], pos: usize, unix_sec: i64) -> usize {
  let s: i64 = if unix_sec < 0i64 { 0i64 } else { unix_sec }
  let days: i64 = s / 86400i64
  let rem: i64 = s % 86400i64
  let hour: i64 = rem / 3600i64
  let min: i64 = (rem % 3600i64) / 60i64

  let z: i64 = days + 719468i64
  let era: i64 = z / 146097i64
  let doe: i64 = z - era * 146097i64
  let yoe: i64 = (doe - doe / 1460i64 + doe / 36524i64 - doe / 146096i64) / 365i64
  let mut y: i64 = yoe + era * 400i64
  let doy: i64 = doe - (365i64 * yoe + yoe / 4i64 - yoe / 100i64)
  let mp: i64 = (5i64 * doy + 2i64) / 153i64
  let d: i64 = doy - (153i64 * mp + 2i64) / 5i64 + 1i64
  let m: i64 = if mp < 10i64 { mp + 3i64 } else { mp - 9i64 }
  if m <= 2i64 {
    y = y + 1i64
  }

  let mut p: usize = b_push_4dec(out, pos, y)
  p = b_push(out, p, 45u8)
  p = b_push_2dec(out, p, m)
  p = b_push(out, p, 45u8)
  p = b_push_2dec(out, p, d)
  p = b_push(out, p, 32u8)
  p = b_push_2dec(out, p, hour)
  p = b_push(out, p, 58u8)
  p = b_push_2dec(out, p, min)
  return p
}

// ============================================================================
// Archive Creation (-c)
// ============================================================================

fn emit_pax_header_if_needed(
  out_fd: i32,
  wbuf: &mut [u8],
  wpos: &mut usize,
  hdr: &mut [u8],
  arch_path: &[u8],
  aplen: usize,
  link_buf: &[u8],
  llen: usize,
  file_size: i64,
  need_pax_path: bool,
  need_pax_link: bool,
  need_pax_size: bool
) -> i32
  requires wbuf.len() >= IO_BUF_SIZE
  requires hdr.len() >= BLOCK_SIZE
  requires hdr.len() >= 512usize
  requires aplen <= arch_path.len()
  requires llen <= link_buf.len()
{
  if !need_pax_path && !need_pax_link && !need_pax_size {
    return 0i32
  }
  region r {
    let mut pax = alloc<u8>(16384usize) in r
    let mut ppos: usize = 0usize
    if need_pax_path {
      ppos = append_pax_record(pax, ppos, "path", arch_path, aplen)
    }
    if need_pax_link {
      ppos = append_pax_record(pax, ppos, "linkpath", link_buf, llen)
    }
    if need_pax_size {
      let mut sbuf = alloc<u8>(32usize) in r
      let slen: usize = b_push_u64_dec(sbuf, 0usize, file_size as u64)
      if slen > sbuf.len() {
        return -1i32
      }
      ppos = append_pax_record(pax, ppos, "size", sbuf, slen)
    }
    zero_slice(hdr, 0usize, BLOCK_SIZE)
    // PAX header dummy name: "PaxHeaders.0/entry"
    let mut np: usize = b_push_lit(hdr, 0usize, "PaxHeaders.0/entry")
    let _np: usize = np
    format_octal(hdr, 100usize, 8usize, 420u64, false)
    format_octal(hdr, 108usize, 8usize, 0u64, false)
    format_octal(hdr, 116usize, 8usize, 0u64, false)
    format_octal(hdr, 124usize, 12usize, ppos as u64, false)
    format_octal(hdr, 136usize, 12usize, 0u64, false)
    hdr[156usize] = 120u8 // 'x'
    hdr[257usize] = 117u8 // 'u'
    hdr[258usize] = 115u8 // 's'
    hdr[259usize] = 116u8 // 't'
    hdr[260usize] = 97u8  // 'a'
    hdr[261usize] = 114u8 // 'r'
    hdr[262usize] = 0u8
    hdr[263usize] = 48u8  // '0'
    hdr[264usize] = 48u8  // '0'
    format_octal(hdr, 329usize, 8usize, 0u64, false)
    format_octal(hdr, 337usize, 8usize, 0u64, false)
    write_ustar_header_checksum(hdr)
    if sw_write(out_fd, wbuf, wpos, hdr, 0usize, BLOCK_SIZE) != 0i32 {
      return -1i32
    }
    if 0usize + ppos > pax.len() {
      return -1i32
    }
    if sw_write(out_fd, wbuf, wpos, pax, 0usize, ppos) != 0i32 {
      return -1i32
    }
    let rem: usize = ppos % BLOCK_SIZE
    if rem != 0usize {
      if sw_write_zeros(out_fd, wbuf, wpos, BLOCK_SIZE - rem) != 0i32 {
        return -1i32
      }
    }
  }
  return 0i32
}

// Writes one entry (regular file, directory, or symlink) into the archive stream.
fn write_archive_entry(
  out_fd: i32,
  wbuf: &mut [u8],
  wpos: &mut usize,
  io_buf: &mut [u8],
  hdr: &mut [u8],
  fs_path: &[u8],
  fplen: usize,
  st: &[u8],
  link_buf: &mut [u8],
  arch_path: &mut [u8],
  cpath: &mut [u8],
  verbose: bool
) -> i32
  requires wbuf.len() >= IO_BUF_SIZE
  requires io_buf.len() >= IO_BUF_SIZE
  requires hdr.len() >= BLOCK_SIZE
  requires hdr.len() >= 512usize
  requires fplen <= fs_path.len()
  requires st.len() >= STAT_BUF_SIZE
  requires link_buf.len() >= PATH_MAX_LEN
  requires link_buf.len() >= 1usize
  requires arch_path.len() >= PATH_MAX_LEN
  requires cpath.len() >= PATH_MAX_LEN
{
  let mode_full: u32 = stat_mode(st)
  let ftype: u32 = mode_full & S_IFMT
  let perm_mode: u32 = mode_full & 4095u32
  let uid: u32 = stat_uid(st)
  let gid: u32 = stat_gid(st)
  let mtime_raw: i64 = stat_mtime(st)
  let mtime_u64: u64 = if mtime_raw < 0i64 { 0u64 } else { mtime_raw as u64 }

  let mut typeflag: u8 = 48u8 // '0'
  let mut file_size: i64 = 0i64
  let mut link_len: usize = 0usize

  if ftype == S_IFREG {
    typeflag = 48u8
    file_size = stat_size(st)
    if file_size < 0i64 {
      err_msg_arg("negative file size: ", fs_path, fplen, "")
      return -1i32
    }
  } else if ftype == S_IFDIR {
    typeflag = 53u8 // '5'
    file_size = 0i64
  } else if ftype == S_IFLNK {
    typeflag = 50u8 // '2'
    file_size = 0i64
    let lr: i64 = do_readlink(fs_path, fplen, link_buf, cpath)
    if lr < 0i64 || (lr as usize) >= PATH_MAX_LEN {
      err_msg_arg("cannot read symlink target: ", fs_path, fplen, "")
      return -1i32
    }
    link_len = lr as usize
  } else {
    err_msg_arg("unsupported special file type: ", fs_path, fplen, "")
    return -1i32
  }

  // Build archive path: strip leading '/' so created archives stay relative & safe
  let mut start: usize = 0usize
  while start < fplen && fs_path[start] == 47u8 {
    start = start + 1usize
  }
  let mut aplen: usize = 0usize
  let mut ci: usize = start
  while ci < fplen && aplen + 2usize < PATH_MAX_LEN {
    arch_path[aplen] = fs_path[ci]
    aplen = aplen + 1usize
    ci = ci + 1usize
  }
  if aplen == 0usize {
    arch_path[0usize] = 46u8
    aplen = 1usize
  }
  // Directories get a trailing '/' per POSIX/bsdtar convention
  if ftype == S_IFDIR && arch_path[aplen - 1usize] != 47u8 {
    if aplen + 1usize >= PATH_MAX_LEN {
      err_msg("archive path exceeds PATH_MAX")
      return -1i32
    }
    arch_path[aplen] = 47u8
    aplen = aplen + 1usize
  }

  // Split archive path into ustar prefix (<= 155) + name (<= 100) if possible
  let mut name_off: usize = 0usize
  let mut name_len: usize = aplen
  let mut pref_len: usize = 0usize
  let mut need_pax_path: bool = false

  if aplen > 100usize {
    let mut found_split: bool = false
    if aplen <= 256usize {
      let mut max_s: usize = if aplen >= 2usize { aplen - 2usize } else { 0usize }
      if max_s > 155usize {
        max_s = 155usize
      }
      let mut s: usize = max_s
      while s > 0usize {
        if arch_path[s] == 47u8 {
          let rem_len: usize = aplen - s - 1usize
          if rem_len >= 1usize && rem_len <= 100usize {
            pref_len = s
            name_off = s + 1usize
            name_len = rem_len
            found_split = true
            break
          }
        }
        s = s - 1usize
      }
    }
    if !found_split {
      need_pax_path = true
      pref_len = 0usize
      name_off = 0usize
      name_len = 100usize
    }
  }

  let need_pax_link: bool = link_len > 100usize
  let need_pax_size: bool = file_size > MAX_USTAR_SIZE
  if aplen > arch_path.len() {
    return -1i32
  }
  if link_len > link_buf.len() {
    return -1i32
  }

  if emit_pax_header_if_needed(
    out_fd, wbuf, wpos, hdr, arch_path, aplen, link_buf, link_len,
    file_size, need_pax_path, need_pax_link, need_pax_size
  ) != 0i32 {
    return -1i32
  }

  // Build 512-byte ustar header
  zero_slice(hdr, 0usize, BLOCK_SIZE)
  if 0usize + name_len > hdr.len() {
    return -1i32
  }
  if name_off + name_len > arch_path.len() {
    return -1i32
  }
  copy_range(hdr, 0usize, arch_path, name_off, name_len)
  format_octal(hdr, 100usize, 8usize, perm_mode as u64, false)
  format_octal(hdr, 108usize, 8usize, (uid as u64) & 2097151u64, false)
  format_octal(hdr, 116usize, 8usize, (gid as u64) & 2097151u64, false)
  let hdr_size_u64: u64 = if need_pax_size { 0u64 } else { file_size as u64 }
  format_octal(hdr, 124usize, 12usize, hdr_size_u64, false)
  format_octal(hdr, 136usize, 12usize, mtime_u64, false)
  hdr[156usize] = typeflag
  if link_len > 0usize {
    let copy_l: usize = if link_len > 100usize { 100usize } else { link_len }
    if 157usize + copy_l > hdr.len() {
      return -1i32
    }
    if 0usize + copy_l > link_buf.len() {
      return -1i32
    }
    copy_range(hdr, 157usize, link_buf, 0usize, copy_l)
  }
  hdr[257usize] = 117u8 // 'u'
  hdr[258usize] = 115u8 // 's'
  hdr[259usize] = 116u8 // 't'
  hdr[260usize] = 97u8  // 'a'
  hdr[261usize] = 114u8 // 'r'
  hdr[262usize] = 0u8
  hdr[263usize] = 48u8  // '0'
  hdr[264usize] = 48u8  // '0'
  format_octal(hdr, 329usize, 8usize, 0u64, false)
  format_octal(hdr, 337usize, 8usize, 0u64, false)
  if pref_len > 0usize {
    if 345usize + pref_len > hdr.len() {
      return -1i32
    }
    if 0usize + pref_len > arch_path.len() {
      return -1i32
    }
    copy_range(hdr, 345usize, arch_path, 0usize, pref_len)
  }
  write_ustar_header_checksum(hdr)

  if sw_write(out_fd, wbuf, wpos, hdr, 0usize, BLOCK_SIZE) != 0i32 {
    err_msg("write error on archive header")
    return -1i32
  }

  // Stream regular file contents in 64 KiB chunks
  if ftype == S_IFREG && file_size > 0i64 {
    let infd: i32 = do_open_ro(fs_path, fplen, true, cpath)
    if infd < 0i32 {
      err_msg_arg("cannot open input file: ", fs_path, fplen, "")
      return -1i32
    }
    let mut rem: i64 = file_size
    while rem > 0i64 {
      let want: usize = if rem > (IO_BUF_SIZE as i64) { IO_BUF_SIZE } else { rem as usize }
      let nr: i64 = read_fd_range(infd, io_buf, want)
      if nr <= 0i64 {
        let _cl: i32 = close_fd(infd)
        err_msg_arg("unexpected EOF or read error on file: ", fs_path, fplen, "")
        return -1i32
      }
      let got: usize = nr as usize
      if got > want {
        let _cl: i32 = close_fd(infd)
        return -1i32
      }
      if 0usize + got > io_buf.len() {
        let _cl: i32 = close_fd(infd)
        return -1i32
      }
      if sw_write(out_fd, wbuf, wpos, io_buf, 0usize, got) != 0i32 {
        let _cl: i32 = close_fd(infd)
        err_msg("write error on archive payload")
        return -1i32
      }
      rem = rem - (got as i64)
    }
    let _cl: i32 = close_fd(infd)

    let pad_rem: usize = ((file_size as u64) % (BLOCK_SIZE as u64)) as usize
    if pad_rem != 0usize {
      if sw_write_zeros(out_fd, wbuf, wpos, BLOCK_SIZE - pad_rem) != 0i32 {
        err_msg("write error on archive padding")
        return -1i32
      }
    }
  }

  if verbose {
    stderr_verbose("a ", arch_path, aplen)
  }
  return 0i32
}

fn run_create(
  out_fd: i32,
  root_arena: &[u8],
  root_off: &[usize],
  root_len: &[usize],
  n_roots: usize,
  verbose: bool,
  have_out_id: bool,
  out_dev: u32,
  out_ino: u64
) -> i32
  requires root_arena.len() >= ROOT_ARENA_CAP
  requires root_off.len() >= MAX_ROOTS
  requires root_len.len() >= MAX_ROOTS
  requires n_roots <= MAX_ROOTS
{
  region r {
    let mut wbuf = alloc<u8>(IO_BUF_SIZE) in r
    let mut io_buf = alloc<u8>(IO_BUF_SIZE) in r
    let mut hdr = alloc<u8>(BLOCK_SIZE) in r
    let mut st = alloc<u8>(STAT_BUF_SIZE) in r
    let mut link_buf = alloc<u8>(PATH_MAX_LEN) in r
    let mut arch_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut cpath = alloc<u8>(PATH_MAX_LEN) in r
    let mut full_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut cur_dir = alloc<u8>(PATH_MAX_LEN) in r
    let mut dent_copy = alloc<u8>(DIRENT_COPY_SIZE) in r
    let mut dir_arena = alloc<u8>(DIR_ARENA_CAP) in r
    let mut stk_off = alloc<usize>(MAX_DFS_STACK) in r
    let mut stk_len = alloc<usize>(MAX_DFS_STACK) in r

    let mut wpos: usize = 0usize

    let mut ri: usize = 0usize
    while ri < n_roots {
      let ro: usize = root_off[ri]
      let rl_raw: usize = root_len[ri]
      if ro + rl_raw > ROOT_ARENA_CAP || rl_raw == 0usize || rl_raw >= PATH_MAX_LEN {
        err_msg("invalid source path")
        return 1i32
      }
      // Trim trailing slashes except for single "/"
      let mut rl: usize = rl_raw
      while rl > 1usize && root_arena[ro + rl - 1usize] == 47u8 {
        rl = rl - 1usize
      }
      if 0usize + rl > full_path.len() {
        err_msg("invalid source path")
        return 1i32
      }
      if rl > full_path.len() {
        err_msg("invalid source path")
        return 1i32
      }
      if ro + rl > root_arena.len() {
        err_msg("invalid source path")
        return 1i32
      }
      copy_range(full_path, 0usize, root_arena, ro, rl)

      if do_lstat(full_path, rl, st, cpath) != 0i32 {
        err_msg_arg("cannot stat source path: ", full_path, rl, "")
        return 1i32
      }
      if have_out_id && stat_dev(st) == out_dev && stat_ino(st) == out_ino {
        ri = ri + 1usize
        continue
      }
      if write_archive_entry(
        out_fd, wbuf, &mut wpos, io_buf, hdr, full_path, rl, st, link_buf, arch_path, cpath, verbose
      ) != 0i32 {
        return 1i32
      }

      if (stat_mode(st) & S_IFMT) == S_IFDIR {
        let mut sp: usize = 0usize
        let mut arena_top: usize = 0usize
        if rl + 1usize > DIR_ARENA_CAP {
          err_msg("directory arena exhausted")
          return 1i32
        }
        if 0usize + rl > dir_arena.len() {
          err_msg("directory arena exhausted")
          return 1i32
        }
        copy_range(dir_arena, 0usize, full_path, 0usize, rl)
        dir_arena[rl] = 0u8
        stk_off[0usize] = 0usize
        stk_len[0usize] = rl
        arena_top = rl + 1usize
        sp = 1usize

        while sp > 0usize {
          sp = sp - 1usize
          let doff: usize = stk_off[sp]
          let dlen: usize = stk_len[sp]
          if dlen >= PATH_MAX_LEN || doff + dlen > DIR_ARENA_CAP {
            err_msg("directory path buffer overflow")
            return 1i32
          }
          if 0usize + dlen > cur_dir.len() {
            err_msg("directory path buffer overflow")
            return 1i32
          }
          if dlen > cur_dir.len() {
            err_msg("directory path buffer overflow")
            return 1i32
          }
          if 0usize + dlen > full_path.len() {
            err_msg("directory path buffer overflow")
            return 1i32
          }
          if doff + dlen > dir_arena.len() {
            err_msg("directory path buffer overflow")
            return 1i32
          }
          copy_range(cur_dir, 0usize, dir_arena, doff, dlen)
          cur_dir[dlen] = 0u8
          arena_top = doff

          let dp: i64 = dir_open_bytes(&cur_dir[0usize..dlen])
          if dp <= 0i64 {
            err_msg_arg("cannot open directory: ", cur_dir, dlen, "")
            return 1i32
          }

          let needs_slash: bool = dlen > 0usize && cur_dir[dlen - 1usize] != 47u8
          copy_range(full_path, 0usize, cur_dir, 0usize, dlen)
          let mut prefix_len: usize = dlen
          if needs_slash {
            if prefix_len + 1usize >= PATH_MAX_LEN {
              let _cd: i32 = dir_close(dp)
              err_msg("path exceeds PATH_MAX")
              return 1i32
            }
            full_path[prefix_len] = 47u8
            prefix_len = prefix_len + 1usize
          }

          let mut ent_name = [0u8; 256]
          let mut ent_nlen = [0usize; 1]
          let mut ent_type = [0u8; 1]
          while true {
            let rc_ent: i32 = dir_next_entry(dp, &mut ent_name, &mut ent_nlen, &mut ent_type)
            if rc_ent <= 0i32 {
              break
            }
            let namlen: usize = ent_nlen[0usize]
            if namlen == 0usize || namlen >= 256usize {
              continue
            }
            let b0: u8 = ent_name[0usize]
            if namlen == 1usize && b0 == 46u8 {
              continue
            }
            if namlen == 2usize && b0 == 46u8 && ent_name[1usize] == 46u8 {
              continue
            }
            if prefix_len + namlen >= PATH_MAX_LEN {
              let _cd: i32 = dir_close(dp)
              err_msg("path exceeds PATH_MAX")
              return 1i32
            }
            let mut ni: usize = 0usize
            while ni < namlen {
              full_path[prefix_len + ni] = ent_name[ni]
              ni = ni + 1usize
            }
            let elen: usize = prefix_len + namlen
            if elen > full_path.len() {
              let _cd: i32 = dir_close(dp)
              err_msg("path exceeds PATH_MAX")
              return 1i32
            }
            if 0usize + elen > full_path.len() {
              let _cd: i32 = dir_close(dp)
              err_msg("path exceeds PATH_MAX")
              return 1i32
            }

            if do_lstat(full_path, elen, st, cpath) != 0i32 {
              let _cd: i32 = dir_close(dp)
              err_msg_arg("cannot stat entry: ", full_path, elen, "")
              return 1i32
            }
            if have_out_id && stat_dev(st) == out_dev && stat_ino(st) == out_ino {
              continue
            }
            if write_archive_entry(
              out_fd, wbuf, &mut wpos, io_buf, hdr, full_path, elen, st, link_buf, arch_path, cpath, verbose
            ) != 0i32 {
              let _cd: i32 = dir_close(dp)
              return 1i32
            }

            if (stat_mode(st) & S_IFMT) == S_IFDIR {
              if sp >= MAX_DFS_STACK || arena_top + elen + 1usize > DIR_ARENA_CAP {
                let _cd: i32 = dir_close(dp)
                err_msg("directory stack or arena exhausted")
                return 1i32
              }
              if arena_top + elen > dir_arena.len() {
                let _cd: i32 = dir_close(dp)
                err_msg("directory stack or arena exhausted")
                return 1i32
              }
              copy_range(dir_arena, arena_top, full_path, 0usize, elen)
              dir_arena[arena_top + elen] = 0u8
              stk_off[sp] = arena_top
              stk_len[sp] = elen
              arena_top = arena_top + elen + 1usize
              sp = sp + 1usize
            }
          }
          let _cd: i32 = dir_close(dp)
        }
      }

      ri = ri + 1usize
    }

    // Write standard POSIX two 512-byte zero EOF blocks
    if sw_write_zeros(out_fd, wbuf, &mut wpos, 1024usize) != 0i32 {
      err_msg("write error on archive trailer")
      return 1i32
    }
    if sw_flush(out_fd, wbuf, &mut wpos) != 0i32 {
      err_msg("flush error on archive")
      return 1i32
    }
  }
  return 0i32
}

// ============================================================================
// Archive Listing (-t) & Safe Extraction (-x)
// ============================================================================

fn path_matches_filter(
  entry: &[u8],
  elen: usize,
  root_arena: &[u8],
  root_off: &[usize],
  root_len: &[usize],
  n_roots: usize
) -> bool
  requires elen <= entry.len()
  requires root_arena.len() >= ROOT_ARENA_CAP
  requires root_off.len() >= MAX_ROOTS
  requires root_len.len() >= MAX_ROOTS
  requires n_roots <= MAX_ROOTS
{
  if n_roots == 0usize {
    return true
  }
  // Trim trailing '/' on entry for comparison
  let mut el: usize = elen
  while el > 1usize && entry[el - 1usize] == 47u8 {
    el = el - 1usize
  }
  let mut i: usize = 0usize
  while i < n_roots {
    let ro: usize = root_off[i]
    let mut rl: usize = root_len[i]
    if ro + rl <= ROOT_ARENA_CAP {
      while rl > 1usize && root_arena[ro + rl - 1usize] == 47u8 {
        rl = rl - 1usize
      }
      if el >= rl {
        let mut eq: bool = true
        let mut k: usize = 0usize
        while k < rl {
          if entry[k] != root_arena[ro + k] {
            eq = false
            break
          }
          k = k + 1usize
        }
        if eq && (el == rl || entry[rl] == 47u8) {
          return true
        }
      }
    }
    i = i + 1usize
  }
  return false
}

fn flush_stdout_buf(out: &mut [u8], pos: &mut usize) -> i32
  requires out.len() >= IO_BUF_SIZE
{
  let p: usize = *pos
  if p == 0usize {
    return 0i32
  }
  if p > out.len() {
    return -1i32
  }
  let w: i64 = write_stdout_bytes(&out[0usize..p])
  *pos = 0usize
  if w < 0i64 {
    return -1i32
  }
  return 0i32
}

fn run_read_archive(
  in_fd: i32,
  is_extract: bool,
  verbose: bool,
  root_arena: &[u8],
  root_off: &[usize],
  root_len: &[usize],
  n_roots: usize
) -> i32
  requires root_arena.len() >= ROOT_ARENA_CAP
  requires root_off.len() >= MAX_ROOTS
  requires root_len.len() >= MAX_ROOTS
  requires n_roots <= MAX_ROOTS
{
  region r {
    let mut rbuf = alloc<u8>(IO_BUF_SIZE) in r
    let mut rpos: usize = 0usize
    let mut rlen: usize = 0usize

    let mut hdr = alloc<u8>(BLOCK_SIZE) in r
    let mut st = alloc<u8>(STAT_BUF_SIZE) in r
    let mut ts_buf = alloc<u8>(32usize) in r
    let mut out_buf = alloc<u8>(IO_BUF_SIZE) in r
    let mut out_pos: usize = 0usize
    let mut line_buf = alloc<u8>(9216usize) in r

    let mut entry_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut entry_link = alloc<u8>(PATH_MAX_LEN) in r
    let mut clean_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut cpath = alloc<u8>(PATH_MAX_LEN) in r
    let mut cpath2 = alloc<u8>(PATH_MAX_LEN) in r

    // Detect regular seekable archive file for O(1) lseek skip in -t / filtered -x
    let mut is_seekable: bool = false
    let mut file_total_size: i64 = 0i64
    let mut in_stf = [0u64; 15]
    if fstat_full_fields(in_fd, &mut in_stf) == 0i32 {
      tar_pack_stat(&in_stf, st)
      if (stat_mode(st) & S_IFMT) == S_IFREG {
        let fsz: i64 = stat_size(st)
        if fsz >= 0i64 {
          is_seekable = true
          file_total_size = fsz
        }
      }
    }

    // Per-entry PAX ('x') overrides
    let mut pax_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut pax_path_len: usize = 0usize
    let mut has_pax_path: bool = false
    let mut pax_link = alloc<u8>(PATH_MAX_LEN) in r
    let mut pax_link_len: usize = 0usize
    let mut has_pax_link: bool = false
    let mut pax_size: i64 = 0i64
    let mut has_pax_size: bool = false
    let mut pax_mtime: i64 = 0i64
    let mut has_pax_mtime: bool = false
    let mut pending_pax_x: bool = false

    // Global PAX ('g') defaults
    let mut gpax_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut gpax_path_len: usize = 0usize
    let mut has_gpax_path: bool = false
    let mut gpax_link = alloc<u8>(PATH_MAX_LEN) in r
    let mut gpax_link_len: usize = 0usize
    let mut has_gpax_link: bool = false
    let mut gpax_size: i64 = 0i64
    let mut has_gpax_size: bool = false
    let mut gpax_mtime: i64 = 0i64
    let mut has_gpax_mtime: bool = false

    // Deferred directory mode/mtime restoration stack (reverse order at end)
    let mut defer_arena = alloc<u8>(DEFER_ARENA_CAP) in r
    let mut defer_off = alloc<usize>(DEFER_DIR_CAP) in r
    let mut defer_len = alloc<usize>(DEFER_DIR_CAP) in r
    let mut defer_mode = alloc<u32>(DEFER_DIR_CAP) in r
    let mut defer_mtime = alloc<i64>(DEFER_DIR_CAP) in r
    let mut n_defer: usize = 0usize
    let mut defer_top: usize = 0usize

    let mut blocks_seen: usize = 0usize
    let mut zero_blocks: usize = 0usize

    while true {
      let got: i64 = sr_read_exact(in_fd, rbuf, &mut rpos, &mut rlen, hdr, BLOCK_SIZE)
      if got < 0i64 {
        err_msg("truncated archive header")
        return 1i32
      }
      if got == 0i64 {
        if blocks_seen == 0usize {
          err_msg("empty or truncated archive")
          return 1i32
        }
        if pending_pax_x {
          err_msg("dangling PAX extended header before EOF")
          return 1i32
        }
        if zero_blocks < 2usize {
          err_msg("truncated archive: missing two 512-byte EOF zero blocks")
          return 1i32
        }
        break
      }

      blocks_seen = blocks_seen + 1usize

      if is_zero_block(hdr) {
        if pending_pax_x {
          err_msg("dangling PAX extended header before zero block")
          return 1i32
        }
        zero_blocks = zero_blocks + 1usize
        if zero_blocks >= 2usize {
          break
        }
        continue
      }

      if zero_blocks > 0usize {
        err_msg("corrupt archive: non-zero block after EOF zero block")
        return 1i32
      }

      if !verify_header_checksum(hdr) {
        err_msg("invalid tar header checksum")
        return 1i32
      }

      let mut hdr_mode: i64 = 0i64
      if !parse_octal_strict(hdr, 100usize, 8usize, true, false, &mut hdr_mode) {
        err_msg("corrupt mode field in tar header")
        return 1i32
      }
      let mut hdr_size: i64 = 0i64
      if !parse_octal_strict(hdr, 124usize, 12usize, false, true, &mut hdr_size) {
        err_msg("corrupt size field in tar header")
        return 1i32
      }
      if hdr_size < 0i64 {
        err_msg("negative size in tar header")
        return 1i32
      }
      let mut hdr_mtime: i64 = 0i64
      if !parse_octal_strict(hdr, 136usize, 12usize, true, false, &mut hdr_mtime) {
        err_msg("corrupt mtime field in tar header")
        return 1i32
      }

      let typeflag: u8 = hdr[156usize]

      // Handle PAX 'x' (per-entry) and 'g' (global) extended headers
      if typeflag == 120u8 || typeflag == 103u8 {
        if typeflag == 120u8 && pending_pax_x {
          err_msg("duplicate PAX 'x' extended header without target entry")
          return 1i32
        }
        if hdr_size <= 0i64 || (hdr_size as usize) > PAX_MAX_SIZE {
          err_msg("invalid or oversized PAX extended header")
          return 1i32
        }
        let plen_u: usize = hdr_size as usize
        let pad_len: i64 = (((BLOCK_SIZE - (plen_u % BLOCK_SIZE)) % BLOCK_SIZE) as i64)
        region rpax {
          let mut pdata = alloc<u8>(plen_u) in rpax
          let pgot: i64 = sr_read_exact(in_fd, rbuf, &mut rpos, &mut rlen, pdata, plen_u)
          if pgot != hdr_size {
            err_msg("truncated PAX extended header payload")
            return 1i32
          }
          if sr_skip_exact(in_fd, rbuf, &mut rpos, &mut rlen, pad_len, is_seekable, file_total_size) != 0i32 {
            err_msg("truncated PAX extended header padding")
            return 1i32
          }
          if typeflag == 120u8 {
            has_pax_path = false
            has_pax_link = false
            has_pax_size = false
            has_pax_mtime = false
            if !parse_pax_payload(
              pdata, plen_u,
              pax_path, &mut pax_path_len, &mut has_pax_path,
              pax_link, &mut pax_link_len, &mut has_pax_link,
              &mut pax_size, &mut has_pax_size,
              &mut pax_mtime, &mut has_pax_mtime
            ) {
              err_msg("malformed PAX 'x' extended header record")
              return 1i32
            }
            pending_pax_x = true
          } else {
            if !parse_pax_payload(
              pdata, plen_u,
              gpax_path, &mut gpax_path_len, &mut has_gpax_path,
              gpax_link, &mut gpax_link_len, &mut has_gpax_link,
              &mut gpax_size, &mut has_gpax_size,
              &mut gpax_mtime, &mut has_gpax_mtime
            ) {
              err_msg("malformed PAX 'g' global header record")
              return 1i32
            }
          }
        }
        continue
      }

      // Resolve effective path (PAX 'x' > PAX 'g' > ustar prefix+name)
      let mut eplen: usize = 0usize
      if has_pax_path {
        if pax_path_len >= PATH_MAX_LEN {
          err_msg("PAX path too long")
          return 1i32
        }
        if 0usize + pax_path_len > entry_path.len() {
          err_msg("PAX path too long")
          return 1i32
        }
        if 0usize + pax_path_len > pax_path.len() {
          err_msg("PAX path too long")
          return 1i32
        }
        copy_range(entry_path, 0usize, pax_path, 0usize, pax_path_len)
        eplen = pax_path_len
      } else if has_gpax_path {
        if gpax_path_len >= PATH_MAX_LEN {
          err_msg("PAX global path too long")
          return 1i32
        }
        if 0usize + gpax_path_len > entry_path.len() {
          err_msg("PAX global path too long")
          return 1i32
        }
        if 0usize + gpax_path_len > gpax_path.len() {
          err_msg("PAX global path too long")
          return 1i32
        }
        copy_range(entry_path, 0usize, gpax_path, 0usize, gpax_path_len)
        eplen = gpax_path_len
      } else {
        let nlen: usize = cstr_field_len(hdr, 0usize, 100usize)
        if 0usize + nlen > hdr.len() {
          return 1i32
        }
        let mut pflen: usize = 0usize
        if has_ustar_magic(hdr) {
          pflen = cstr_field_len(hdr, 345usize, 155usize)
        }
        if pflen > 0usize {
          if 0usize + pflen > entry_path.len() {
            return 1i32
          }
          if 345usize + pflen > hdr.len() {
            return 1i32
          }
          if (pflen + 1usize) + nlen > entry_path.len() {
            return 1i32
          }
          copy_range(entry_path, 0usize, hdr, 345usize, pflen)
          entry_path[pflen] = 47u8
          copy_range(entry_path, pflen + 1usize, hdr, 0usize, nlen)
          eplen = pflen + 1usize + nlen
        } else {
          if 0usize + nlen > entry_path.len() {
            return 1i32
          }
          copy_range(entry_path, 0usize, hdr, 0usize, nlen)
          eplen = nlen
        }
      }

      // Resolve effective linkname
      let mut ellen: usize = 0usize
      if has_pax_link {
        if pax_link_len >= PATH_MAX_LEN {
          err_msg("PAX linkpath too long")
          return 1i32
        }
        if 0usize + pax_link_len > entry_link.len() {
          err_msg("PAX linkpath too long")
          return 1i32
        }
        if 0usize + pax_link_len > pax_link.len() {
          err_msg("PAX linkpath too long")
          return 1i32
        }
        copy_range(entry_link, 0usize, pax_link, 0usize, pax_link_len)
        ellen = pax_link_len
      } else if has_gpax_link {
        if gpax_link_len >= PATH_MAX_LEN {
          err_msg("PAX global linkpath too long")
          return 1i32
        }
        if 0usize + gpax_link_len > entry_link.len() {
          err_msg("PAX global linkpath too long")
          return 1i32
        }
        if 0usize + gpax_link_len > gpax_link.len() {
          err_msg("PAX global linkpath too long")
          return 1i32
        }
        copy_range(entry_link, 0usize, gpax_link, 0usize, gpax_link_len)
        ellen = gpax_link_len
      } else {
        ellen = cstr_field_len(hdr, 157usize, 100usize)
        if ellen > 0usize {
          if 0usize + ellen > entry_link.len() {
            return 1i32
          }
          if 157usize + ellen > hdr.len() {
            return 1i32
          }
          copy_range(entry_link, 0usize, hdr, 157usize, ellen)
        }
      }

      // Resolve effective size & mtime
      let mut eff_size: i64 = hdr_size
      if has_pax_size {
        eff_size = pax_size
      } else if has_gpax_size {
        eff_size = gpax_size
      }
      let mut eff_mtime: i64 = hdr_mtime
      if has_pax_mtime {
        eff_mtime = pax_mtime
      } else if has_gpax_mtime {
        eff_mtime = gpax_mtime
      }

      // Reset per-entry PAX 'x' state now that it has been consumed
      pending_pax_x = false
      has_pax_path = false
      has_pax_link = false
      has_pax_size = false
      has_pax_mtime = false

      if eff_size < 0i64 {
        err_msg("negative entry size")
        return 1i32
      }
      if eplen == 0usize {
        err_msg("empty path in tar header")
        return 1i32
      }
      if eplen > entry_path.len() {
        return 1i32
      }
      if 0usize + eplen > entry_path.len() {
        return 1i32
      }
      if ellen > entry_link.len() {
        return 1i32
      }
      if 0usize + ellen > entry_link.len() {
        return 1i32
      }

      // Normalize legacy typeflag '\0' -> '0' (regular file)
      let norm_type: u8 = if typeflag == 0u8 { 48u8 } else { typeflag }

      // Validate supported entry types & non-regular size invariant
      if norm_type != 48u8 && norm_type != 50u8 && norm_type != 53u8 {
        err_msg_arg("unsupported tar entry type for: ", entry_path, eplen, "")
        return 1i32
      }
      if (norm_type == 50u8 || norm_type == 53u8) && eff_size != 0i64 {
        err_msg_arg("non-zero size on non-regular tar entry: ", entry_path, eplen, "")
        return 1i32
      }

      let pad_bytes: i64 = ((BLOCK_SIZE as i64) - (eff_size % (BLOCK_SIZE as i64))) % (BLOCK_SIZE as i64)
      let matched: bool = path_matches_filter(entry_path, eplen, root_arena, root_off, root_len, n_roots)

      if !is_extract {
        // List mode (-t): verify payload completeness by skipping exact bytes
        if eff_size > 0i64 {
          if sr_skip_exact(in_fd, rbuf, &mut rpos, &mut rlen, eff_size + pad_bytes, is_seekable, file_total_size) != 0i32 {
            err_msg("truncated archive payload")
            return 1i32
          }
        }
        if matched {
          let mut lp: usize = 0usize
          if verbose {
            lp = format_mode_chars(line_buf, lp, norm_type, (hdr_mode as u32) & 511u32)
            lp = b_push(line_buf, lp, 32u8)
            lp = b_push_u64_dec(line_buf, lp, eff_size as u64)
            lp = b_push(line_buf, lp, 32u8)
            lp = format_utc_mtime(line_buf, lp, eff_mtime)
            lp = b_push(line_buf, lp, 32u8)
            lp = b_push_slice(line_buf, lp, entry_path, 0usize, eplen)
            if norm_type == 50u8 && ellen > 0usize {
              lp = b_push_lit(line_buf, lp, " -> ")
              lp = b_push_slice(line_buf, lp, entry_link, 0usize, ellen)
            }
            lp = b_push(line_buf, lp, 10u8)
          } else {
            lp = b_push_slice(line_buf, lp, entry_path, 0usize, eplen)
            lp = b_push(line_buf, lp, 10u8)
          }
          if out_pos + lp > IO_BUF_SIZE {
            if flush_stdout_buf(out_buf, &mut out_pos) != 0i32 {
              err_msg("write error on stdout")
              return 1i32
            }
          }
          if lp <= IO_BUF_SIZE && out_pos + lp <= out_buf.len() && 0usize + lp <= line_buf.len() {
            copy_range(out_buf, out_pos, line_buf, 0usize, lp)
            out_pos = out_pos + lp
          } else if lp <= line_buf.len() {
            let _w: i64 = write_stdout_bytes(&line_buf[0usize..lp])
          }
        }
        continue
      }

      // Extract mode (-x): ALWAYS validate security before touching filesystem!
      let mut clen: usize = 0usize
      let mut is_dot: bool = false
      if !validate_and_norm_extract_path(entry_path, eplen, clean_path, &mut clen, &mut is_dot) {
        err_msg_arg("unsafe archive path rejected: ", entry_path, eplen, "")
        return 1i32
      }
      if clen > clean_path.len() {
        return 1i32
      }
      if 0usize + clen > clean_path.len() {
        return 1i32
      }
      if is_dot && norm_type != 53u8 {
        err_msg("refusing to extract non-directory onto '.'")
        return 1i32
      }
      if norm_type == 50u8 {
        if !validate_symlink_target(clean_path, clen, entry_link, ellen) {
          err_msg_arg("unsafe symlink target rejected: ", entry_link, ellen, "")
          return 1i32
        }
      }

      if !matched {
        if eff_size > 0i64 {
          if sr_skip_exact(in_fd, rbuf, &mut rpos, &mut rlen, eff_size + pad_bytes, is_seekable, file_total_size) != 0i32 {
            err_msg("truncated archive payload")
            return 1i32
          }
        }
        continue
      }

      let safe_mode: u32 = (hdr_mode as u32) & 511u32

      if norm_type == 53u8 {
        // Directory
        if !is_dot {
          if ensure_safe_parents(clean_path, clen, st, cpath) != 0i32 {
            return 1i32
          }
          if do_lstat(clean_path, clen, st, cpath) == 0i32 {
            let ft: u32 = stat_mode(st) & S_IFMT
            if ft == S_IFLNK {
              err_msg_arg("refusing to extract directory over symlink: ", clean_path, clen, "")
              return 1i32
            }
            if ft != S_IFDIR {
              err_msg_arg("cannot overwrite non-directory with directory: ", clean_path, clen, "")
              return 1i32
            }
          } else {
            // Create with 0755 initially so children can be extracted into read-only dirs
            if do_mkdir(clean_path, clen, 493i32, cpath) != 0i32 {
              err_msg_arg("cannot create directory: ", clean_path, clen, "")
              return 1i32
            }
          }
          if n_defer < DEFER_DIR_CAP && defer_top + clen <= DEFER_ARENA_CAP && defer_top + clen <= defer_arena.len() {
            copy_range(defer_arena, defer_top, clean_path, 0usize, clen)
            defer_off[n_defer] = defer_top
            defer_len[n_defer] = clen
            defer_mode[n_defer] = safe_mode
            defer_mtime[n_defer] = eff_mtime
            defer_top = defer_top + clen
            n_defer = n_defer + 1usize
          } else {
            let _cm: i32 = do_chmod(clean_path, clen, safe_mode as i32, cpath)
            let _ut: i32 = do_utimensat_nofollow(clean_path, clen, eff_mtime, cpath, ts_buf)
          }
        }
        if verbose {
          stderr_verbose("x ", entry_path, eplen)
        }
      } else if norm_type == 50u8 {
        // Symlink
        if ensure_safe_parents(clean_path, clen, st, cpath) != 0i32 {
          return 1i32
        }
        if do_lstat(clean_path, clen, st, cpath) == 0i32 {
          let ft: u32 = stat_mode(st) & S_IFMT
          if ft == S_IFDIR {
            err_msg_arg("cannot overwrite directory with symlink: ", clean_path, clen, "")
            return 1i32
          }
          let _ul: i32 = do_unlink(clean_path, clen, cpath)
        }
        if do_symlink(entry_link, ellen, clean_path, clen, cpath, cpath2) != 0i32 {
          err_msg_arg("cannot create symlink: ", clean_path, clen, "")
          return 1i32
        }
        let _ut: i32 = do_utimensat_nofollow(clean_path, clen, eff_mtime, cpath, ts_buf)
        if verbose {
          stderr_verbose("x ", entry_path, eplen)
        }
      } else {
        // Regular file ('0')
        if ensure_safe_parents(clean_path, clen, st, cpath) != 0i32 {
          return 1i32
        }
        if do_lstat(clean_path, clen, st, cpath) == 0i32 {
          let ft: u32 = stat_mode(st) & S_IFMT
          if ft == S_IFLNK {
            err_msg_arg("refusing to overwrite symlink with file: ", clean_path, clen, "")
            return 1i32
          }
          if ft == S_IFDIR {
            err_msg_arg("cannot overwrite directory with file: ", clean_path, clen, "")
            return 1i32
          }
          let _ul: i32 = do_unlink(clean_path, clen, cpath)
        }
        // Create writable (0600 | safe_mode), stream contents, then fchmod + futimens
        let create_mode: i32 = (safe_mode | 384u32) as i32
        let ffd: i32 = do_creat(clean_path, clen, create_mode, cpath)
        if ffd < 0i32 {
          err_msg_arg("cannot create output file: ", clean_path, clen, "")
          return 1i32
        }
        if eff_size > 0i64 {
          if sr_copy_to_fd(in_fd, rbuf, &mut rpos, &mut rlen, ffd, eff_size) != 0i32 {
            let _cl: i32 = close_fd(ffd)
            err_msg_arg("truncated or I/O error extracting file: ", clean_path, clen, "")
            return 1i32
          }
          if pad_bytes > 0i64 {
            if sr_skip_exact(in_fd, rbuf, &mut rpos, &mut rlen, pad_bytes, is_seekable, file_total_size) != 0i32 {
              let _cl: i32 = close_fd(ffd)
              err_msg("truncated archive padding")
              return 1i32
            }
          }
        }
        let _fm: i32 = fchmod_fd(ffd, safe_mode as u32)
        let _ft: i32 = utimens_fd(ffd, eff_mtime, 0i64, eff_mtime, 0i64)
        let _cl: i32 = close_fd(ffd)
        if verbose {
          stderr_verbose("x ", entry_path, eplen)
        }
      }
    }

    if !is_extract {
      if flush_stdout_buf(out_buf, &mut out_pos) != 0i32 {
        err_msg("write error on stdout")
        return 1i32
      }
    } else {
      // Restore deferred directory permissions and mtimes in reverse (child-first) order
      let mut di: usize = n_defer
      while di > 0usize {
        di = di - 1usize
        let doff: usize = defer_off[di]
        let dlen: usize = defer_len[di]
        if doff + dlen <= DEFER_ARENA_CAP && doff + dlen <= defer_arena.len() && dlen < PATH_MAX_LEN && 0usize + dlen <= clean_path.len() && dlen <= clean_path.len() {
          copy_range(clean_path, 0usize, defer_arena, doff, dlen)
          let _ut: i32 = do_utimensat_nofollow(clean_path, dlen, defer_mtime[di], cpath, ts_buf)
          let _cm: i32 = do_chmod(clean_path, dlen, defer_mode[di] as i32, cpath)
        }
      }
    }
  }
  return 0i32
}

// ============================================================================
// Pre-Validation Helper for Create Mode (-c)
// ============================================================================

fn prevalidate_create_sources(
  has_cdir: bool,
  cdir_buf: &[u8],
  cdir_len: usize,
  root_arena: &[u8],
  root_off: &[usize],
  root_len: &[usize],
  n_roots: usize
) -> i32
  requires cdir_len <= cdir_buf.len()
  requires root_arena.len() >= ROOT_ARENA_CAP
  requires root_off.len() >= MAX_ROOTS
  requires root_len.len() >= MAX_ROOTS
  requires n_roots <= MAX_ROOTS
{
  region r {
    let mut st = alloc<u8>(STAT_BUF_SIZE) in r
    let mut probe = alloc<u8>(PATH_MAX_LEN) in r
    let mut cpath = alloc<u8>(PATH_MAX_LEN) in r
    if has_cdir {
      if do_lstat(cdir_buf, cdir_len, st, cpath) != 0i32 {
        err_msg_arg("cannot access -C directory: ", cdir_buf, cdir_len, "")
        return -1i32
      }
      if (stat_mode(st) & S_IFMT) != S_IFDIR {
        err_msg_arg("-C target is not a directory: ", cdir_buf, cdir_len, "")
        return -1i32
      }
    }
    let mut ri: usize = 0usize
    while ri < n_roots {
      let ro: usize = root_off[ri]
      let rl: usize = root_len[ri]
      if ro + rl > ROOT_ARENA_CAP || rl == 0usize || rl >= PATH_MAX_LEN {
        err_msg("invalid source path")
        return -1i32
      }
      let is_abs: bool = root_arena[ro] == 47u8
      let mut plen: usize = 0usize
      if has_cdir && !is_abs {
        if cdir_len + 1usize + rl >= PATH_MAX_LEN {
          err_msg("source path exceeds PATH_MAX")
          return -1i32
        }
        if 0usize + cdir_len > probe.len() {
          return -1i32
        }
        copy_range(probe, 0usize, cdir_buf, 0usize, cdir_len)
        plen = cdir_len
        if plen > 0usize && probe[plen - 1usize] != 47u8 {
          probe[plen] = 47u8
          plen = plen + 1usize
        }
        if plen + rl > probe.len() {
          return -1i32
        }
        copy_range(probe, plen, root_arena, ro, rl)
        plen = plen + rl
      } else {
        if 0usize + rl > probe.len() {
          return -1i32
        }
        copy_range(probe, 0usize, root_arena, ro, rl)
        plen = rl
      }
      if plen > probe.len() {
        return -1i32
      }
      if do_lstat(probe, plen, st, cpath) != 0i32 {
        err_msg_arg("source path not found: ", probe, plen, "")
        return -1i32
      }
      ri = ri + 1usize
    }
  }
  return 0i32
}

// ============================================================================
// Main CLI Entrypoint
// ============================================================================

fn main() -> i32 {
  let argc: i64 = cli_arg_count()
  if argc <= 1i64 {
    err_msg("missing mode flag (-c, -t, or -x); try --help")
    return 1i32
  }

  region r {
    let mut arg_buf = alloc<u8>(PATH_MAX_LEN) in r
    let mut archive_path = alloc<u8>(PATH_MAX_LEN) in r
    let mut archive_len: usize = 0usize
    let mut has_archive: bool = false

    let mut cdir_buf = alloc<u8>(PATH_MAX_LEN) in r
    let mut cdir_len: usize = 0usize
    let mut has_cdir: bool = false
    let mut main_cpath = alloc<u8>(PATH_MAX_LEN) in r

    let mut root_arena = alloc<u8>(ROOT_ARENA_CAP) in r
    let mut root_off = alloc<usize>(MAX_ROOTS) in r
    let mut root_len = alloc<usize>(MAX_ROOTS) in r
    let mut n_roots: usize = 0usize
    let mut root_top: usize = 0usize

    let mut mode: u8 = MODE_NONE
    let mut verbose: bool = false
    let mut end_opts: bool = false

    let mut ai: i64 = 1i64
    while ai < argc {
      let an_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
      if an_raw < 0i64 || (an_raw as usize) >= PATH_MAX_LEN {
        err_msg("argument exceeds maximum path length")
        return 1i32
      }
      let an: usize = an_raw as usize
      if an > arg_buf.len() {
        return 1i32
      }
      if 0usize + an > arg_buf.len() {
        return 1i32
      }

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
        if slice_eq_lit(arg_buf, 0usize, an, "--no-color") {
          ai = ai + 1i64
          continue
        }
        err_msg_arg("unknown option: ", arg_buf, an, "")
        return 1i32
      }

      if !end_opts && an >= 2usize && arg_buf[0usize] == 45u8 {
        // Parse combined short options: -c, -t, -x, -v, -f <arg>, -C <arg>, -h
        let mut j: usize = 1usize
        while j < an {
          let ch: u8 = arg_buf[j]
          if ch == 99u8 {
            // 'c'
            if mode != MODE_NONE && mode != MODE_CREATE {
              err_msg("conflicting mode flags (-c, -t, -x are mutually exclusive)")
              return 1i32
            }
            mode = MODE_CREATE
            j = j + 1usize
          } else if ch == 116u8 {
            // 't'
            if mode != MODE_NONE && mode != MODE_LIST {
              err_msg("conflicting mode flags (-c, -t, -x are mutually exclusive)")
              return 1i32
            }
            mode = MODE_LIST
            j = j + 1usize
          } else if ch == 120u8 {
            // 'x'
            if mode != MODE_NONE && mode != MODE_EXTRACT {
              err_msg("conflicting mode flags (-c, -t, -x are mutually exclusive)")
              return 1i32
            }
            mode = MODE_EXTRACT
            j = j + 1usize
          } else if ch == 118u8 {
            // 'v'
            verbose = true
            j = j + 1usize
          } else if ch == 104u8 {
            // 'h'
            print_usage()
            return 0i32
          } else if ch == 102u8 {
            // 'f': attached remainder or next argv
            if j + 1usize < an {
              let vlen: usize = an - (j + 1usize)
              if vlen == 0usize || vlen >= PATH_MAX_LEN {
                err_msg("invalid -f archive path")
                return 1i32
              }
              if 0usize + vlen > archive_path.len() {
                return 1i32
              }
              if (j + 1usize) + vlen > arg_buf.len() {
                return 1i32
              }
              copy_range(archive_path, 0usize, arg_buf, j + 1usize, vlen)
              archive_len = vlen
              has_archive = true
            } else {
              if ai + 1i64 >= argc {
                err_msg("-f requires an archive path argument")
                return 1i32
              }
              ai = ai + 1i64
              let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
              if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
                err_msg("invalid -f archive path")
                return 1i32
              }
              let vn: usize = vn_raw as usize
              if 0usize + vn > archive_path.len() {
                return 1i32
              }
              if 0usize + vn > arg_buf.len() {
                return 1i32
              }
              copy_range(archive_path, 0usize, arg_buf, 0usize, vn)
              archive_len = vn
              has_archive = true
            }
            break
          } else if ch == 67u8 {
            // 'C': attached remainder or next argv
            if j + 1usize < an {
              let vlen: usize = an - (j + 1usize)
              if vlen == 0usize || vlen >= PATH_MAX_LEN {
                err_msg("invalid -C directory path")
                return 1i32
              }
              if 0usize + vlen > cdir_buf.len() {
                return 1i32
              }
              if (j + 1usize) + vlen > arg_buf.len() {
                return 1i32
              }
              copy_range(cdir_buf, 0usize, arg_buf, j + 1usize, vlen)
              cdir_len = vlen
              has_cdir = true
            } else {
              if ai + 1i64 >= argc {
                err_msg("-C requires a directory argument")
                return 1i32
              }
              ai = ai + 1i64
              let vn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
              if vn_raw <= 0i64 || (vn_raw as usize) >= PATH_MAX_LEN {
                err_msg("invalid -C directory path")
                return 1i32
              }
              let vn: usize = vn_raw as usize
              if 0usize + vn > cdir_buf.len() {
                return 1i32
              }
              if 0usize + vn > arg_buf.len() {
                return 1i32
              }
              copy_range(cdir_buf, 0usize, arg_buf, 0usize, vn)
              cdir_len = vn
              has_cdir = true
            }
            break
          } else {
            err_msg_arg("unknown option flag in: ", arg_buf, an, "")
            return 1i32
          }
        }
        ai = ai + 1i64
        continue
      }

      // Positional path argument
      if an == 0usize {
        err_msg("empty path argument")
        return 1i32
      }
      if n_roots >= MAX_ROOTS || root_top + an + 1usize > ROOT_ARENA_CAP {
        err_msg("too many path arguments")
        return 1i32
      }
      let mut ci: usize = 0usize
      while ci < an {
        if arg_buf[ci] == 0u8 {
          err_msg("NUL byte in path argument")
          return 1i32
        }
        root_arena[root_top + ci] = arg_buf[ci]
        ci = ci + 1usize
      }
      root_arena[root_top + an] = 0u8
      root_off[n_roots] = root_top
      root_len[n_roots] = an
      root_top = root_top + an + 1usize
      n_roots = n_roots + 1usize
      ai = ai + 1i64
    }

    if mode == MODE_NONE {
      err_msg("missing mode flag (-c, -t, or -x)")
      return 1i32
    }
    if archive_len > archive_path.len() {
      return 1i32
    }
    if cdir_len > cdir_buf.len() {
      return 1i32
    }
    if n_roots > MAX_ROOTS {
      return 1i32
    }

    let is_stdio: bool = !has_archive || (archive_len == 1usize && archive_path[0usize] == 45u8)

    if mode == MODE_CREATE {
      if n_roots == 0usize {
        err_msg("-c requires at least one input path")
        return 1i32
      }
      // Pre-validate -C directory and all input paths before creating archive
      if prevalidate_create_sources(has_cdir, cdir_buf, cdir_len, root_arena, root_off, root_len, n_roots) != 0i32 {
        return 1i32
      }
      // Open output archive BEFORE chdir(-C) so relative -f paths resolve in original cwd
      let mut out_fd: i32 = 1i32
      let mut have_out_id: bool = false
      let mut out_dev: u32 = 0u32
      let mut out_ino: u64 = 0u64
      if !is_stdio {
        // 0644 = 420
        out_fd = do_creat(archive_path, archive_len, 420i32, main_cpath)
        if out_fd < 0i32 {
          err_msg_arg("cannot create archive: ", archive_path, archive_len, "")
          return 1i32
        }
        let mut ost = alloc<u8>(STAT_BUF_SIZE) in r
        let mut out_stf = [0u64; 15]
        if fstat_full_fields(out_fd, &mut out_stf) == 0i32 {
          tar_pack_stat(&out_stf, ost)
          have_out_id = true
          out_dev = stat_dev(ost)
          out_ino = stat_ino(ost)
        }
      }
      if has_cdir {
        if do_chdir(cdir_buf, cdir_len, main_cpath) != 0i32 {
          if !is_stdio {
            let _cl: i32 = close_fd(out_fd)
          }
          err_msg_arg("cannot chdir to: ", cdir_buf, cdir_len, "")
          return 1i32
        }
      }
      let rc: i32 = run_create(
        out_fd, root_arena, root_off, root_len, n_roots, verbose,
        have_out_id, out_dev, out_ino
      )
      if !is_stdio {
        let _cl: i32 = close_fd(out_fd)
      }
      return rc
    }

    // List (-t) or Extract (-x)
    let mut in_fd: i32 = 0i32
    if !is_stdio {
      in_fd = do_open_ro(archive_path, archive_len, false, main_cpath)
      if in_fd < 0i32 {
        err_msg_arg("cannot open archive: ", archive_path, archive_len, "")
        return 1i32
      }
    }
    if mode == MODE_EXTRACT && has_cdir {
      if do_chdir(cdir_buf, cdir_len, main_cpath) != 0i32 {
        if !is_stdio {
          let _cl: i32 = close_fd(in_fd)
        }
        err_msg_arg("cannot chdir to: ", cdir_buf, cdir_len, "")
        return 1i32
      }
    }
    let rc: i32 = run_read_archive(
      in_fd, mode == MODE_EXTRACT, verbose, root_arena, root_off, root_len, n_roots
    )
    if !is_stdio {
      let _cl: i32 = close_fd(in_fd)
    }
    return rc
  }
}
