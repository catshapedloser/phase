// Audited OS-boundary adapters for POSIX unbuffered fd and path operations (macOS ARM64, and Linux by translation).
//
// Replaces raw open/creat/read/write/lseek/close/unlink/mkdir/rmdir extern "C" calls
// across apps/phase_hist and apps/phase_lb.
// Every extern "C" call is strictly confined to explicit `unsafe { ... }` blocks.
// Public signatures expose zero raw pointers (only slices, fds, and scalars).
// Note: Darwin open(2) is variadic for O_CREAT; rt_open_rw rejects O_CREAT (0x200)
// and directs callers to non-variadic rt_creat_file(path, mode).

extern "C" {
  fn open(path: *u8, oflag: i32) -> i32;
  fn openat(dirfd: i32, path: *u8, oflag: i32) -> i32;
  fn creat(path: *u8, mode: i32) -> i32;
  fn read(fd: i32, buf: *mut u8, nbyte: usize) -> i64;
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
  fn pread(fd: i32, buf: *mut u8, nbyte: usize, offset: i64) -> i64;
  fn pwrite(fd: i32, buf: *u8, nbyte: usize, offset: i64) -> i64;
  fn fsync(fd: i32) -> i32;
  fn ftruncate(fd: i32, length: i64) -> i32;
  fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
  fn close(fd: i32) -> i32;
  fn unlink(path: *u8) -> i32;
  fn mkdir(path: *u8, mode: u32) -> i32;
  fn rmdir(path: *u8) -> i32;
  fn rename(oldpath: *u8, newpath: *u8) -> i32;
  fn readlink(path: *u8, buf: *mut u8, bufsiz: usize) -> i64;
  fn symlink(target: *u8, linkpath: *u8) -> i32;
  fn chdir(path: *u8) -> i32;
  fn lstat(path: *u8, buf: *mut u8) -> i32;
  fn stat(path: *u8, buf: *mut u8) -> i32;
  fn fstat(fd: i32, buf: *mut u8) -> i32;
  fn chmod(path: *u8, mode: u32) -> i32;
  fn fchmod(fd: i32, mode: u32) -> i32;
  fn fchmodat(dirfd: i32, path: *u8, mode: u32, flag: i32) -> i32;
  fn link(oldpath: *u8, newpath: *u8) -> i32;
  fn access(path: *u8, mode: i32) -> i32;
  fn mkstemp(template: *mut u8) -> i32;
  fn __fcntl(fd: i32, cmd: i32, arg: i64) -> i32;
  fn futimens(fd: i32, times: *u8) -> i32;
  fn utimensat(dirfd: i32, path: *u8, times: *u8, flag: i32) -> i32;
  fn statfs(path: *u8, buf: *mut u8) -> i32;
  fn getfsstat(buf: *mut u8, bufsize: i32, mode: i32) -> i32;
  fn realpath(path: *u8, resolved_path: *mut u8) -> *mut u8;
  fn sysconf(name: i32) -> i64;
  fn uname(buf: *mut u8) -> i32;
}

const RT_O_RDONLY: i32 = 0i32;
const RT_O_CREAT: i32 = 512i32;
const RT_F_FULLFSYNC: i32 = 51i32;
const RT_AT_FDCWD: i32 = -2i32;
const RT_AT_SYMLINK_NOFOLLOW: i32 = 32i32;
const RT_UTIME_NOW: i64 = -1i64;
const RT_UTIME_OMIT: i64 = -2i64;
const RT_MAX_PATH: usize = 4096usize;
const RT_STAT_BYTES: usize = 144usize;
const RT_STATFS_BYTES: usize = 2168usize;
const RT_MNT_NOWAIT: i32 = 2i32;

fn copy_path_cstr(path: &[u8], dst: &mut [u8]) -> bool {
  let n: usize = path.len()
  if n == 0usize || n >= RT_MAX_PATH || dst.len() < n + 1usize {
    return false
  }
  for i in 0usize..n {
    if path[i] == 0u8 {
      return false
    }
    dst[i] = path[i]
  }
  dst[n] = 0u8
  true
}

pub fn rt_open_ro(path: &[u8]) -> i32 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut fd: i32 = -1i32
  unsafe {
    fd = open(&k[0usize] as *u8, RT_O_RDONLY)
  }
  fd
}

// Opens an existing file with non-O_CREAT POSIX flags. Use rt_creat_file to create.
pub fn rt_open_rw(path: &[u8], flags: i32) -> i32 {
  if (flags & RT_O_CREAT) != 0i32 {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut fd: i32 = -1i32
  unsafe {
    fd = open(&k[0usize] as *u8, rt_open_flags(flags))
  }
  fd
}

pub fn rt_creat_file(path: &[u8], mode: i32) -> i32 {
  if mode < 0i32 || mode > 511i32 {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut fd: i32 = -1i32
  unsafe {
    fd = creat(&k[0usize] as *u8, mode)
  }
  fd
}

pub fn rt_read_fd(fd: i32, out: &mut [u8], max_len: usize) -> i64 {
  if fd < 0i32 || max_len > out.len() {
    return -1i64
  }
  if max_len == 0usize {
    return 0i64
  }
  let mut got: i64 = -1i64
  unsafe {
    got = read(fd, &mut out[0usize] as *mut u8, max_len)
  }
  got
}

pub fn rt_write_fd(fd: i32, data: &[u8], len: usize) -> i64 {
  if fd < 0i32 || len > data.len() {
    return -1i64
  }
  if len == 0usize {
    return 0i64
  }
  let mut sent: i64 = -1i64
  unsafe {
    sent = write(fd, &data[0usize] as *u8, len)
  }
  sent
}

pub fn rt_pread_fd(fd: i32, out: &mut [u8], max_len: usize, offset: i64) -> i64 {
  if fd < 0i32 || offset < 0i64 || max_len > out.len() {
    return -1i64
  }
  if max_len == 0usize {
    return 0i64
  }
  let mut got: i64 = -1i64
  unsafe {
    got = pread(fd, &mut out[0usize] as *mut u8, max_len, offset)
  }
  got
}

pub fn rt_pwrite_fd(fd: i32, data: &[u8], len: usize, offset: i64) -> i64 {
  if fd < 0i32 || offset < 0i64 || len > data.len() {
    return -1i64
  }
  if len == 0usize {
    return 0i64
  }
  let mut sent: i64 = -1i64
  unsafe {
    sent = pwrite(fd, &data[0usize] as *u8, len, offset)
  }
  sent
}

pub fn rt_fsync_fd(fd: i32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = fsync(fd)
  }
  rc
}

pub fn rt_ftruncate_fd(fd: i32, length: i64) -> i32 {
  if fd < 0i32 || length < 0i64 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = ftruncate(fd, length)
  }
  rc
}

pub fn rt_lseek_fd(fd: i32, offset: i64, whence: i32) -> i64 {
  if fd < 0i32 || whence < 0i32 || whence > 2i32 {
    return -1i64
  }
  let mut pos: i64 = -1i64
  unsafe {
    pos = lseek(fd, offset, whence)
  }
  pos
}

pub fn rt_close_fd(fd: i32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = close(fd)
  }
  rc
}

pub fn rt_unlink_path(path: &[u8]) -> i32 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = unlink(&k[0usize] as *u8)
  }
  rc
}

pub fn rt_mkdir_path(path: &[u8], mode: i32) -> i32 {
  if mode < 0i32 || mode > 511i32 {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = mkdir(&k[0usize] as *u8, mode as u32)
  }
  rc
}

pub fn rt_rmdir_path(path: &[u8]) -> i32 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = rmdir(&k[0usize] as *u8)
  }
  rc
}

fn rt_read_u16_le(b: &[u8], off: usize) -> u64 {
  ((b[off] as u64) | ((b[off + 1usize] as u64) << 8u64))
}

fn rt_read_u32_le(b: &[u8], off: usize) -> u64 {
  ((b[off] as u64)
    | ((b[off + 1usize] as u64) << 8u64)
    | ((b[off + 2usize] as u64) << 16u64)
    | ((b[off + 3usize] as u64) << 24u64))
}

fn rt_read_u64_le(b: &[u8], off: usize) -> u64 {
  (rt_read_u32_le(b, off) | (rt_read_u32_le(b, off + 4usize) << 32u64))
}

// Everything that uses this file speaks the Mac's numbers. On Linux the two helpers below translate:
// rt_open_flags turns the Mac's open flags into Linux's, and rt_stat_to_mac moves the fields of a
// Linux stat record to where the Mac keeps them.

// Linux keeps the page size under 30. The Mac keeps another setting there, never a page size.
fn rt_on_linux() -> bool {
  let page: i64 = sysconf(30i32)
  page == 4096i64 || page == 16384i64 || page == 65536i64
}

// Linux only: ARM64 lays some records and flags out in its own way. `machine` is the fifth 65 byte field.
fn rt_linux_is_arm() -> bool {
  let mut u = tensor<u8>[1536usize](0u8)
  unsafe {
    let _rc: i32 = uname(&mut u[0usize] as *mut u8)
  }
  u[260usize] == 97u8
}

// Phase's own Windows layer answers `uname` there with "Windows" (std/core/win_abi.ph).
pub fn rt_on_windows() -> bool {
  let mut u = tensor<u8>[1536usize](0u8)
  unsafe {
    let _rc: i32 = uname(&mut u[0usize] as *mut u8)
  }
  u[0usize] == 87u8 && u[1usize] == 105u8 && u[2usize] == 110u8
}

fn rt_open_flags(mac: i32) -> i32 {
  if !rt_on_linux() {
    return mac
  }
  let arm: bool = rt_linux_is_arm()
  let mut f: i32 = mac & 3i32
  if (mac & 4i32) != 0i32 { f = f | 2048i32 }                                              // O_NONBLOCK
  if (mac & 8i32) != 0i32 { f = f | 1024i32 }                                              // O_APPEND
  if (mac & 128i32) != 0i32 { f = f | 1052672i32 }                                         // O_SYNC
  if (mac & 256i32) != 0i32 { f = f | (if arm { 32768i32 } else { 131072i32 }) }           // O_NOFOLLOW
  if (mac & 1024i32) != 0i32 { f = f | 512i32 }                                            // O_TRUNC
  if (mac & 2048i32) != 0i32 { f = f | 128i32 }                                            // O_EXCL
  if (mac & 1048576i32) != 0i32 { f = f | (if arm { 16384i32 } else { 65536i32 }) }        // O_DIRECTORY
  if (mac & 16777216i32) != 0i32 { f = f | 524288i32 }                                     // O_CLOEXEC
  f
}

fn rt_at_fdcwd() -> i32 { if rt_on_linux() { -100i32 } else { RT_AT_FDCWD } }
fn rt_at_nofollow() -> i32 { if rt_on_linux() { 256i32 } else { RT_AT_SYMLINK_NOFOLLOW } }

// "Now" and "leave it" for file times: -1 and -2 on the Mac, 2^30 - 1 and 2^30 - 2 on Linux.
fn rt_utime_nsec(nsec: i64) -> u64 {
  if nsec < 0i64 && rt_on_linux() {
    return (1073741824i64 + nsec) as u64
  }
  nsec as u64
}

fn rt_put_le(raw: &mut [u8], off: usize, bytes: usize, v: u64) {
  for i in 0usize..bytes {
    raw[off + i] = ((v >> ((i * 8usize) as u64)) & 255u64) as u8
  }
}

fn rt_stat_to_mac(raw: &mut [u8]) {
  if raw.len() < RT_STAT_BYTES || !rt_on_linux() {
    return
  }
  let arm: bool = rt_linux_is_arm()
  let dev: u64 = rt_read_u64_le(raw, 0usize)
  let ino: u64 = rt_read_u64_le(raw, 8usize)
  let mode: u64 = rt_read_u32_le(raw, if arm { 16usize } else { 24usize })
  let nlink: u64 = rt_read_u32_le(raw, if arm { 20usize } else { 16usize })
  let uid: u64 = rt_read_u32_le(raw, if arm { 24usize } else { 28usize })
  let gid: u64 = rt_read_u32_le(raw, if arm { 28usize } else { 32usize })
  let rdev: u64 = rt_read_u64_le(raw, if arm { 32usize } else { 40usize })
  let size: u64 = rt_read_u64_le(raw, 48usize)
  let blksize: u64 = rt_read_u32_le(raw, 56usize)
  let blocks: u64 = rt_read_u64_le(raw, 64usize)
  // seconds and nanoseconds of the last read, the last write and the last change of the record
  let mut times = tensor<u64>[6usize](0u64)
  for i in 0usize..6usize {
    times[i] = rt_read_u64_le(raw, 72usize + i * 8usize)
  }
  for i in 0usize..RT_STAT_BYTES {
    raw[i] = 0u8
  }
  rt_put_le(raw, 0usize, 4usize, dev)
  rt_put_le(raw, 4usize, 2usize, mode)
  rt_put_le(raw, 6usize, 2usize, if nlink > 65535u64 { 65535u64 } else { nlink })
  rt_put_le(raw, 8usize, 8usize, ino)
  rt_put_le(raw, 16usize, 4usize, uid)
  rt_put_le(raw, 20usize, 4usize, gid)
  rt_put_le(raw, 24usize, 4usize, rdev)
  for i in 0usize..6usize {
    rt_put_le(raw, 32usize + i * 8usize, 8usize, times[i])
  }
  // Linux's stat has no creation time, so the last change stands in for it
  rt_put_le(raw, 80usize, 8usize, times[4usize])
  rt_put_le(raw, 88usize, 8usize, times[5usize])
  rt_put_le(raw, 96usize, 8usize, size)
  rt_put_le(raw, 104usize, 8usize, blocks)
  rt_put_le(raw, 112usize, 4usize, blksize)
}

fn rt_decode_stat_arm64(raw: &[u8], out_fields: &mut [u64]) -> i32 {
  if raw.len() < RT_STAT_BYTES || out_fields.len() < 8usize {
    return -1i32
  }
  // macOS ARM64 struct stat (144 bytes):
  // st_dev=0(4), st_mode=4(2), st_nlink=6(2), st_ino=8(8),
  // st_size=96(8), st_blocks=104(8), st_blksize=112(4), st_flags=116(4)
  out_fields[0usize] = rt_read_u32_le(raw, 0usize)
  out_fields[1usize] = rt_read_u16_le(raw, 4usize)
  out_fields[2usize] = rt_read_u16_le(raw, 6usize)
  out_fields[3usize] = rt_read_u64_le(raw, 8usize)
  out_fields[4usize] = rt_read_u64_le(raw, 96usize)
  out_fields[5usize] = rt_read_u64_le(raw, 104usize)
  out_fields[6usize] = rt_read_u32_le(raw, 112usize)
  out_fields[7usize] = rt_read_u32_le(raw, 116usize)
  0i32
}

// Calls lstat(2) on macOS ARM64 and fills out_fields[0..8]:
// [st_dev, st_mode, st_nlink, st_ino, st_size, st_blocks, st_blksize, st_flags].
pub fn rt_lstat_fields(path: &[u8], out_fields: &mut [u64]) -> i32 {
  if out_fields.len() < 8usize {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = lstat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return rc
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_decode_stat_arm64(raw.as_flat(), out_fields)
}

// Calls stat(2) on macOS ARM64 and fills out_fields[0..8]:
// [st_dev, st_mode, st_nlink, st_ino, st_size, st_blocks, st_blksize, st_flags].
pub fn rt_stat_fields(path: &[u8], out_fields: &mut [u64]) -> i32 {
  if out_fields.len() < 8usize {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = stat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return rc
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_decode_stat_arm64(raw.as_flat(), out_fields)
}

// Calls statfs(2) on macOS ARM64 into out_buf (len >= 2168 bytes).
// Field offsets: f_bsize=0(4), f_blocks=8(8), f_bfree=16(8), f_bavail=24(8),
// f_files=32(8), f_ffree=40(8), f_flags=64(4), f_fstypename=72(16),
// f_mntonname=88(1024), f_mntfromname=1112(1024).
pub fn rt_statfs_raw(path: &[u8], out_buf: &mut [u8]) -> i32 {
  if out_buf.len() < RT_STATFS_BYTES {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = statfs(&k[0usize] as *u8, &mut out_buf[0usize] as *mut u8)
  }
  rc
}

// Calls getfsstat(2) with MNT_NOWAIT on macOS ARM64 into out_buf.
// Returns count of entries written (>= 0), or -1 on error.
pub fn rt_getfsstat_raw(out_buf: &mut [u8], max_entries: usize) -> i32 {
  if max_entries == 0usize || max_entries > 128usize {
    return -1i32
  }
  let need: usize = max_entries * RT_STATFS_BYTES
  if out_buf.len() < need {
    return -1i32
  }
  let mut cnt: i32 = -1i32
  unsafe {
    cnt = getfsstat(&mut out_buf[0usize] as *mut u8, need as i32, RT_MNT_NOWAIT)
  }
  cnt
}

// Decodes one macOS ARM64 struct statfs at byte offset `off` into out_fields[0..7]:
// [f_bsize, f_blocks, f_bfree, f_bavail, f_files, f_ffree, f_flags].
pub fn rt_decode_statfs_arm64(raw: &[u8], off: usize, out_fields: &mut [u64]) -> i32 {
  if out_fields.len() < 7usize || off > raw.len() || raw.len() - off < RT_STATFS_BYTES {
    return -1i32
  }
  out_fields[0usize] = rt_read_u32_le(raw, off + 0usize)
  out_fields[1usize] = rt_read_u64_le(raw, off + 8usize)
  out_fields[2usize] = rt_read_u64_le(raw, off + 16usize)
  out_fields[3usize] = rt_read_u64_le(raw, off + 24usize)
  out_fields[4usize] = rt_read_u64_le(raw, off + 32usize)
  out_fields[5usize] = rt_read_u64_le(raw, off + 40usize)
  out_fields[6usize] = rt_read_u32_le(raw, off + 64usize)
  0i32
}

pub fn rt_rename_path(old_path: &[u8], new_path: &[u8]) -> i32 {
  let mut old_k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(old_path, old_k.as_flat_mut()) {
    return -1i32
  }
  let mut new_k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(new_path, new_k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = rename(&old_k[0usize] as *u8, &new_k[0usize] as *u8)
  }
  rc
}

// Reads symlink target bytes into `out`.
// Returns byte count (>= 0) on exact fit, -2 if target length >= out.len() (possible truncation;
// callers should pass a buffer larger than the expected target, e.g. cap + 1), or -1 on error.
pub fn rt_readlink_path(path: &[u8], out: &mut [u8]) -> i64 {
  if out.len() == 0usize {
    return -1i64
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i64
  }
  let mut n: i64 = -1i64
  unsafe {
    n = readlink(&k[0usize] as *u8, &mut out[0usize] as *mut u8, out.len())
  }
  if n < 0i64 || (n as usize) > out.len() {
    return -1i64
  }
  if (n as usize) == out.len() {
    return -2i64
  }
  n
}

pub fn rt_symlink_path(target: &[u8], link_path: &[u8]) -> i32 {
  let mut tgt_k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(target, tgt_k.as_flat_mut()) {
    return -1i32
  }
  let mut lnk_k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(link_path, lnk_k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = symlink(&tgt_k[0usize] as *u8, &lnk_k[0usize] as *u8)
  }
  rc
}

pub fn rt_chdir_path(path: &[u8]) -> i32 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = chdir(&k[0usize] as *u8)
  }
  rc
}

fn rt_write_u64_le(dst: &mut [u8], off: usize, v: u64) {
  for i in 0usize..8usize {
    dst[off + i] = ((v >> ((i * 8usize) as u64)) & 255u64) as u8
  }
}

fn rt_valid_timespec_nsec(nsec: i64) -> bool {
  (nsec >= 0i64 && nsec < 1000000000i64) || nsec == RT_UTIME_NOW || nsec == RT_UTIME_OMIT
}

fn rt_decode_stat_full_arm64(raw: &[u8], out_fields: &mut [u64]) -> i32 {
  if raw.len() < RT_STAT_BYTES || out_fields.len() < 15usize {
    return -1i32
  }
  // macOS ARM64 struct stat (144 bytes, verified via clang offsetof):
  // [0]=dev(0,4), [1]=mode(4,2), [2]=nlink(6,2), [3]=ino(8,8),
  // [4]=uid(16,4), [5]=gid(20,4), [6]=rdev(24,4),
  // [7]=atime_sec(32,8), [8]=mtime_sec(48,8), [9]=ctime_sec(64,8), [10]=birthtime_sec(80,8),
  // [11]=size(96,8), [12]=blocks(104,8), [13]=blksize(112,4), [14]=flags(116,4).
  out_fields[0usize] = rt_read_u32_le(raw, 0usize)
  out_fields[1usize] = rt_read_u16_le(raw, 4usize)
  out_fields[2usize] = rt_read_u16_le(raw, 6usize)
  out_fields[3usize] = rt_read_u64_le(raw, 8usize)
  out_fields[4usize] = rt_read_u32_le(raw, 16usize)
  out_fields[5usize] = rt_read_u32_le(raw, 20usize)
  out_fields[6usize] = rt_read_u32_le(raw, 24usize)
  out_fields[7usize] = rt_read_u64_le(raw, 32usize)
  out_fields[8usize] = rt_read_u64_le(raw, 48usize)
  out_fields[9usize] = rt_read_u64_le(raw, 64usize)
  out_fields[10usize] = rt_read_u64_le(raw, 80usize)
  out_fields[11usize] = rt_read_u64_le(raw, 96usize)
  out_fields[12usize] = rt_read_u64_le(raw, 104usize)
  out_fields[13usize] = rt_read_u32_le(raw, 112usize)
  out_fields[14usize] = rt_read_u32_le(raw, 116usize)
  0i32
}

// Calls fstat(2) on macOS ARM64 and fills out_fields[0..8].
pub fn rt_fstat_fields(fd: i32, out_fields: &mut [u64]) -> i32 {
  if fd < 0i32 || out_fields.len() < 8usize {
    return -1i32
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = fstat(fd, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return rc
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_decode_stat_arm64(raw.as_flat(), out_fields)
}

// Calls stat(2) on macOS ARM64 and fills 15 fields including uid/gid/rdev and timestamps.
pub fn rt_stat_full_fields(path: &[u8], out_fields: &mut [u64]) -> i32 {
  if out_fields.len() < 15usize {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = stat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return rc
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_decode_stat_full_arm64(raw.as_flat(), out_fields)
}

// Calls lstat(2) on macOS ARM64 and fills 15 fields including uid/gid/rdev and timestamps.
pub fn rt_lstat_full_fields(path: &[u8], out_fields: &mut [u64]) -> i32 {
  if out_fields.len() < 15usize {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = lstat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return rc
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_decode_stat_full_arm64(raw.as_flat(), out_fields)
}

// Calls fstat(2) on macOS ARM64 and fills 15 fields including uid/gid/rdev and timestamps.
pub fn rt_fstat_full_fields(fd: i32, out_fields: &mut [u64]) -> i32 {
  if fd < 0i32 || out_fields.len() < 15usize {
    return -1i32
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = fstat(fd, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return rc
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_decode_stat_full_arm64(raw.as_flat(), out_fields)
}

pub fn rt_chmod_path(path: &[u8], mode: u32) -> i32 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = chmod(&k[0usize] as *u8, mode)
  }
  rc
}

pub fn rt_fchmod_fd(fd: i32, mode: u32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = fchmod(fd, mode)
  }
  rc
}

pub fn rt_fchmodat_nofollow(path: &[u8], mode: u32) -> i32 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = fchmodat(rt_at_fdcwd(), &k[0usize] as *u8, mode, rt_at_nofollow())
  }
  rc
}

pub fn rt_link_path(old_path: &[u8], new_path: &[u8]) -> i32 {
  let mut old_k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(old_path, old_k.as_flat_mut()) {
    return -1i32
  }
  let mut new_k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(new_path, new_k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = link(&old_k[0usize] as *u8, &new_k[0usize] as *u8)
  }
  rc
}

pub fn rt_fsync_full_fd(fd: i32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = if rt_on_linux() { fsync(fd) } else { __fcntl(fd, RT_F_FULLFSYNC, 0i64) }
  }
  rc
}

pub fn rt_utimens_fd(fd: i32, atime_sec: i64, atime_nsec: i64, mtime_sec: i64, mtime_nsec: i64) -> i32 {
  if fd < 0i32 || !rt_valid_timespec_nsec(atime_nsec) || !rt_valid_timespec_nsec(mtime_nsec) {
    return -1i32
  }
  let mut ts = tensor<u8>[32usize](0u8)
  rt_write_u64_le(ts.as_flat_mut(), 0usize, atime_sec as u64)
  rt_write_u64_le(ts.as_flat_mut(), 8usize, rt_utime_nsec(atime_nsec))
  rt_write_u64_le(ts.as_flat_mut(), 16usize, mtime_sec as u64)
  rt_write_u64_le(ts.as_flat_mut(), 24usize, rt_utime_nsec(mtime_nsec))
  let mut rc: i32 = -1i32
  unsafe {
    rc = futimens(fd, &ts[0usize] as *u8)
  }
  rc
}

pub fn rt_utimens_path_nofollow(path: &[u8], atime_sec: i64, atime_nsec: i64, mtime_sec: i64, mtime_nsec: i64) -> i32 {
  if !rt_valid_timespec_nsec(atime_nsec) || !rt_valid_timespec_nsec(mtime_nsec) {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut ts = tensor<u8>[32usize](0u8)
  rt_write_u64_le(ts.as_flat_mut(), 0usize, atime_sec as u64)
  rt_write_u64_le(ts.as_flat_mut(), 8usize, rt_utime_nsec(atime_nsec))
  rt_write_u64_le(ts.as_flat_mut(), 16usize, mtime_sec as u64)
  rt_write_u64_le(ts.as_flat_mut(), 24usize, rt_utime_nsec(mtime_nsec))
  let mut rc: i32 = -1i32
  unsafe {
    rc = utimensat(rt_at_fdcwd(), &k[0usize] as *u8, &ts[0usize] as *u8, rt_at_nofollow())
  }
  rc
}

pub fn rt_access_path(path: &[u8], mode: i32) -> i32 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = access(&k[0usize] as *u8, mode)
  }
  rc
}

// Atomically creates and opens a unique temp file matching `template` (must end with "XXXXXX").
// Writes the generated path back into `template` on success and returns the open fd (>= 0).
// Returns -1 on invalid template or error.
pub fn rt_mkstemp_path(template: &mut [u8]) -> i32 {
  let n: usize = template.len()
  if n < 6usize || n >= RT_MAX_PATH {
    return -1i32
  }
  for i in 0usize..n {
    if template[i] == 0u8 {
      return -1i32
    }
  }
  for j in (n - 6usize)..n {
    if template[j] != 88u8 {
      return -1i32
    }
  }
  let mut k = tensor<u8>[4096usize](0u8)
  for i in 0usize..n {
    k[i] = template[i]
  }
  k[n] = 0u8
  let mut fd: i32 = -1i32
  unsafe {
    fd = mkstemp(&mut k[0usize] as *mut u8)
  }
  if fd < 0i32 {
    return -1i32
  }
  for i in 0usize..n {
    template[i] = k[i]
  }
  fd
}

// Returns macOS ARM64 st_mtimespec.tv_nsec (0..999999999) or -1 on error.
pub fn rt_stat_mtime_nsec(path: &[u8]) -> i64 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i64
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = stat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return -1i64
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_read_u64_le(raw.as_flat(), 56usize) as i64
}

pub fn rt_lstat_mtime_nsec(path: &[u8]) -> i64 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i64
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = lstat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return -1i64
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_read_u64_le(raw.as_flat(), 56usize) as i64
}

pub fn rt_fstat_mtime_nsec(fd: i32) -> i64 {
  if fd < 0i32 {
    return -1i64
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = fstat(fd, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return -1i64
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_read_u64_le(raw.as_flat(), 56usize) as i64
}

// macOS ARM64 struct stat: st_ctimespec.tv_nsec is at byte offset 72 (clang offsetof verified).
pub fn rt_stat_ctime_nsec(path: &[u8]) -> i64 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i64
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = stat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return -1i64
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_read_u64_le(raw.as_flat(), 72usize) as i64
}

pub fn rt_lstat_ctime_nsec(path: &[u8]) -> i64 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i64
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = lstat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return -1i64
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_read_u64_le(raw.as_flat(), 72usize) as i64
}

pub fn rt_fstat_ctime_nsec(fd: i32) -> i64 {
  if fd < 0i32 {
    return -1i64
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = fstat(fd, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return -1i64
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_read_u64_le(raw.as_flat(), 72usize) as i64
}

// Resolves `path` via realpath(3) into `out`.
// Returns resolved byte length (>= 0), -2 if `out` is too small (no truncation), or -1 on error.
pub fn rt_realpath_bytes(path: &[u8], out: &mut [u8]) -> i64 {
  if out.len() == 0usize {
    return -1i64
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i64
  }
  let mut res = tensor<u8>[4096usize](0u8)
  let mut ok: bool = false
  unsafe {
    let p: *mut u8 = realpath(&k[0usize] as *u8, &mut res[0usize] as *mut u8)
    ok = (p as usize) != 0usize
  }
  if !ok {
    return -1i64
  }
  let mut rlen: usize = 0usize
  while rlen < 4096usize && res[rlen] != 0u8 {
    rlen = rlen + 1usize
  }
  if rlen >= 4096usize {
    return -1i64
  }
  if rlen > out.len() {
    return -2i64
  }
  for i in 0usize..rlen {
    out[i] = res[i]
  }
  rlen as i64
}

// macOS ARM64 struct stat: st_atimespec.tv_nsec is at byte offset 40 (clang offsetof verified).
pub fn rt_stat_atime_nsec(path: &[u8]) -> i64 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i64
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = stat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return -1i64
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_read_u64_le(raw.as_flat(), 40usize) as i64
}

pub fn rt_lstat_atime_nsec(path: &[u8]) -> i64 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i64
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = lstat(&k[0usize] as *u8, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return -1i64
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_read_u64_le(raw.as_flat(), 40usize) as i64
}

pub fn rt_fstat_atime_nsec(fd: i32) -> i64 {
  if fd < 0i32 {
    return -1i64
  }
  let mut raw = tensor<u8>[144usize](0u8)
  let mut rc: i32 = -1i32
  unsafe {
    rc = fstat(fd, &mut raw[0usize] as *mut u8)
  }
  if rc != 0i32 {
    return -1i64
  }
  rt_stat_to_mac(raw.as_flat_mut())
  rt_read_u64_le(raw.as_flat(), 40usize) as i64
}

// Calls openat(2) relative to `dirfd` (or AT_FDCWD=-2). Rejects O_CREAT (0x200).
pub fn rt_openat_rw(dirfd: i32, path: &[u8], flags: i32) -> i32 {
  if dirfd < 0i32 && dirfd != RT_AT_FDCWD {
    return -1i32
  }
  if (flags & RT_O_CREAT) != 0i32 {
    return -1i32
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_cstr(path, k.as_flat_mut()) {
    return -1i32
  }
  let mut fd: i32 = -1i32
  unsafe {
    fd = openat(if dirfd == RT_AT_FDCWD { rt_at_fdcwd() } else { dirfd }, &k[0usize] as *u8, rt_open_flags(flags))
  }
  fd
}
