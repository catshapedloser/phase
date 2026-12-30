// std/fs.ph: Pure safe Phase file I/O, read-only mmap windows, and safe POSIX fd/dir helpers.
// Zero unsafe, zero extern "C", zero raw pointers.
// Uses built-in file_size_bytes/read_bytes/write_bytes/mmap_*/bytes_to_str and delegates
// POSIX fd/dir operations to audited adapters in std/core/posix_fs.ph and std/core/posix_dir.ph.

use std::core::posix_fs::{
  rt_on_windows,
  rt_open_ro,
  rt_open_rw,
  rt_openat_rw,
  rt_creat_file,
  rt_read_fd,
  rt_write_fd,
  rt_pread_fd,
  rt_pwrite_fd,
  rt_fsync_fd,
  rt_ftruncate_fd,
  rt_lseek_fd,
  rt_close_fd,
  rt_unlink_path,
  rt_mkdir_path,
  rt_rmdir_path,
  rt_rename_path,
  rt_readlink_path,
  rt_symlink_path,
  rt_chdir_path,
  rt_lstat_fields,
  rt_stat_fields,
  rt_fstat_fields,
  rt_stat_full_fields,
  rt_lstat_full_fields,
  rt_fstat_full_fields,
  rt_chmod_path,
  rt_fchmod_fd,
  rt_fchmodat_nofollow,
  rt_link_path,
  rt_fsync_full_fd,
  rt_utimens_fd,
  rt_utimens_path_nofollow,
  rt_access_path,
  rt_mkstemp_path,
  rt_stat_mtime_nsec,
  rt_lstat_mtime_nsec,
  rt_fstat_mtime_nsec,
  rt_stat_ctime_nsec,
  rt_lstat_ctime_nsec,
  rt_fstat_ctime_nsec,
  rt_stat_atime_nsec,
  rt_lstat_atime_nsec,
  rt_fstat_atime_nsec,
  rt_realpath_bytes,
  rt_statfs_raw,
  rt_getfsstat_raw,
  rt_decode_statfs_arm64
};
use std::core::posix_dir::{rt_dir_open_bytes, rt_dir_next_entry, rt_dir_close};
use std::core::mmap_rt::{
  rt_mmap_ro_pool_new,
  rt_mmap_ro_pool_free,
  rt_mmap_ro_open,
  rt_mmap_ro_close,
  rt_mmap_ro_len,
  rt_mmap_ro_u8,
  rt_mmap_ro_u32_le,
  rt_mmap_ro_u32_be,
  rt_mmap_ro_u64_le,
  rt_mmap_ro_u64_be,
  rt_mmap_ro_copy,
  rt_mmap_ro_eq20
};

pub fn file_exists(path: &[u8]) -> bool {
  file_size_bytes_slice(path) >= 0
}

pub fn read_file_all(path: str) -> tensor<u8>[0] {
  let sz = file_size_bytes(path)
  if sz <= 0 {
    return tensor<u8>[0](0)
  }
  let n = sz as usize
  let mut buf = tensor<u8>[n](0)
  let got = read_bytes(path, buf.as_flat_mut())
  if got <= 0 {
    return tensor<u8>[0](0)
  }
  let gn = got as usize
  if gn == n {
    return buf
  }
  let mut out = tensor<u8>[gn](0)
  for i in 0..gn {
    out[i] = buf[i]
  }
  out
}

pub fn write_file_all(path: str, data: &[u8]) -> i64 {
  write_bytes(path, data)
}

// ---------- Dynamic &[u8] path validation & safe wrappers (0 unsafe) ----------

pub fn path_bytes_valid(path: &[u8]) -> bool {
  let n = path.len()
  if n == 0usize || n >= 4096usize {
    return false
  }
  let mut i: usize = 0usize
  while i < n {
    if path[i] == 0u8 {
      return false
    }
    i += 1usize
  }
  true
}

pub fn path_bytes_valid_len(path: &[u8], plen: usize) -> bool {
  if plen == 0usize || plen > path.len() || plen >= 4096usize {
    return false
  }
  let mut i: usize = 0usize
  while i < plen {
    if path[i] == 0u8 {
      return false
    }
    i += 1usize
  }
  true
}

pub fn file_size_bytes_slice(path: &[u8]) -> i64 {
  if !path_bytes_valid(path) {
    return -1i64
  }
  file_size_bytes(bytes_to_str(path, path.len()))
}

pub fn file_exists_bytes(path: &[u8]) -> bool {
  file_size_bytes_slice(path) >= 0i64
}

pub fn mmap_open_bytes(path: &[u8]) -> i64 {
  if !path_bytes_valid(path) {
    return -1i64
  }
  mmap_open(bytes_to_str(path, path.len()))
}

pub fn mmap_size_checked(handle: i64) -> i64 {
  if handle < 0i64 {
    return -1i64
  }
  mmap_size(handle)
}

pub fn mmap_read_window(handle: i64, offset: i64, dst: &mut [u8], max_len: usize) -> i64 {
  if handle < 0i64 || offset < 0i64 || max_len == 0usize || dst.len() == 0usize {
    return 0i64
  }
  let want = if max_len > dst.len() { dst.len() } else { max_len }
  mmap_read_slice(handle, offset, &mut dst[0usize..want])
}

pub fn mmap_close_checked(handle: i64) -> i64 {
  if handle < 0i64 {
    return -1i64
  }
  mmap_close(handle)
}

// Reads entire file via chunked 64 KiB read-only mmap windows.
// Returns empty tensor on invalid/missing/empty/unreadable file.
pub fn read_file_bytes(path: &[u8]) -> tensor<u8>[0] {
  let fd = mmap_open_bytes(path)
  if fd < 0i64 {
    return tensor<u8>[0](0u8)
  }
  let sz = mmap_size(fd)
  if sz <= 0i64 || sz > 268435456i64 {
    let _c: i64 = mmap_close(fd)
    return tensor<u8>[0](0u8)
  }
  let target = sz as usize
  let mut out = tensor<u8>[target](0u8)
  let chunk_cap: usize = 65536usize
  let mut foff: i64 = 0i64
  let mut got_total: usize = 0usize
  while foff < sz && got_total < target {
    let rem = sz - foff
    let want: usize = if rem > (chunk_cap as i64) { chunk_cap } else { rem as usize }
    let end = got_total + want
    if end > target { break }
    let got = mmap_read_slice(fd, foff, &mut out[got_total..end])
    if got <= 0i64 { break }
    foff += got
    got_total += got as usize
  }
  let _c: i64 = mmap_close(fd)
  if got_total == target {
    return out
  }
  let mut trimmed = tensor<u8>[got_total](0u8)
  for i in 0usize..got_total {
    trimmed[i] = out[i]
  }
  trimmed
}

// Strict bounded read into caller buffer:
// Returns 0 = ok, -1 = I/O error, -2 = empty file, -3 = buffer capacity exceeded.
pub fn read_file_into_bytes(path: &[u8], out_buf: &mut [u8], out_len: &mut [usize]) -> i32 {
  if out_len.len() < 1usize || !path_bytes_valid(path) {
    return -1i32
  }
  let fd = mmap_open_bytes(path)
  if fd < 0i64 {
    return -1i32
  }
  let sz = mmap_size(fd)
  if sz <= 0i64 {
    let _c: i64 = mmap_close(fd)
    return if sz == 0i64 { -2i32 } else { -1i32 }
  }
  if (sz as usize) > out_buf.len() {
    let _c: i64 = mmap_close(fd)
    return -3i32
  }
  let target = sz as usize
  let mut got: usize = 0usize
  let mut foff: i64 = 0i64
  while got < target {
    let got_now = mmap_read_slice(fd, foff, &mut out_buf[got..target])
    if got_now <= 0i64 {
      let _c: i64 = mmap_close(fd)
      return -1i32
    }
    foff += got_now
    got += got_now as usize
  }
  let _c: i64 = mmap_close(fd)
  out_len[0usize] = got
  0i32
}

pub fn write_file_bytes(path: &[u8], data: &[u8]) -> i64 {
  if !path_bytes_valid(path) {
    return -1i64
  }
  write_bytes(bytes_to_str(path, path.len()), data)
}

pub fn write_file_prefix_bytes(path: &[u8], data: &[u8], len: usize) -> i64 {
  if !path_bytes_valid(path) || len > data.len() {
    return -1i64
  }
  write_bytes(bytes_to_str(path, path.len()), &data[0usize..len])
}

// Safe POSIX directory iteration wrappers delegating to std/core/posix_dir.ph.
// Zero unsafe, zero extern "C", zero raw pointers.

pub fn dir_open_bytes(path: &[u8]) -> i64 {
  rt_dir_open_bytes(path)
}

// Reads the next directory entry into out_name/out_len[0]/out_type[0].
// Returns:
//   1  when an entry was read
//   0  on end of directory
//  -1  on invalid handle or empty output slices
//  -2  if entry name exceeds out_name.len()
pub fn dir_next_entry(handle: i64, out_name: &mut [u8], out_len: &mut [usize], out_type: &mut [u8]) -> i32 {
  rt_dir_next_entry(handle, out_name, out_len, out_type)
}

pub fn dir_close(handle: i64) -> i32 {
  rt_dir_close(handle)
}

// ---------- Safe POSIX fd & path helpers (delegated to std/core/posix_fs.ph) ----------

pub fn seek_set() -> i32 { 0i32 }
pub fn seek_cur() -> i32 { 1i32 }
pub fn seek_end() -> i32 { 2i32 }
pub fn open_flag_rdonly() -> i32 { 0i32 }
pub fn open_flag_wronly() -> i32 { 1i32 }
pub fn open_flag_rdwr() -> i32 { 2i32 }
pub fn open_flag_append() -> i32 { 8i32 }
pub fn open_flag_trunc() -> i32 { 1024i32 }

pub fn open_ro(path: &[u8]) -> i32 {
  rt_open_ro(path)
}

pub fn open_rw(path: &[u8], flags: i32) -> i32 {
  rt_open_rw(path, flags)
}

pub fn openat_rw(dirfd: i32, path: &[u8], flags: i32) -> i32 {
  rt_openat_rw(dirfd, path, flags)
}

pub fn creat_file(path: &[u8], mode: i32) -> i32 {
  rt_creat_file(path, mode)
}

pub fn read_fd(fd: i32, out: &mut [u8]) -> i64 {
  rt_read_fd(fd, out, out.len())
}

pub fn read_fd_range(fd: i32, out: &mut [u8], max_len: usize) -> i64 {
  rt_read_fd(fd, out, max_len)
}

pub fn write_fd(fd: i32, data: &[u8]) -> i64 {
  rt_write_fd(fd, data, data.len())
}

pub fn write_fd_range(fd: i32, data: &[u8], len: usize) -> i64 {
  rt_write_fd(fd, data, len)
}

pub fn pread_fd(fd: i32, out: &mut [u8], offset: i64) -> i64 {
  rt_pread_fd(fd, out, out.len(), offset)
}

pub fn pread_fd_range(fd: i32, out: &mut [u8], max_len: usize, offset: i64) -> i64 {
  rt_pread_fd(fd, out, max_len, offset)
}

pub fn pwrite_fd(fd: i32, data: &[u8], offset: i64) -> i64 {
  rt_pwrite_fd(fd, data, data.len(), offset)
}

pub fn pwrite_fd_range(fd: i32, data: &[u8], len: usize, offset: i64) -> i64 {
  rt_pwrite_fd(fd, data, len, offset)
}

pub fn fsync_fd(fd: i32) -> i32 {
  rt_fsync_fd(fd)
}

pub fn ftruncate_fd(fd: i32, length: i64) -> i32 {
  rt_ftruncate_fd(fd, length)
}

pub fn lseek_fd(fd: i32, offset: i64, whence: i32) -> i64 {
  rt_lseek_fd(fd, offset, whence)
}

pub fn close_fd(fd: i32) -> i32 {
  rt_close_fd(fd)
}

pub fn unlink_path(path: &[u8]) -> i32 {
  rt_unlink_path(path)
}

pub fn mkdir_path(path: &[u8], mode: i32) -> i32 {
  rt_mkdir_path(path, mode)
}

pub fn rmdir_path(path: &[u8]) -> i32 {
  rt_rmdir_path(path)
}

pub fn rename_path(old_path: &[u8], new_path: &[u8]) -> i32 {
  rt_rename_path(old_path, new_path)
}

// Reads symlink target bytes into `out`.
// Returns byte count (>= 0) if target.len() < out.len(),
// -2 if target length >= out.len() (possible truncation; pass cap + 1 for exact fit),
// or -1 on error.
pub fn readlink_path(path: &[u8], out: &mut [u8]) -> i64 {
  rt_readlink_path(path, out)
}

pub fn symlink_path(target: &[u8], link_path: &[u8]) -> i32 {
  rt_symlink_path(target, link_path)
}

pub fn chdir_path(path: &[u8]) -> i32 {
  rt_chdir_path(path)
}

// ---------- Safe bounds-checked byte-slice integer codecs (replace raw ptr_*) ----------

pub fn read_u32_le_bytes(buf: &[u8], off: usize) -> u32 {
  if off > buf.len() || buf.len() - off < 4usize {
    return 0u32
  }
  (buf[off] as u32) |
  ((buf[off + 1usize] as u32) << 8u32) |
  ((buf[off + 2usize] as u32) << 16u32) |
  ((buf[off + 3usize] as u32) << 24u32)
}

pub fn read_u32_be_bytes(buf: &[u8], off: usize) -> u32 {
  if off > buf.len() || buf.len() - off < 4usize {
    return 0u32
  }
  ((buf[off] as u32) << 24u32) |
  ((buf[off + 1usize] as u32) << 16u32) |
  ((buf[off + 2usize] as u32) << 8u32) |
  (buf[off + 3usize] as u32)
}

pub fn read_u64_le_bytes(buf: &[u8], off: usize) -> u64 {
  if off > buf.len() || buf.len() - off < 8usize {
    return 0u64
  }
  let lo: u64 = read_u32_le_bytes(buf, off) as u64
  let hi: u64 = read_u32_le_bytes(buf, off + 4usize) as u64
  lo | (hi << 32u64)
}

pub fn read_u64_be_bytes(buf: &[u8], off: usize) -> u64 {
  if off > buf.len() || buf.len() - off < 8usize {
    return 0u64
  }
  let hi: u64 = read_u32_be_bytes(buf, off) as u64
  let lo: u64 = read_u32_be_bytes(buf, off + 4usize) as u64
  (hi << 32u64) | lo
}

pub fn write_u32_le_bytes(buf: &mut [u8], off: usize, v: u32) -> i32 {
  if off > buf.len() || buf.len() - off < 4usize {
    return -1i32
  }
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
  0i32
}

pub fn write_u64_le_bytes(buf: &mut [u8], off: usize, v: u64) -> i32 {
  if off > buf.len() || buf.len() - off < 8usize {
    return -1i32
  }
  let _lo = write_u32_le_bytes(buf, off, (v & 4294967295u64) as u32)
  let _hi = write_u32_le_bytes(buf, off + 4usize, (v >> 32u64) as u32)
  0i32
}

pub fn copy_bytes_range(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize) -> i32 {
  if len == 0usize {
    return 0i32
  }
  if dst_off > dst.len() || src_off > src.len() {
    return -1i32
  }
  if len > dst.len() - dst_off || len > src.len() - src_off {
    return -1i32
  }
  for i in 0usize..len {
    dst[dst_off + i] = src[src_off + i]
  }
  0i32
}

// Generational zero-copy read-only mmap handle pool (1024 slots, zero raw pointers).
pub fn mmap_ro_pool_new() -> i64 { rt_mmap_ro_pool_new() }
pub fn mmap_ro_pool_free(pool: i64) -> i32 { rt_mmap_ro_pool_free(pool) }
pub fn mmap_ro_open(pool: i64, path: &[u8]) -> i64 { rt_mmap_ro_open(pool, path) }
pub fn mmap_ro_close(pool: i64, h: i64) -> i32 { rt_mmap_ro_close(pool, h) }
pub fn mmap_ro_len(pool: i64, h: i64) -> usize { rt_mmap_ro_len(pool, h) }
pub fn mmap_ro_u8(pool: i64, h: i64, off: usize) -> u8 { rt_mmap_ro_u8(pool, h, off) }
pub fn mmap_ro_u32_le(pool: i64, h: i64, off: usize) -> u32 { rt_mmap_ro_u32_le(pool, h, off) }
pub fn mmap_ro_u32_be(pool: i64, h: i64, off: usize) -> u32 { rt_mmap_ro_u32_be(pool, h, off) }
pub fn mmap_ro_u64_le(pool: i64, h: i64, off: usize) -> u64 { rt_mmap_ro_u64_le(pool, h, off) }
pub fn mmap_ro_u64_be(pool: i64, h: i64, off: usize) -> u64 { rt_mmap_ro_u64_be(pool, h, off) }
pub fn mmap_ro_copy(pool: i64, h: i64, src_off: usize, dst: &mut [u8], dst_off: usize, n: usize) -> i32 {
  rt_mmap_ro_copy(pool, h, src_off, dst, dst_off, n)
}
pub fn mmap_ro_eq20(pool: i64, h: i64, off: usize, other: &[u8], o_off: usize) -> bool {
  rt_mmap_ro_eq20(pool, h, off, other, o_off)
}

pub fn lstat_fields(path: &[u8], out_fields: &mut [u64]) -> i32 { rt_lstat_fields(path, out_fields) }
pub fn stat_fields(path: &[u8], out_fields: &mut [u64]) -> i32 { rt_stat_fields(path, out_fields) }
pub fn fstat_fields(fd: i32, out_fields: &mut [u64]) -> i32 { rt_fstat_fields(fd, out_fields) }
pub fn stat_full_fields(path: &[u8], out_fields: &mut [u64]) -> i32 { rt_stat_full_fields(path, out_fields) }
pub fn lstat_full_fields(path: &[u8], out_fields: &mut [u64]) -> i32 { rt_lstat_full_fields(path, out_fields) }
pub fn fstat_full_fields(fd: i32, out_fields: &mut [u64]) -> i32 { rt_fstat_full_fields(fd, out_fields) }
pub fn chmod_path(path: &[u8], mode: u32) -> i32 { rt_chmod_path(path, mode) }
pub fn fchmod_fd(fd: i32, mode: u32) -> i32 { rt_fchmod_fd(fd, mode) }
pub fn fchmodat_nofollow(path: &[u8], mode: u32) -> i32 { rt_fchmodat_nofollow(path, mode) }
pub fn link_path(old_path: &[u8], new_path: &[u8]) -> i32 { rt_link_path(old_path, new_path) }
pub fn fsync_full_fd(fd: i32) -> i32 { rt_fsync_full_fd(fd) }
pub fn utimens_fd(fd: i32, atime_sec: i64, atime_nsec: i64, mtime_sec: i64, mtime_nsec: i64) -> i32 {
  rt_utimens_fd(fd, atime_sec, atime_nsec, mtime_sec, mtime_nsec)
}
pub fn utimens_path_nofollow(path: &[u8], atime_sec: i64, atime_nsec: i64, mtime_sec: i64, mtime_nsec: i64) -> i32 {
  rt_utimens_path_nofollow(path, atime_sec, atime_nsec, mtime_sec, mtime_nsec)
}
pub fn utime_omit() -> i64 { -2i64 }
pub fn utime_now() -> i64 { -1i64 }
pub fn access_path(path: &[u8], mode: i32) -> i32 { rt_access_path(path, mode) }
pub fn mkstemp_path(template: &mut [u8]) -> i32 { rt_mkstemp_path(template) }
pub fn stat_mtime_nsec(path: &[u8]) -> i64 { rt_stat_mtime_nsec(path) }
pub fn lstat_mtime_nsec(path: &[u8]) -> i64 { rt_lstat_mtime_nsec(path) }
pub fn fstat_mtime_nsec(fd: i32) -> i64 { rt_fstat_mtime_nsec(fd) }
pub fn stat_ctime_nsec(path: &[u8]) -> i64 { rt_stat_ctime_nsec(path) }
pub fn lstat_ctime_nsec(path: &[u8]) -> i64 { rt_lstat_ctime_nsec(path) }
pub fn fstat_ctime_nsec(fd: i32) -> i64 { rt_fstat_ctime_nsec(fd) }
pub fn stat_atime_nsec(path: &[u8]) -> i64 { rt_stat_atime_nsec(path) }
pub fn lstat_atime_nsec(path: &[u8]) -> i64 { rt_lstat_atime_nsec(path) }
pub fn fstat_atime_nsec(fd: i32) -> i64 { rt_fstat_atime_nsec(fd) }
pub fn realpath_bytes(path: &[u8], out: &mut [u8]) -> i64 { rt_realpath_bytes(path, out) }
pub fn statfs_raw(path: &[u8], out_buf: &mut [u8]) -> i32 { rt_statfs_raw(path, out_buf) }
pub fn getfsstat_raw(out_buf: &mut [u8], max_entries: usize) -> i32 { rt_getfsstat_raw(out_buf, max_entries) }
pub fn decode_statfs_arm64(raw: &[u8], off: usize, out_fields: &mut [u64]) -> i32 { rt_decode_statfs_arm64(raw, off, out_fields) }

// Names that come out of a file: archives, patches, downloads.
//
// A program that unpacks such names checks them by splitting at `/` and refusing `..`. Windows reads
// more into a name than that: `..\x` and `C:\x` lead out of the folder, `a:b` hides in a side room
// of `a`, `.. ` is `..`, and `nul.txt` is no file at all. Ask this first, then do your own check.
// On Linux and a Mac all of those are plain names, so there the answer is always yes.
pub fn name_means_the_same_here(name: &[u8], from: usize, len: usize) -> bool {
  !rt_on_windows() || name_means_the_same_on_windows(name, from, len)
}

fn small_letter(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 { b + 32u8 } else { b }
}

// Whether the `n` bytes at `at` are one of the names Windows keeps for devices.
fn is_device_name(name: &[u8], at: usize, n: usize) -> bool {
  if n < 3usize || n > 7usize || at > name.len() || n > name.len() - at { return false }
  let mut code: u64 = 0u64
  for i in 0usize..n { code = (code << 8u64) | (small_letter(name[at + i]) as u64) }
  if n == 3usize { return code == 6516590u64 || code == 7369326u64 || code == 6387064u64 || code == 7239020u64 } // con prn aux nul
  if n == 4usize {
    let digit: u64 = code & 255u64
    let port: u64 = code >> 8u64
    return (port == 6516589u64 || port == 7106676u64) && digit >= 48u64 && digit <= 57u64 // com0 to lpt9
  }
  if n == 6usize { return code == 109330244922916u64 } // conin$
  n == 7usize && code == 27988542801409060u64 // conout$
}

// The same question, asked about Windows from any system.
pub fn name_means_the_same_on_windows(name: &[u8], from: usize, len: usize) -> bool {
  if from > name.len() || len > name.len() - from { return false }
  let mut part: usize = 0usize   // where this part of the name began
  let mut stem: usize = 0usize   // how much of it comes before the first dot
  let mut dotted: bool = false
  for i in 0usize..(len + 1usize) {
    let b: u8 = if i < len { name[from + i] } else { 47u8 }
    if b < 32u8 || b == 92u8 || b == 58u8 { return false }
    if b != 47u8 {
      if b == 46u8 { dotted = true }
      if !dotted { stem = i + 1usize - part }
      continue
    }
    let n: usize = i - part
    if n > 0usize {
      // Windows drops dots and spaces at the end of a name. "." and ".." are for the caller to judge.
      let last: u8 = name[from + i - 1usize]
      let only_dots: bool = name[from + part] == 46u8 && last == 46u8 && n <= 2usize
      if (last == 46u8 || last == 32u8) && !only_dots { return false }
      while stem > 0usize && stem <= n && name[from + part + stem - 1usize] == 32u8 { stem -= 1usize }
      if is_device_name(name, from + part, stem) { return false }
    }
    part = i + 1usize
    stem = 0usize
    dotted = false
  }
  true
}
