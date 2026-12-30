// std::fs and std::dir must read a known folder and a known file the same on every system.
// Linux and the Mac lay these records out in their own ways, and reading one with the other's
// layout gave wrong answers with no error (issue 367).

use std::fs::{creat_file, write_fd, close_fd, lstat_fields, stat_full_fields, fstat_fields, open_rw, symlink_path, unlink_path, rmdir_path, utimens_path_nofollow, stat_mtime_nsec}
use std::dir::{dir_open, dir_next_entry, dir_close, mkdtemp_path}

fn path_in(dir: &[u8], name: &[u8], out: &mut [u8]) -> usize {
  for i in 0..dir.len() { out[i] = dir[i] }
  out[dir.len()] = 47u8
  for i in 0..name.len() { out[dir.len() + 1 + i] = name[i] }
  dir.len() + 1 + name.len()
}

#test
fn a_known_folder_reads_right() {
  let mut dir = tensor<u8>[21](0u8)
  let t = "/tmp/phase_dir_XXXXXX".as_bytes()
  for i in 0usize..21usize { dir[i] = t[i] }
  assert(mkdtemp_path(dir.as_flat_mut()) == 0i32)
  let mut a = tensor<u8>[64](0u8)
  let mut b = tensor<u8>[64](0u8)
  let an = path_in(dir.as_flat(), "a".as_bytes(), a.as_flat_mut())
  let bn = path_in(dir.as_flat(), "a-longer-name.txt".as_bytes(), b.as_flat_mut())

  let fd = creat_file(&a[0usize..an], 384i32)
  assert(fd >= 0i32)
  assert(write_fd(fd, "twelve bytes".as_bytes()) == 12i64)
  let mut f = tensor<u64>[8](0u64)
  assert(fstat_fields(fd, f.as_flat_mut()) == 0i32)
  assert(f[4usize] == 12u64)
  assert(close_fd(fd) == 0i32)
  assert(symlink_path("a".as_bytes(), &b[0usize..bn]) == 0i32)

  // a plain file, owner may read and write, one name, 12 bytes, written when we say
  assert(utimens_path_nofollow(&a[0usize..an], 1000000000i64, 5i64, 1234567890i64, 77i64) == 0i32)
  let mut full = tensor<u64>[15](0u64)
  assert(stat_full_fields(&a[0usize..an], full.as_flat_mut()) == 0i32)
  assert(full[1usize] == 33152u64)
  assert(full[2usize] == 1u64)
  assert(full[7usize] == 1000000000u64)
  assert(full[8usize] == 1234567890u64)
  assert(full[11usize] == 12u64)
  assert(stat_mtime_nsec(&a[0usize..an]) == 77i64)

  // the link itself is a link, and opening it with O_NOFOLLOW is refused
  assert(lstat_fields(&b[0usize..bn], f.as_flat_mut()) == 0i32)
  assert((f[1usize] & 61440u64) == 40960u64)
  assert(open_rw(&b[0usize..bn], 256i32) < 0i32)
  let ok = open_rw(&a[0usize..an], 256i32)
  assert(ok >= 0i32)
  assert(close_fd(ok) == 0i32)

  // the folder holds ., .., the file (type 8) and the link (type 10)
  let h = dir_open(dir.as_flat())
  assert(h > 0i64)
  let mut name = tensor<u8>[256](0u8)
  let mut nlen = tensor<usize>[1](0usize)
  let mut kind = tensor<u8>[1](0u8)
  let mut seen = 0
  let mut files = 0
  let mut links = 0
  while dir_next_entry(h, name.as_flat_mut(), nlen.as_flat_mut(), kind.as_flat_mut()) == 1i32 {
    seen += 1
    if nlen[0usize] == 1usize && name[0usize] == 97u8 && kind[0usize] == 8u8 { files += 1 }
    if nlen[0usize] == 17usize && name[16usize] == 116u8 && kind[0usize] == 10u8 { links += 1 }
  }
  assert(dir_close(h) == 0i32)
  assert(seen == 4)
  assert(files == 1)
  assert(links == 1)

  assert(unlink_path(&b[0usize..bn]) == 0i32)
  assert(unlink_path(&a[0usize..an]) == 0i32)
  assert(rmdir_path(dir.as_flat()) == 0i32)
}
