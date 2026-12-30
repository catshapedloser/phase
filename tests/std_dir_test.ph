// Self-contained unit tests for std/dir.ph and std/fs.ph safe POSIX fd/path/byte helpers.

use std::dir::{dir_open, dir_open_str, dir_next_name, dir_next_entry, dir_close};
use std::fs::{
  creat_file,
  open_ro,
  open_rw,
  read_fd,
  write_fd,
  lseek_fd,
  close_fd,
  unlink_path,
  mkdir_path,
  rmdir_path,
  seek_set,
  open_flag_rdwr,
  read_u32_le_bytes,
  read_u32_be_bytes,
  read_u64_le_bytes,
  read_u64_be_bytes,
  write_u32_le_bytes,
  write_u64_le_bytes,
  copy_bytes_range
};
use std::proc::proc_pid;

fn append_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    dst[pos + i] = str_byte(s, i)
  }
  pos + n
}

fn append_u32_dec(dst: &mut [u8], pos: usize, v: i32) -> usize {
  let mut x: i32 = v
  if x < 0i32 { x = -x }
  if x == 0i32 {
    dst[pos] = 48u8
    return pos + 1usize
  }
  let mut tmp = tensor<u8>[16usize](0u8)
  let mut k: usize = 0usize
  while x > 0i32 {
    tmp[k] = (48i32 + (x % 10i32)) as u8
    x = x / 10i32
    k = k + 1usize
  }
  for i in 0usize..k {
    dst[pos + i] = tmp[k - 1usize - i]
  }
  pos + k
}

fn eq_prefix(a: &[u8], n: usize, b: str) -> bool {
  if n != b.len() || a.len() < n {
    return false
  }
  for i in 0usize..n {
    if a[i] != str_byte(b, i) {
      return false
    }
  }
  true
}

fn is_cafe_txt(a: &[u8], n: usize) -> bool {
  if n != 9usize || a.len() < 9usize {
    return false
  }
  a[0usize] == 99u8 && a[1usize] == 97u8 && a[2usize] == 102u8 &&
  a[3usize] == 195u8 && a[4usize] == 169u8 &&
  a[5usize] == 46u8 && a[6usize] == 116u8 && a[7usize] == 120u8 && a[8usize] == 116u8
}

fn main() -> i32 {
  // Case 1: invalid inputs fail closed
  let empty = tensor<u8>[0usize](0u8)
  if dir_open(empty.as_flat()) != 0i64 { return 1i32 }
  if dir_open_str("") != 0i64 { return 2i32 }
  let mut name = tensor<u8>[256usize](0u8)
  let mut nlen = tensor<usize>[1usize](0usize)
  let mut dtype = tensor<u8>[1usize](0u8)
  if dir_next_entry(0i64, name.as_flat_mut(), nlen.as_flat_mut(), dtype.as_flat_mut()) != -1i32 { return 3i32 }
  if dir_next_name(0i64, name.as_flat_mut()) != -1i64 { return 4i32 }
  if dir_close(-5i64) != -1i32 { return 5i32 }
  if open_rw(empty.as_flat(), 512i32) != -1i32 { return 6i32 } // O_CREAT rejected
  if close_fd(-1i32) != -1i32 { return 7i32 }

  // Build unique temp directory path /tmp/phase_std_dir_<pid>
  let pid: i32 = proc_pid()
  let mut dpath = tensor<u8>[128usize](0u8)
  let mut dp_len: usize = append_str(dpath.as_flat_mut(), 0usize, "/tmp/phase_std_dir_")
  dp_len = append_u32_dec(dpath.as_flat_mut(), dp_len, pid)
  let _rm0 = rmdir_path(&dpath[0usize..dp_len])
  if mkdir_path(&dpath[0usize..dp_len], 493i32) != 0i32 { return 8i32 }

  // File 1: hello.txt
  let mut f1 = tensor<u8>[192usize](0u8)
  for i in 0usize..dp_len { f1[i] = dpath[i] }
  let f1_len: usize = append_str(f1.as_flat_mut(), dp_len, "/hello.txt")
  let fd1: i32 = creat_file(&f1[0usize..f1_len], 420i32)
  if fd1 < 0i32 { return 9i32 }
  let mut msg = tensor<u8>[5usize](0u8)
  let _ = append_str(msg.as_flat_mut(), 0usize, "phase")
  if write_fd(fd1, msg.as_flat()) != 5i64 { let _c = close_fd(fd1); return 10i32 }
  if close_fd(fd1) != 0i32 { return 11i32 }

  // Verify open_ro / lseek_fd / read_fd / open_rw
  let rfd: i32 = open_ro(&f1[0usize..f1_len])
  if rfd < 0i32 { return 12i32 }
  let mut rbuf = tensor<u8>[16usize](0u8)
  if read_fd(rfd, rbuf.as_flat_mut()) != 5i64 { let _c = close_fd(rfd); return 13i32 }
  if rbuf[0usize] != 112u8 || rbuf[4usize] != 101u8 { let _c = close_fd(rfd); return 14i32 }
  if lseek_fd(rfd, 2i64, seek_set()) != 2i64 { let _c = close_fd(rfd); return 15i32 }
  if read_fd(rfd, rbuf.as_flat_mut()) != 3i64 || rbuf[0usize] != 97u8 { let _c = close_fd(rfd); return 16i32 }
  if close_fd(rfd) != 0i32 { return 17i32 }
  let rwfd: i32 = open_rw(&f1[0usize..f1_len], open_flag_rdwr())
  if rwfd < 0i32 { return 18i32 }
  let _crw = close_fd(rwfd)

  // File 2: UTF-8 café.txt
  let mut f2 = tensor<u8>[192usize](0u8)
  for i in 0usize..dp_len { f2[i] = dpath[i] }
  let mut f2_len: usize = append_str(f2.as_flat_mut(), dp_len, "/caf")
  f2[f2_len] = 195u8
  f2[f2_len + 1usize] = 169u8
  f2_len = append_str(f2.as_flat_mut(), f2_len + 2usize, ".txt")
  let fd2: i32 = creat_file(&f2[0usize..f2_len], 420i32)
  if fd2 < 0i32 { return 19i32 }
  if write_fd(fd2, msg.as_flat()) != 5i64 { let _c = close_fd(fd2); return 20i32 }
  if close_fd(fd2) != 0i32 { return 21i32 }

  // Case 2: iterate with dir_open + dir_next_name
  let dh: i64 = dir_open(&dpath[0usize..dp_len])
  if dh <= 0i64 { return 22i32 }
  let mut saw_hello: bool = false
  let mut saw_cafe: bool = false
  let mut count: i32 = 0i32
  while true {
    let gn: i64 = dir_next_name(dh, name.as_flat_mut())
    if gn == 0i64 { break }
    if gn < 0i64 { let _cd = dir_close(dh); return 23i32 }
    count = count + 1i32
    if eq_prefix(name.as_flat(), gn as usize, "hello.txt") { saw_hello = true }
    if is_cafe_txt(name.as_flat(), gn as usize) { saw_cafe = true }
  }
  if dir_close(dh) != 0i32 { return 24i32 }
  if !saw_hello || !saw_cafe || count != 4i32 { return 25i32 }

  // Case 3: tiny output buffer returns -2 for longer entry name
  let dh2: i64 = dir_open(&dpath[0usize..dp_len])
  if dh2 <= 0i64 { return 26i32 }
  let mut tiny = tensor<u8>[3usize](0u8)
  let mut saw_too_small: bool = false
  while true {
    let rc: i64 = dir_next_name(dh2, tiny.as_flat_mut())
    if rc == 0i64 { break }
    if rc == -2i64 {
      saw_too_small = true
      break
    }
    if rc < 0i64 { let _cd = dir_close(dh2); return 27i32 }
  }
  if dir_close(dh2) != 0i32 { return 28i32 }
  if !saw_too_small { return 29i32 }

  // Case 4: byte-slice integer codecs
  let mut b = tensor<u8>[16usize](0u8)
  if write_u32_le_bytes(b.as_flat_mut(), 0usize, 0x12345678u32) != 0i32 { return 30i32 }
  if read_u32_le_bytes(b.as_flat(), 0usize) != 0x12345678u32 { return 31i32 }
  if read_u32_be_bytes(b.as_flat(), 0usize) != 0x78563412u32 { return 32i32 }
  if write_u64_le_bytes(b.as_flat_mut(), 4usize, 0x0102030405060708u64) != 0i32 { return 33i32 }
  if read_u64_le_bytes(b.as_flat(), 4usize) != 0x0102030405060708u64 { return 34i32 }
  if read_u64_be_bytes(b.as_flat(), 4usize) != 0x0807060504030201u64 { return 35i32 }
  let mut src_b = tensor<u8>[4usize](0u8)
  let _ = write_u32_le_bytes(src_b.as_flat_mut(), 0usize, 0x12345678u32)
  if copy_bytes_range(b.as_flat_mut(), 12usize, src_b.as_flat(), 0usize, 4usize) != 0i32 { return 36i32 }
  if read_u32_le_bytes(b.as_flat(), 12usize) != 0x12345678u32 { return 37i32 }
  if copy_bytes_range(b.as_flat_mut(), 14usize, src_b.as_flat(), 0usize, 4usize) != -1i32 { return 38i32 }

  // Clean up
  if unlink_path(&f1[0usize..f1_len]) != 0i32 { return 39i32 }
  if unlink_path(&f2[0usize..f2_len]) != 0i32 { return 40i32 }
  if rmdir_path(&dpath[0usize..dp_len]) != 0i32 { return 41i32 }

  println("STD_DIR_TEST_PASS cases=4 entries={}", count)
  0i32
}
