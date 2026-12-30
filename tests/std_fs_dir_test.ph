// Unit tests for std/fs.ph safe POSIX directory iteration wrappers.

use std::fs::{dir_open_bytes, dir_next_entry, dir_close};

fn put_str(dst: &mut [u8], s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    dst[i] = str_byte(s, i)
  }
  n
}

fn eq_prefix(a: &[u8], n: usize, b: str) -> bool {
  let mut ok: bool = n == b.len() && a.len() >= n
  if ok {
    for i in 0usize..n {
      if a[i] != str_byte(b, i) { ok = false }
    }
  }
  ok
}

fn is_cafe_txt(a: &[u8], n: usize) -> bool {
  // "caf" + 0xC3 0xA9 + ".txt" = 9 bytes
  let mut ok: bool = n == 9usize && a.len() >= 9usize
  if ok {
    ok = a[0usize] == 99u8 && a[1usize] == 97u8 && a[2usize] == 102u8 &&
         a[3usize] == 195u8 && a[4usize] == 169u8 &&
         a[5usize] == 46u8 && a[6usize] == 116u8 && a[7usize] == 120u8 && a[8usize] == 116u8
  }
  ok
}

fn main() -> i32 {
  let mut name = tensor<u8>[256usize](0u8)
  let mut nlen = tensor<usize>[1usize](0usize)
  let mut dtype = tensor<u8>[1usize](0u8)

  // Case 1: invalid empty path
  let empty = tensor<u8>[0usize](0u8)
  if dir_open_bytes(empty.as_flat()) != 0i64 { return 1i32 }

  // Case 2: invalid handle on dir_next_entry
  if dir_next_entry(0i64, name.as_flat_mut(), nlen.as_flat_mut(), dtype.as_flat_mut()) != -1i32 { return 2i32 }

  // Case 3: missing directory
  let mut miss = tensor<u8>[42usize](0u8)
  let _ = put_str(miss.as_flat_mut(), "/tmp/agents/tmp/12/no_such_dir_x")
  if dir_open_bytes(miss.as_flat()) != 0i64 { return 3i32 }

  // Case 4: real directory with hello.txt and UTF-8 café.txt
  let mut dirp = tensor<u8>[41usize](0u8)
  let _ = put_str(dirp.as_flat_mut(), "/tmp/agents/tmp/12/dir_test_tmp")
  let dh: i64 = dir_open_bytes(dirp.as_flat())
  if dh == 0i64 { return 4i32 }

  let mut saw_hello: bool = false
  let mut saw_cafe: bool = false
  let mut entries: i32 = 0i32
  while true {
    let rc: i32 = dir_next_entry(dh, name.as_flat_mut(), nlen.as_flat_mut(), dtype.as_flat_mut())
    if rc == 0i32 { break }
    if rc != 1i32 {
      let _ = dir_close(dh)
      return 5i32
    }
    entries = entries + 1i32
    if eq_prefix(name.as_flat(), nlen[0usize], "hello.txt") { saw_hello = true }
    if is_cafe_txt(name.as_flat(), nlen[0usize]) { saw_cafe = true }
  }
  if dir_close(dh) != 0i32 { return 6i32 }
  if !saw_hello || !saw_cafe || entries < 4i32 { return 7i32 }

  println("STD_FS_DIR_TEST_PASS cases=4 entries={}", entries)
  0i32
}
