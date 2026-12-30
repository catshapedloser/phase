use std::fs::{
  path_bytes_valid,
  file_exists_bytes,
  file_size_bytes_slice,
  read_file_bytes,
  read_file_into_bytes,
  write_file_bytes,
  write_file_prefix_bytes,
  mmap_open_bytes,
  mmap_size_checked,
  mmap_read_window,
  mmap_close_checked
};

fn str_to_bytes(s: str) -> tensor<u8>[0] {
  let n = s.len()
  let mut out = tensor<u8>[n](0u8)
  for i in 0usize..n {
    out[i] = str_byte(s, i)
  }
  out
}

fn main() -> i32 {
  // 1. Invalid paths (empty, NUL)
  let empty_p = tensor<u8>[0](0u8)
  if path_bytes_valid(empty_p.as_flat()) { return 1i32 }
  let mut nul_p = tensor<u8>[3](0u8)
  nul_p[0] = b'a'
  nul_p[1] = 0u8
  nul_p[2] = b'b'
  if path_bytes_valid(nul_p.as_flat()) { return 2i32 }

  // 2. Missing path
  let miss = str_to_bytes("/tmp/agents/tmp/12/std_fs_does_not_exist_12.bin")
  if file_exists_bytes(miss.as_flat()) { return 3i32 }
  if file_size_bytes_slice(miss.as_flat()) >= 0i64 { return 4i32 }
  if mmap_open_bytes(miss.as_flat()) >= 0i64 { return 5i32 }

  // 3. Normal write / size / exists / read / read_into / mmap window
  let norm = str_to_bytes("/tmp/agents/tmp/12/std_fs_normal_12.bin")
  let msg = str_to_bytes("hello safe phase fs!")
  if write_file_bytes(norm.as_flat(), msg.as_flat()) < 0i64 { return 6i32 }
  if !file_exists_bytes(norm.as_flat()) { return 7i32 }
  if file_size_bytes_slice(norm.as_flat()) != (msg.len as i64) { return 8i32 }
  let got = read_file_bytes(norm.as_flat())
  if got.len != msg.len { return 9i32 }
  for i in 0usize..msg.len {
    if got[i] != msg[i] { return 10i32 }
  }
  let mut buf = tensor<u8>[64](0u8)
  let mut out_len = tensor<usize>[1](0usize)
  let rc_into = read_file_into_bytes(norm.as_flat(), buf.as_flat_mut(), out_len.as_flat_mut())
  if rc_into != 0i32 || out_len[0] != msg.len { return 11i32 }
  let fd = mmap_open_bytes(norm.as_flat())
  if fd < 0i64 { return 12i32 }
  if mmap_size_checked(fd) != (msg.len as i64) { return 13i32 }
  let mut win = tensor<u8>[5](0u8)
  let wn = mmap_read_window(fd, 6i64, &mut win[0usize..5usize], 5usize)
  let _c = mmap_close_checked(fd)
  if wn != 5i64 || win[0] != b's' || win[4] != b' ' { return 14i32 }

  // 4. Empty file
  let emp = str_to_bytes("/tmp/agents/tmp/12/std_fs_empty_12.bin")
  let zero = tensor<u8>[0](0u8)
  if write_file_bytes(emp.as_flat(), zero.as_flat()) < 0i64 { return 15i32 }
  if file_size_bytes_slice(emp.as_flat()) != 0i64 { return 16i32 }
  let emp_rc = read_file_into_bytes(emp.as_flat(), buf.as_flat_mut(), out_len.as_flat_mut())
  if emp_rc != -2i32 { return 17i32 }

  // 5. >1 MB file (1,200,000 bytes, crosses 19x 64 KiB chunks)
  let big_p = str_to_bytes("/tmp/agents/tmp/12/std_fs_big_12.bin")
  let big_n: usize = 1200000usize
  let mut big = tensor<u8>[1200000](0u8)
  for i in 0usize..big_n {
    big[i] = ((i * 31usize + 7usize) % 251usize) as u8
  }
  if write_file_prefix_bytes(big_p.as_flat(), big.as_flat(), big_n) < 0i64 { return 18i32 }
  let big_got = read_file_bytes(big_p.as_flat())
  if big_got.len != big_n { return 19i32 }
  for i in 0usize..big_n {
    if big_got[i] != big[i] { return 20i32 }
  }

  // 6. UTF-8 path
  let ubase = str_to_bytes("/tmp/agents/tmp/12/std_fs_caf")
  let usuf = str_to_bytes("_12.bin")
  let mut utf8_p = tensor<u8>[ubase.len + 2usize + usuf.len](0u8)
  for i in 0usize..ubase.len { utf8_p[i] = ubase[i] }
  utf8_p[ubase.len] = 195u8
  utf8_p[ubase.len + 1usize] = 169u8
  for i in 0usize..usuf.len { utf8_p[ubase.len + 2usize + i] = usuf[i] }
  if write_file_bytes(utf8_p.as_flat(), msg.as_flat()) < 0i64 { return 21i32 }
  if file_size_bytes_slice(utf8_p.as_flat()) != (msg.len as i64) { return 22i32 }
  let utf8_got = read_file_bytes(utf8_p.as_flat())
  if utf8_got.len != msg.len { return 23i32 }

  println("STD_FS_BYTES_TEST_PASS cases=6 big_bytes=1200000")
  0i32
}
