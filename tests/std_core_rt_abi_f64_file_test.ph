// tests/std_core_rt_abi_f64_file_test.ph
// Permanent Step 2 regression test (0 unsafe, 0-byte phase_rt.c) for pure-Phase
// phase_print_f64, phase_file_size_bytes, phase_file_read_u8_at,
// phase_write_bytes, phase_read_bytes, phase_append_bytes_len, and
// phase_write_ppm in std/core/rt_abi.ph.

fn main() -> i32 {
  println(0.0)
  println(-42.5)
  println(3.141592653589793)
  println(0.00001)
  println(1000000000000000.0)
  println(5e-324)

  let sz = file_size_bytes("tests/std_core_rt_abi_test.ph")
  if sz < 500i64 {
    println("FAIL_SIZE")
    return 1i32
  }
  let miss_sz = file_size_bytes("/tmp/phase_rt_abi_nonexistent_file_987654")
  if miss_sz != -1i64 {
    println("FAIL_MISS_SIZE")
    return 2i32
  }
  let b0 = file_read_u8_at("tests/std_core_rt_abi_test.ph", 0i64)
  let b1 = file_read_u8_at("tests/std_core_rt_abi_test.ph", 1i64)
  if b0 != 47i64 || b1 != 47i64 {
    println("FAIL_READ_BYTES")
    return 3i32
  }
  let neg = file_read_u8_at("tests/std_core_rt_abi_test.ph", -1i64)
  let oob = file_read_u8_at("tests/std_core_rt_abi_test.ph", sz + 10i64)
  if neg != -1i64 || oob != -1i64 {
    println("FAIL_READ_OOB")
    return 4i32
  }

  let tmp_path = "/tmp/phase_rt_abi_rw_test_06.bin"
  let mut payload: [u8; 16] = [0u8; 16]
  for i in 0usize..16usize {
    payload[i] = ((i * 13usize + 7usize) & 255usize) as u8
  }
  let wn = write_bytes(tmp_path, &payload)
  if wn != 16i64 {
    println("FAIL_WRITE_BYTES")
    return 5i32
  }
  let mut tail: [u8; 4] = [170u8, 187u8, 204u8, 221u8]
  let an = append_bytes_len(tmp_path, &tail, 4usize)
  if an != 4i64 {
    println("FAIL_APPEND_BYTES")
    return 13i32
  }
  let mut rbuf: [u8; 32] = [0u8; 32]
  let rn = read_bytes(tmp_path, &mut rbuf)
  if rn != 20i64 {
    println("FAIL_READ_BYTES_LEN")
    return 6i32
  }
  for i in 0usize..16usize {
    if rbuf[i] != payload[i] {
      println("FAIL_READ_BYTES_DATA")
      return 7i32
    }
  }
  if rbuf[16] != 170u8 || rbuf[17] != 187u8 || rbuf[18] != 204u8 || rbuf[19] != 221u8 {
    println("FAIL_APPEND_DATA")
    return 14i32
  }
  let mut pbuf: [u8; 5] = [0u8; 5]
  let prn = read_bytes(tmp_path, &mut pbuf)
  if prn != 5i64 || pbuf[0] != payload[0] || pbuf[4] != payload[4] {
    println("FAIL_READ_BYTES_PARTIAL")
    return 8i32
  }
  let miss_r = read_bytes("/tmp/phase_rt_abi_nonexistent_file_987654", &mut rbuf)
  if miss_r != -6i64 {
    println("FAIL_READ_MISS")
    return 9i32
  }
  let dir_r = read_bytes("/tmp", &mut rbuf)
  if dir_r != -6i64 {
    println("FAIL_READ_DIR")
    return 10i32
  }
  let empty_r = read_bytes("", &mut rbuf)
  if empty_r != -1i64 {
    println("FAIL_READ_EMPTY_PATH")
    return 11i32
  }
  let empty_w = write_bytes("", &payload)
  if empty_w != -1i64 {
    println("FAIL_WRITE_EMPTY_PATH")
    return 12i32
  }
  let ppm_path = "/tmp/phase_rt_abi_ppm_test_06.ppm"
  let mut rgb: [u8; 12] = [255u8, 0u8, 0u8, 0u8, 255u8, 0u8, 0u8, 0u8, 255u8, 255u8, 255u8, 0u8]
  let prc = write_ppm(ppm_path, 2usize, 2usize, &rgb)
  if prc != 0i32 {
    println("FAIL_WRITE_PPM")
    return 15i32
  }
  let ppm_sz = file_size_bytes(ppm_path)
  // Header "P6\n2 2\n255\n" (11 bytes) + 12 RGB bytes = 23 bytes
  if ppm_sz != 23i64 {
    println("FAIL_PPM_SIZE")
    return 16i32
  }
  let mut ppm_buf: [u8; 32] = [0u8; 32]
  let ppm_rn = read_bytes(ppm_path, &mut ppm_buf)
  if ppm_rn != 23i64 || ppm_buf[0] != 80u8 || ppm_buf[1] != 54u8 || ppm_buf[11] != 255u8 || ppm_buf[22] != 0u8 {
    println("FAIL_PPM_DATA")
    return 17i32
  }
  println("STD_CORE_RT_ABI_F64_FILE_TEST_PASS")
  0i32
}
