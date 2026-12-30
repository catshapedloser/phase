// Tests for safe generational read-only mmap handle pool in std/fs.ph (std/core/mmap_rt.ph).
use std::fs::{
  creat_file,
  write_fd,
  close_fd,
  unlink_path,
  mmap_ro_pool_new,
  mmap_ro_pool_free,
  mmap_ro_open,
  mmap_ro_close,
  mmap_ro_len,
  mmap_ro_u8,
  mmap_ro_u32_le,
  mmap_ro_u32_be,
  mmap_ro_u64_le,
  mmap_ro_u64_be,
  mmap_ro_copy,
  mmap_ro_eq20
};

fn fail(msg: str) -> i32 {
  eprintln("{msg}")
  1i32
}

fn fill_path(buf: &mut [u8], s: str) -> usize {
  let mut n: usize = 0usize
  while n < s.len() && n < buf.len() {
    buf[n] = str_byte(s, n)
    n = n + 1usize
  }
  n
}

fn main() -> i32 {
  let mut checks: i64 = 0i64
  let mut pbuf = tensor<u8>[64usize](0u8)
  let plen: usize = fill_path(pbuf.as_flat_mut(), "/tmp/phase_std_mmap_test.bin")
  let mut ebuf = tensor<u8>[64usize](0u8)
  let elen: usize = fill_path(ebuf.as_flat_mut(), "/tmp/phase_std_mmap_empty.bin")
  let mut mbuf = tensor<u8>[64usize](0u8)
  let mlen: usize = fill_path(mbuf.as_flat_mut(), "/tmp/phase_std_mmap_missing_xyz.bin")

  // Invalid pool rejected
  if mmap_ro_open(0i64, &pbuf[0usize..plen]) != 0i64 { return fail("invalid pool open") }
  if mmap_ro_close(0i64, 1i64) != -1i32 { return fail("invalid pool close") }
  if mmap_ro_pool_free(0i64) != -1i32 { return fail("invalid pool free") }
  checks = checks + 3i64

  let pool: i64 = mmap_ro_pool_new()
  if pool <= 0i64 { return fail("pool_new failed") }
  checks = checks + 1i64

  // Write 28-byte fixture: 0x01020304 LE, 0x05060708 BE, 20-byte pattern
  let mut data = tensor<u8>[28usize](0u8)
  data[0usize] = 4u8; data[1usize] = 3u8; data[2usize] = 2u8; data[3usize] = 1u8
  data[4usize] = 5u8; data[5usize] = 6u8; data[6usize] = 7u8; data[7usize] = 8u8
  for i in 0usize..20usize {
    data[8usize + i] = (16usize + i) as u8
  }
  let fd: i32 = creat_file(&pbuf[0usize..plen], 420i32)
  if fd < 0i32 { let _ = mmap_ro_pool_free(pool); return fail("creat fixture failed") }
  if write_fd(fd, data.as_flat()) != 28i64 { let _ = close_fd(fd); let _ = mmap_ro_pool_free(pool); return fail("write fixture failed") }
  let _c = close_fd(fd)

  // Empty file rejected
  let efd: i32 = creat_file(&ebuf[0usize..elen], 420i32)
  if efd >= 0i32 { let _ec = close_fd(efd) }
  if mmap_ro_open(pool, &ebuf[0usize..elen]) != 0i64 { let _ = unlink_path(&ebuf[0usize..elen]); let _ = unlink_path(&pbuf[0usize..plen]); let _ = mmap_ro_pool_free(pool); return fail("empty file should fail") }
  let _ue = unlink_path(&ebuf[0usize..elen])
  checks = checks + 1i64

  // Missing file rejected
  if mmap_ro_open(pool, &mbuf[0usize..mlen]) != 0i64 { let _ = unlink_path(&pbuf[0usize..plen]); let _ = mmap_ro_pool_free(pool); return fail("missing file should fail") }
  checks = checks + 1i64

  // Map fixture and check all accessors + bounds checks
  let h1: i64 = mmap_ro_open(pool, &pbuf[0usize..plen])
  if h1 <= 0i64 { let _ = unlink_path(&pbuf[0usize..plen]); let _ = mmap_ro_pool_free(pool); return fail("open fixture failed") }
  if mmap_ro_len(pool, h1) != 28usize { let _ = mmap_ro_pool_free(pool); return fail("len mismatch") }
  if mmap_ro_u8(pool, h1, 0usize) != 4u8 { let _ = mmap_ro_pool_free(pool); return fail("u8(0)") }
  if mmap_ro_u8(pool, h1, 28usize) != 0u8 { let _ = mmap_ro_pool_free(pool); return fail("u8 OOB") }
  if mmap_ro_u32_le(pool, h1, 0usize) != 0x01020304u32 { let _ = mmap_ro_pool_free(pool); return fail("u32_le") }
  if mmap_ro_u32_be(pool, h1, 4usize) != 0x05060708u32 { let _ = mmap_ro_pool_free(pool); return fail("u32_be") }
  if mmap_ro_u32_le(pool, h1, 25usize) != 0u32 { let _ = mmap_ro_pool_free(pool); return fail("u32_le OOB") }
  if mmap_ro_u64_le(pool, h1, 0usize) != 0x0807060501020304u64 { let _ = mmap_ro_pool_free(pool); return fail("u64_le") }
  if mmap_ro_u64_be(pool, h1, 0usize) != 0x0403020105060708u64 { let _ = mmap_ro_pool_free(pool); return fail("u64_be") }
  if mmap_ro_u64_le(pool, h1, 21usize) != 0u64 { let _ = mmap_ro_pool_free(pool); return fail("u64_le OOB") }
  checks = checks + 9i64

  let mut out = tensor<u8>[20usize](0u8)
  if mmap_ro_copy(pool, h1, 8usize, out.as_flat_mut(), 0usize, 20usize) != 0i32 { let _ = mmap_ro_pool_free(pool); return fail("copy ok failed") }
  if !mmap_ro_eq20(pool, h1, 8usize, out.as_flat(), 0usize) { let _ = mmap_ro_pool_free(pool); return fail("eq20 true failed") }
  out[19usize] = 0u8
  if mmap_ro_eq20(pool, h1, 8usize, out.as_flat(), 0usize) { let _ = mmap_ro_pool_free(pool); return fail("eq20 false failed") }
  if mmap_ro_copy(pool, h1, 10usize, out.as_flat_mut(), 0usize, 20usize) != -1i32 { let _ = mmap_ro_pool_free(pool); return fail("copy src OOB") }
  if mmap_ro_copy(pool, h1, 0usize, out.as_flat_mut(), 1usize, 20usize) != -1i32 { let _ = mmap_ro_pool_free(pool); return fail("copy dst OOB") }
  checks = checks + 5i64

  // Double-close, post-close reads, and ABA generation rejection
  if mmap_ro_close(pool, h1) != 0i32 { let _ = mmap_ro_pool_free(pool); return fail("close h1 failed") }
  if mmap_ro_close(pool, h1) != -1i32 { let _ = mmap_ro_pool_free(pool); return fail("double-close must fail") }
  if mmap_ro_len(pool, h1) != 0usize { let _ = mmap_ro_pool_free(pool); return fail("post-close len must be 0") }
  if mmap_ro_u8(pool, h1, 0usize) != 0u8 { let _ = mmap_ro_pool_free(pool); return fail("post-close u8 must be 0") }
  if mmap_ro_copy(pool, h1, 0usize, out.as_flat_mut(), 0usize, 4usize) != -1i32 { let _ = mmap_ro_pool_free(pool); return fail("post-close copy must fail") }
  let h2: i64 = mmap_ro_open(pool, &pbuf[0usize..plen])
  if h2 <= 0i64 || h2 == h1 { let _ = mmap_ro_pool_free(pool); return fail("ABA handle must differ") }
  if mmap_ro_len(pool, h1) != 0usize { let _ = mmap_ro_pool_free(pool); return fail("stale h1 must stay rejected after slot reuse") }
  if mmap_ro_len(pool, h2) != 28usize { let _ = mmap_ro_pool_free(pool); return fail("h2 len failed") }
  checks = checks + 8i64

  if mmap_ro_pool_free(pool) != 0i32 { let _ = unlink_path(&pbuf[0usize..plen]); return fail("pool_free failed") }
  let _up = unlink_path(&pbuf[0usize..plen])
  checks = checks + 1i64
  println("STD_MMAP_TEST_PASS checks={checks}")
  0i32
}
