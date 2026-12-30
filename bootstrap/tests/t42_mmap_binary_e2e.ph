// Test 42: Pure-.ph binary write_bytes + mmap_* roundtrip E2E (GGUF header layout + bounds + live handle tracking)
#test
fn test_mmap_gguf_header_roundtrip() {
  region r {
    let mut raw = alloc<u8>(32usize) in r
    // "GGUF" (0x46554747 LE = 1179993927)
    raw[0] = 71u8
    raw[1] = 71u8
    raw[2] = 85u8
    raw[3] = 70u8
    // version = 3 (u32 LE)
    raw[4] = 3u8
    raw[5] = 0u8
    raw[6] = 0u8
    raw[7] = 0u8
    // tensor_count = 42 (i64 LE)
    raw[8] = 42u8
    for i in 9usize..16usize { raw[i] = 0u8 }
    // kv_count = 17 (i64 LE)
    raw[16] = 17u8
    for i in 17usize..24usize { raw[i] = 0u8 }
    // "PHASE_S2"
    raw[24] = 80u8
    raw[25] = 72u8
    raw[26] = 65u8
    raw[27] = 83u8
    raw[28] = 69u8
    raw[29] = 95u8
    raw[30] = 83u8
    raw[31] = 50u8

    let path: str = "/tmp/phase_s2_mmap_e2e.bin"
    assert(write_bytes(path, raw) == 32i64)
    let h: i64 = mmap_open(path)
    assert(h >= 1i64)
    assert(mmap_live_handles() == 1i64)
    assert(mmap_size(h) == 32i64)
    assert(mmap_read_u32_le(h, 0i64) == 1179993927i64)
    assert(mmap_read_u32_le(h, 4i64) == 3i64)
    assert(mmap_read_i64_le(h, 8i64) == 42i64)
    assert(mmap_read_i64_le(h, 16i64) == 17i64)
    assert(mmap_read_u8(h, 24i64) == 80i64)
    assert(mmap_read_u8(h, 32i64) == -1i64)

    // Length checks must not wrap on the largest signed file offsets.
    assert(mmap_read_u32_le(h, 28i64) == 844324677i64)
    assert(mmap_read_u32_le(h, 29i64) == -1i64)
    assert(mmap_read_u32_le(h, 9223372036854775807i64) == -1i64)
    assert(mmap_read_i64_le(h, -1i64) == 0i64)
    assert(mmap_read_i64_le(h, 25i64) == 0i64)
    assert(mmap_read_i64_le(h, 9223372036854775807i64) == 0i64)

    let mut tag = alloc<u8>(8usize) in r
    assert(mmap_read_slice(h, 24i64, tag) == 8i64)
    assert(tag[0] == 80u8)
    assert(tag[7] == 50u8)
    assert(mmap_read_slice(h, 31i64, tag) == 1i64)
    assert(tag[0] == 50u8)
    assert(mmap_read_slice(h, 32i64, tag) == 0i64)
    assert(mmap_read_slice(h, 9223372036854775807i64, tag) == -1i64)

    assert(mmap_close(h) == 0i64)
    assert(mmap_close(h) == -1i64)
    assert(mmap_live_handles() == 0i64)
  }
}

pub fn main() -> i64 {
  test_mmap_gguf_header_roundtrip()
  1042
}
