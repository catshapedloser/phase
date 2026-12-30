// tests/std_core_write_arm64_runtime_test.ph
// Pure safe Phase unit test for std/core/write_arm64_runtime.ph (0 unsafe, 0 extern "C", 0 raw ptrs).

use std::core::write_arm64_runtime::{
  a64_rt_emit_trap,
  a64_rt_emit_assert_true,
  a64_rt_emit_checked_malloc,
  a64_rt_emit_safe_free_slot,
  a64_rt_emit_memset_elem,
  a64_rt_emit_memcpy_bytes,
  a64_rt_emit_subslice,
  a64_rt_emit_write_reg,
  a64_rt_emit_read_stdin,
  a64_rt_emit_format_u64,
  a64_rt_emit_format_i64,
  a64_rt_emit_format_f64_6dec,
  a64_rt_emit_format_f64_trim,
  a64_rt_emit_cli_arg_bytes,
  a64_rt_emit_open_darwin,
  a64_rt_emit_close_fd,
  a64_rt_emit_lseek_fd,
  a64_rt_emit_mmap_open_ro,
  a64_rt_emit_mmap_read_slice,
  a64_rt_emit_bytes_eq
};

fn main() -> i32 {
  region r {
    let mut code = alloc<u8>(4096usize) in r
    let mut pos: usize = 0usize
    pos = a64_rt_emit_trap(code, pos)
    pos = a64_rt_emit_assert_true(code, pos, 0u32)
    pos = a64_rt_emit_checked_malloc(code, pos, 2u32, 8u32, 40usize, 76usize)
    pos = a64_rt_emit_checked_malloc(code, pos, 2u32, 1u32, 40usize, 76usize)
    pos = a64_rt_emit_safe_free_slot(code, pos, 16u32, 52usize, 76usize)
    pos = a64_rt_emit_memset_elem(code, pos, 0u32, 1u32, 1u32, 2u32)
    pos = a64_rt_emit_memset_elem(code, pos, 0u32, 1u32, 8u32, 2u32)
    pos = a64_rt_emit_memcpy_bytes(code, pos, 0u32, 1u32, 2u32)
    pos = a64_rt_emit_subslice(code, pos, 0u32, 1u32, 2u32, 3u32, 4u32, 4u32, 5u32)
    pos = a64_rt_emit_write_reg(code, pos, 1u64, 0u32, 1u32, 16usize, 76usize)
    pos = a64_rt_emit_read_stdin(code, pos, 0u32, 1u32, 64usize, 76usize)
    pos = a64_rt_emit_format_u64(code, pos, 0u32, 2u32)
    pos = a64_rt_emit_format_i64(code, pos, 0u32, 2u32)
    pos = a64_rt_emit_format_f64_6dec(code, pos, 0u32, 2u32)
    pos = a64_rt_emit_format_f64_trim(code, pos, 0u32, 2u32)
    pos = a64_rt_emit_cli_arg_bytes(code, pos, 0u32, 1u32, 2u32)
    pos = a64_rt_emit_open_darwin(code, pos, 4u32, 5u32, 6u32, 84usize, 120usize)
    pos = a64_rt_emit_close_fd(code, pos, 4u32, 96usize, 120usize)
    pos = a64_rt_emit_lseek_fd(code, pos, 4u32, 5u32, 6u32, 108usize, 120usize)
    pos = a64_rt_emit_mmap_open_ro(code, pos, 4u32, 5u32, 84usize, 120usize)
    pos = a64_rt_emit_mmap_read_slice(code, pos, 4u32, 5u32, 6u32, 7u32, 108usize, 72usize, 120usize)
    pos = a64_rt_emit_bytes_eq(code, pos, 0u32, 1u32, 2u32, 3u32)

    if pos == 0usize || (pos & 3usize) != 0usize {
      eprintln("bad emitted byte length {pos}")
      return 1i32
    }
    println("STD_CORE_WRITE_ARM64_RUNTIME_TEST_PASS insns_bytes={pos}")
    0i32
  }
}
