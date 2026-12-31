// tests/std_core_write_elf_x64_test.ph: Tests for std/core/write_elf_x64.ph.
// Pure safe Phase: zero unsafe, zero extern "C", zero raw pointers.
// Validates static zero-import Linux x86-64 ET_EXEC ELF64 header fields, program headers,
// rodata contents, loops, recursion, i64::MIN, select, phi (scalar & str), zero-div trap,
// and fail-closed negative error codes on invalid/unsupported MIR inputs.

use std::core::write_elf_x64::{
  compile_mir_to_elf_x64,
  ELF_ERR_PARSE,
  ELF_ERR_NO_FUNCTIONS,
  ELF_ERR_NO_MAIN,
  ELF_ERR_UNSUPPORTED_OP,
  ELF_ERR_UNSUPPORTED_TYPE,
  ELF_ERR_OUT_FULL
};

fn str_to_buf(dst: &mut [u8], s: str) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n && i < dst.len {
    dst[i] = str_byte(s, i)
    i += 1usize
  }
  i
}

fn rd_u16(b: &[u8], off: usize) -> u16 {
  (b[off] as u16) | ((b[off + 1usize] as u16) << 8u16)
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
  (b[off] as u32) |
  ((b[off + 1usize] as u32) << 8u32) |
  ((b[off + 2usize] as u32) << 16u32) |
  ((b[off + 3usize] as u32) << 24u32)
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < 8usize {
    v = v | ((b[off + i] as u64) << ((i * 8usize) as u64))
    i += 1usize
  }
  v
}

fn buf_contains(hay: &[u8], hlen: usize, needle: str) -> bool {
  let nlen: usize = needle.len()
  if nlen == 0usize { return true }
  if nlen > hlen { return false }
  let mut i: usize = 0usize
  while i + nlen <= hlen {
    let mut ok: bool = true
    let mut j: usize = 0usize
    while j < nlen {
      if hay[i + j] != str_byte(needle, j) {
        ok = false
        j = nlen
      } else {
        j += 1usize
      }
    }
    if ok { return true }
    i += 1usize
  }
  false
}

fn check_elf64_header(elf: &[u8], elen: i64) -> bool {
  if elen <= 120i64 { return false }
  let sz: usize = elen as usize
  if elf[0usize] != 0x7fu8 || elf[1usize] != 0x45u8 || elf[2usize] != 0x4cu8 || elf[3usize] != 0x46u8 {
    return false
  }
  if elf[4usize] != 2u8 || elf[5usize] != 1u8 || elf[6usize] != 1u8 || elf[7usize] != 0u8 {
    return false
  }
  if rd_u16(elf, 16usize) != 2u16 { return false }        // ET_EXEC
  if rd_u16(elf, 18usize) != 62u16 { return false }       // EM_X86_64
  if rd_u32(elf, 20usize) != 1u32 { return false }        // EV_CURRENT
  if rd_u64(elf, 24usize) != 0x400078u64 { return false } // e_entry
  if rd_u64(elf, 32usize) != 64u64 { return false }       // e_phoff
  if rd_u16(elf, 52usize) != 64u16 { return false }       // e_ehsize
  if rd_u16(elf, 54usize) != 56u16 { return false }       // e_phentsize
  if rd_u16(elf, 56usize) != 1u16 { return false }        // e_phnum = 1 (single PT_LOAD)
  if rd_u32(elf, 64usize) != 1u32 { return false }        // PT_LOAD
  if rd_u32(elf, 68usize) != 5u32 { return false }        // PF_R | PF_X
  if rd_u64(elf, 72usize) != 0u64 { return false }        // p_offset = 0
  if rd_u64(elf, 80usize) != 0x400000u64 { return false } // p_vaddr
  if rd_u64(elf, 88usize) != 0x400000u64 { return false } // p_paddr
  if rd_u64(elf, 96usize) != (sz as u64) { return false } // p_filesz
  if rd_u64(elf, 104usize) != (sz as u64) { return false } // p_memsz
  if rd_u64(elf, 112usize) != 0x1000u64 { return false }  // p_align
  true
}

fn append_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n && pos + i < dst.len {
    dst[pos + i] = str_byte(s, i)
    i += 1usize
  }
  pos + i
}

fn append_usize(dst: &mut [u8], pos: usize, v: usize) -> usize {
  let mut tmp: [u8; 20] = [0u8; 20]
  let mut x: usize = v
  let mut k: usize = 0usize
  if x == 0usize {
    tmp[0usize] = 48u8
    k = 1usize
  } else {
    while x > 0usize && k < 20usize {
      tmp[k] = (48usize + (x % 10usize)) as u8
      x /= 10usize
      k += 1usize
    }
  }
  let mut p: usize = pos
  while k > 0usize && p < dst.len {
    k -= 1usize
    dst[p] = tmp[k]
    p += 1usize
  }
  p
}

fn test_pos(mir: str, expect_ro: str, label: str, out_elf: &mut [u8], out_err: &mut [u8], in_buf: &mut [u8]) -> bool {
  let n: usize = str_to_buf(in_buf, mir)
  let elen: i64 = compile_mir_to_elf_x64(&in_buf[0usize..n], out_elf, out_err)
  if elen <= 0i64 {
    eprintln("FAIL {label}: compile returned {elen}")
    return false
  }
  if !check_elf64_header(out_elf, elen) {
    eprintln("FAIL {label}: invalid ELF64 header")
    return false
  }
  if expect_ro.len() > 0usize && !buf_contains(out_elf, elen as usize, expect_ro) {
    eprintln("FAIL {label}: missing expected rodata string")
    return false
  }
  true
}

fn test_neg(mir: str, expect_rc: i64, label: str, out_elf: &mut [u8], out_err: &mut [u8], in_buf: &mut [u8]) -> bool {
  let n: usize = str_to_buf(in_buf, mir)
  let rc: i64 = compile_mir_to_elf_x64(&in_buf[0usize..n], out_elf, out_err)
  if rc != expect_rc {
    eprintln("FAIL {label}: expected {expect_rc}, got {rc}")
    return false
  }
  if out_err[0usize] == 0u8 {
    eprintln("FAIL {label}: missing error message")
    return false
  }
  true
}

fn main() -> i32 {
  let mut out_elf = tensor<u8>[262144usize](0u8)
  let mut out_err = tensor<u8>[4096usize](0u8)
  let mut in_buf = tensor<u8>[65536usize](0u8)
  let mut ok_cnt: i32 = 0i32
  let mut fail_cnt: i32 = 0i32

  // 1. 08_no_clang exact MIR shape with range annotations and @line:col notes.
  let m1: str = "mir_module \"main\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: str = const str \"built by Phase alone: {}\" @1:9\n      %1: i64 = const int 6 [6..=6] @1:33\n      %2: i64 = const int 7 [7..=7] @1:37\n      %3: i64 = binop mul %1, %2 @1:33\n      call println(%0, %3) @1:1 println\n      %4: () = const unit @1:1 println\n      %5: i32 = const int 0 [0..=0] @1:1\n      return %5\n  }\n}\n"
  if test_pos(m1, "built by Phase alone: ", "08_no_clang", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 2. slot_alloc loop summing 1..10.
  let m2: str = "mir_module \"loop\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = slot_alloc i64 @2:7 total\n      %1: i64 = const int 0\n      store %0, %1\n      %2: i64 = slot_alloc i64 @3:7 i\n      %3: i64 = const int 1\n      store %2, %3\n      goto bb1\n    bb1:\n      %4: i64 = load %2\n      %5: i64 = const int 10\n      %6: bool = binop le %4, %5\n      branch %6, bb2, bb3\n    bb2:\n      %7: i64 = load %0\n      %8: i64 = load %2\n      %9: i64 = binop add %7, %8\n      store %0, %9\n      %10: i64 = binop add %8, %3\n      store %2, %10\n      goto bb1\n    bb3:\n      %11: i64 = load %0\n      %12: i32 = cast %11\n      return %12\n  }\n}\n"
  if test_pos(m2, "phase runtime trap", "slot_loop", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 3. Recursive fib(n) with user call + branch + phi.
  let m3: str = "mir_module \"fib\" {\n  fn fib(%0: i64) -> i64\n  {\n    bb0:\n      %1: i64 = const int 2\n      %2: bool = binop lt %0, %1\n      branch %2, bb1, bb2\n    bb1:\n      return %0\n    bb2:\n      %3: i64 = const int 1\n      %4: i64 = binop sub %0, %3\n      %5: i64 = call fib(%4)\n      %6: i64 = binop sub %0, %1\n      %7: i64 = call fib(%6)\n      %8: i64 = binop add %5, %7\n      return %8\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 10\n      %1: i64 = call fib(%0)\n      %2: i32 = cast %1\n      return %2\n  }\n}\n"
  if test_pos(m3, "true", "fib_rec", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 4. i64::MIN, select, div/rem, unop, bool, char, eprintln, str phi.
  let m4: str = "mir_module \"ops\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int -9223372036854775808\n      %1: bool = const true\n      %2: char = const char 'Z'\n      %3: i64 = const int 7\n      %4: i64 = binop div %0, %3\n      %5: i64 = binop rem %0, %3\n      %6: i64 = unop neg %3\n      %7: i64 = unop bitnot %3\n      %8: bool = unop not %1\n      %9: i64 = select %1, %4, %5\n      %10: str = const str \"min={} ok={} ch={}\"\n      call eprintln(%10, %0, %8, %2)\n      %11: str = const str \"yes\"\n      %12: str = const str \"no\"\n      branch %1, bb1, bb2\n    bb1:\n      goto bb3\n    bb2:\n      goto bb3\n    bb3:\n      %13: str = phi [bb1: %11, bb2: %12]\n      call println(%13)\n      %14: i32 = const int 0\n      return %14\n  }\n}\n"
  if test_pos(m4, "min=", "ops_and_str_phi", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 5. Negative fail-closed tests.
  if test_neg("", ELF_ERR_PARSE, "neg_empty", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_neg("mir_module \"e\" {\n}\n", ELF_ERR_NO_FUNCTIONS, "neg_no_fn", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_neg("mir_module \"m\" {\n  fn foo() -> i32\n  {\n    bb0:\n      %0: i32 = const int 1\n      return %0\n  }\n}\n", ELF_ERR_NO_MAIN, "neg_no_main", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_neg("mir_module \"x\" {\n  extern fn puts(str) -> i32\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 0\n      return %0\n  }\n}\n", ELF_ERR_UNSUPPORTED_OP, "neg_extern", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_pos("mir_module \"s\" {\n  struct P {\n    x: i64\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 42\n      %1: struct P = make_agg struct P(%0)\n      %2: i64 = field_get %1, \"x\"\n      %3: str = const str \"{}\"\n      call println(%3, %2)\n      %4: i32 = const int 0\n      return %4\n  }\n}\n", "phase runtime trap", "pos_struct", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_pos("mir_module \"f\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: f64 = const float 1.5\n      %1: f64 = const float 2.0\n      %2: f64 = binop mul %0, %1\n      %3: str = const str \"{}\"\n      call println(%3, %2)\n      %4: i32 = const int 0\n      return %4\n  }\n}\n", "NaN", "pos_f64", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_pos("mir_module \"ta\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 10\n      %1: i64 = const int 20\n      %2: [i64; 2] = make_agg array(%0, %1)\n      %3: i64 = const int 1\n      %4: i64 = index_get %2, %3 checked\n      %5: (i64, i64) = make_agg tuple(%0, %4)\n      %6: i64 = field_get %5, \"1\"\n      %7: str = const str \"{}\"\n      call println(%7, %6)\n      %8: i32 = const int 0\n      return %8\n  }\n}\n", "phase runtime trap", "pos_tuple_array_index", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_pos("mir_module \"p7\" {\n  fn f(%0: i64, %1: i64, %2: i64, %3: i64, %4: i64, %5: i64, %6: i64) -> i64\n  {\n    bb0:\n      return %6\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 1\n      %1: i64 = const int 2\n      %2: i64 = const int 3\n      %3: i64 = const int 4\n      %4: i64 = const int 5\n      %5: i64 = const int 6\n      %6: i64 = const int 7\n      %7: i64 = call f(%0, %1, %2, %3, %4, %5, %6)\n      %8: i32 = cast %7\n      return %8\n  }\n}\n", "phase runtime trap", "pos_7params", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_neg("mir_module \"p17\" {\n  fn f(%0: i64, %1: i64, %2: i64, %3: i64, %4: i64, %5: i64, %6: i64, %7: i64, %8: i64, %9: i64, %10: i64, %11: i64, %12: i64, %13: i64, %14: i64, %15: i64, %16: i64) -> i64\n  {\n    bb0:\n      return %0\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 0\n      return %0\n  }\n}\n", ELF_ERR_UNSUPPORTED_OP, "neg_17params", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_neg("mir_module \"u\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 0\n      %1: i64 = index_get %0, %0\n      %2: i32 = const int 0\n      return %2\n  }\n}\n", ELF_ERR_UNSUPPORTED_TYPE, "neg_index_get_non_array", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_neg("mir_module \"sp\" {\n  fn f(%0: str) -> i32\n  {\n    bb0:\n      %1: i32 = const int 0\n      return %1\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 0\n      return %0\n  }\n}\n", ELF_ERR_UNSUPPORTED_TYPE, "neg_str_param", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_neg("mir_module \"ss\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: bool = const true\n      %1: str = const str \"a\"\n      %2: str = const str \"b\"\n      %3: str = select %0, %1, %2\n      %4: i32 = const int 0\n      return %4\n  }\n}\n", ELF_ERR_UNSUPPORTED_TYPE, "neg_str_select", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }
  if test_pos("mir_module \"md\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 43\n      %1: i64 = const int 6\n      %2: i64 = binop mod %0, %1\n      %3: i32 = cast %2\n      return %3\n  }\n}\n", "phase runtime trap", "binop_mod_alias", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 6. Regression test: fn returning str (fat pointer rax/rdx ABI, landed in be023276d).
  let m_str_ret: str = "mir_module \"str_ret\" {\n  fn pick(%0: i64) -> str\n  {\n    bb0:\n      %1: i64 = const int 0\n      %2: bool = binop lt %0, %1\n      branch %2, bb1, bb2\n    bb1:\n      %3: str = const str \"neg\"\n      return %3\n    bb2:\n      %4: str = const str \"pos\"\n      return %4\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int -1\n      %1: str = call pick(%0)\n      call println(%1)\n      %2: i32 = const int 0\n      return %2\n  }\n}\n"
  if test_pos(m_str_ret, "neg", "str_return_abi", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 7. Regression test: signed i64::MIN / -1 and % -1 guard against SIGFPE (landed in be023276d).
  let m_min_div: str = "mir_module \"min_div\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int -9223372036854775808\n      %1: i64 = const int -1\n      %2: i64 = binop div %0, %1\n      %3: i64 = binop rem %0, %1\n      %4: str = const str \"q={} r={}\"\n      call println(%4, %2, %3)\n      %5: i32 = const int 0\n      return %5\n  }\n}\n"
  let n_md: usize = str_to_buf(in_buf.as_flat_mut(), m_min_div)
  let e_md: i64 = compile_mir_to_elf_x64(&in_buf[0usize..n_md], out_elf.as_flat_mut(), out_err.as_flat_mut())
  let mut has_cmp_neg1: bool = false
  if e_md > 120i64 {
    let esz: usize = e_md as usize
    let mut k: usize = 0usize
    while k + 4usize <= esz {
      if out_elf[k] == 0x48u8 && out_elf[k + 1usize] == 0x83u8 && out_elf[k + 2usize] == 0xf9u8 && out_elf[k + 3usize] == 0xffu8 {
        has_cmp_neg1 = true
        k = esz
      } else {
        k += 1usize
      }
    }
  }
  if check_elf64_header(out_elf.as_flat(), e_md) && has_cmp_neg1 {
    ok_cnt += 1i32
  } else {
    eprintln("FAIL min_div_neg1_guard: len={e_md} has_guard={has_cmp_neg1}")
    fail_cnt += 1i32
  }

  // 8. Regression test: mutable array SK_INDEX_SET + SK_STORE/SK_LOAD aggregate propagation (landed in 3db1453cb).
  let m_idx_set: str = "mir_module \"idx_set\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 10\n      %1: i64 = const int 20\n      %2: i64 = const int 30\n      %3: [i64; 3] = make_agg array(%0, %1, %2)\n      %4: *mut [i64; 3] = slot_alloc [i64; 3] a\n      store %4, %3\n      %5: i64 = const int 1\n      %6: i64 = const int 99\n      index_set %4, %5, %6 checked\n      %7: [i64; 3] = load %4\n      %8: i64 = index_get %7, %5 checked\n      %9: i32 = cast %8\n      return %9\n  }\n}\n"
  if test_pos(m_idx_set, "phase runtime trap", "array_index_set", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 9. Regression test: region_alloc (sys_mmap), AGG_SLICE index_set, slice_view, and field_get "len" (landed in f370c2e5e).
  let m_slice_reg: str = "mir_module \"slice_reg\" {\n  fn sum_sl(let %0 \"s\": &[i64]) -> i64\n  {\n    bb0:\n      %1: u64 = field_get %0, \"len\"\n      %2: u64 = const uint 0\n      %3: i64 = index_get %0, %2 checked\n      %4: i64 = cast %1 to i64\n      %5: i64 = binop add %3, %4\n      return %5\n  }\n  fn main() -> i32\n  {\n    bb0:\n      region_enter r1\n      %0: u64 = const uint 4\n      %1: &mut [i64] = region_alloc r1 i64, %0\n      %2: i64 = const int 42\n      index_set %1, %0, %2 checked\n      %3: &[i64] = slice_view %1 imm\n      %4: i64 = call sum_sl(%3)\n      region_exit r1\n      %5: i32 = cast %4 to i32\n      return %5\n  }\n}\n"
  if test_pos(m_slice_reg, "phase runtime trap", "region_alloc_slice_view", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 10. Regression test: par_for sequential loop lowering over region_alloc slice (landed in f370c2e5e).
  let m_par_for: str = "mir_module \"par_for_t\" {\n  fn fill_one(let %0 \"i\": u64, let %1 \"out\": &mut [i64]) -> ()\n  {\n    bb0:\n      %2: i64 = cast %0 to i64\n      index_set %1, %0, %2 checked\n      return\n  }\n  fn main() -> i32\n  {\n    bb0:\n      region_enter r1\n      %0: u64 = const uint 8\n      %1: &mut [i64] = region_alloc r1 i64, %0\n      %2: u64 = const uint 0\n      par_for %2..%0 fill_one(%1)\n      %3: i64 = index_get %1, %2 checked\n      region_exit r1\n      %4: i32 = cast %3 to i32\n      return %4\n  }\n}\n"
  if test_pos(m_par_for, "phase runtime trap", "par_for_region_slice", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 11. Regression test: slice-returning fn stored in slot_alloc, loaded, and indexed (landed in b51cdde81).
  let m_slice_ret: str = "mir_module \"slice_ret\" {\n  fn identity_slice(inout %0 \"s\": &mut [i64]) -> &mut [i64]\n  {\n    bb0:\n      return %0\n  }\n  fn main() -> i32\n  {\n    bb0:\n      region_enter r1\n      %0: u64 = const uint 4\n      %1: &mut [i64] = region_alloc r1 i64, %0\n      %2: *mut &mut [i64] = slot_alloc &mut [i64] a\n      store %2, %1\n      %3: i64 = const int 17\n      %4: &mut [i64] = load %2\n      %5: u64 = const uint 0\n      index_set %4, %5, %3 checked\n      %6: &mut [i64] = load %2\n      %7: &mut [i64] = call identity_slice(%6)\n      %8: *mut &mut [i64] = slot_alloc &mut [i64] b\n      store %8, %7\n      %9: &mut [i64] = load %8\n      %10: u64 = const uint 0\n      %11: i64 = index_get %9, %10 checked\n      %12: &mut [i64] = load %8\n      %13: u64 = field_get %12, \"len\"\n      %14: i64 = cast %13 to i64\n      %15: i64 = binop add %11, %14\n      call println(%15)\n      region_exit r1\n      %16: i32 = const int 0\n      return %16\n  }\n}\n"
  if test_pos(m_slice_ret, "phase runtime trap", "slice_ret_identity", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // write_bytes (RT_WRITE_FILE_SLICE8 sys_openat O_WRONLY|O_CREAT|O_TRUNC + sys_write + sys_close).
  let m_wb: str = "mir_module \"main\" {\n  fn main() -> i64\n  {\n    bb0:\n      region_enter r1 \"r\" @1:1\n      %0: u64 = const uint 4 [4..=4] @2:1\n      %1: &mut [u8] = region_alloc r1 u8, %0 @2:1\n      %2: str = const str \"/tmp/phase_55_rt.bin\" @3:1\n      %3: i64 = call write_bytes(%2, %1) @4:1 write_bytes\n      region_exit r1 @5:1\n      return %3\n  }\n}\n"
  let n_wb: usize = str_to_buf(in_buf.as_flat_mut(), m_wb)
  let e_wb: i64 = compile_mir_to_elf_x64(&in_buf[0usize..n_wb], out_elf.as_flat_mut(), out_err.as_flat_mut())
  let mut has_w_flags: bool = false
  let mut has_w_sys: bool = false
  if e_wb > 0i64 {
    let mut k: usize = 0usize
    while k + 5usize < (e_wb as usize) {
      if out_elf[k] == 0xbau8 && out_elf[k + 1usize] == 0x41u8 && out_elf[k + 2usize] == 0x02u8 && out_elf[k + 3usize] == 0x00u8 && out_elf[k + 4usize] == 0x00u8 {
        has_w_flags = true
      }
      if out_elf[k] == 0xb8u8 && out_elf[k + 1usize] == 0x01u8 && out_elf[k + 2usize] == 0x00u8 && out_elf[k + 3usize] == 0x00u8 && out_elf[k + 4usize] == 0x00u8 {
        has_w_sys = true
      }
      k += 1usize
    }
  }
  if check_elf64_header(out_elf.as_flat(), e_wb) && has_w_flags && has_w_sys && buf_contains(out_elf.as_flat(), e_wb as usize, "/tmp/phase_55_rt.bin") {
    ok_cnt += 1i32
  } else {
    eprintln("FAIL write_bytes: len={e_wb} flags={has_w_flags} write={has_w_sys}")
    fail_cnt += 1i32
  }
  // 11. Regression test: Metal/SME2 cap queries (0), now_ns (Linux syscall 228), and honest Metal-unavailable (-1).
  let m_caps: str = "mir_module \"caps_t\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = call tensor_metal_available()\n      %1: i64 = call tensor_sme2_available()\n      %2: i64 = call now_ns()\n      %3: i64 = call tensor_vec_add_metal_f32()\n      %4: i64 = binop add %0, %1\n      %5: i64 = binop add %4, %2\n      %6: i64 = binop add %5, %3\n      %7: i32 = cast %6 to i32\n      return %7\n  }\n}\n"
  if test_pos(m_caps, "phase runtime trap", "caps_now_ns_metal_unavail", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 12. Regression test: zero-dep x64 SSE2 sqrt, IEEE-754 fabs, and x87 sin/cos/exp/tanh emission.
  let m_math: str = "mir_module \"math_t\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: f64 = const float 1.5\n      %1: f64 = call sqrt(%0)\n      %2: f64 = call fabs(%1)\n      %3: f64 = call sin(%2)\n      %4: f64 = call cos(%3)\n      %5: f64 = call exp(%4)\n      %6: f64 = call tanh(%5)\n      %7: i32 = cast %6 to i32\n      return %7\n  }\n}\n"
  if test_pos(m_math, "phase runtime trap", "x64_math_sqrt_fabs_sin_cos_exp_tanh", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // 12. Regression test: >4096 steps and >512 locals per fn (elf64-table-cap-matmul).
  let mut big_mir = tensor<u8>[262144usize](0u8)
  let mut bp: usize = 0usize
  bp = append_str(big_mir.as_flat_mut(), bp, "mir_module \"big_cap\" {\n")
  let mut fi: usize = 0usize
  while fi < 8usize {
    bp = append_str(big_mir.as_flat_mut(), bp, "  fn h")
    bp = append_usize(big_mir.as_flat_mut(), bp, fi)
    bp = append_str(big_mir.as_flat_mut(), bp, "() -> i64\n  {\n    bb0:\n      %0: i64 = const int 1\n")
    let mut vi: usize = 1usize
    while vi < 580usize {
      bp = append_str(big_mir.as_flat_mut(), bp, "      %")
      bp = append_usize(big_mir.as_flat_mut(), bp, vi)
      bp = append_str(big_mir.as_flat_mut(), bp, ": i64 = binop add %")
      bp = append_usize(big_mir.as_flat_mut(), bp, vi - 1usize)
      bp = append_str(big_mir.as_flat_mut(), bp, ", %0\n")
      vi += 1usize
    }
    bp = append_str(big_mir.as_flat_mut(), bp, "      return %579\n  }\n")
    fi += 1usize
  }
  bp = append_str(big_mir.as_flat_mut(), bp, "  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = call h0()\n      %1: i32 = cast %0 to i32\n      return %1\n  }\n}\n")
  let mut big_elf = tensor<u8>[524288usize](0u8)
  let e_big: i64 = compile_mir_to_elf_x64(&big_mir[0usize..bp], big_elf.as_flat_mut(), out_err.as_flat_mut())
  if check_elf64_header(big_elf.as_flat(), e_big) {
    ok_cnt += 1i32
  } else {
    eprintln("FAIL big_table_capacity: len={e_big}")
    fail_cnt += 1i32
  }

  // Float <-> int casts must emit SSE2 cvttsd2si / cvtsi2sd (not copy raw bits).
  let m_cast: str = "mir_module \"m\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: f64 = const float 42.75\n      %1: i64 = cast %0\n      %2: f64 = cast %1\n      %3: i32 = cast %2\n      return %3\n  }\n}\n"
  let n_cast: usize = str_to_buf(in_buf.as_flat_mut(), m_cast)
  let e_cast: i64 = compile_mir_to_elf_x64(&in_buf[0usize..n_cast], out_elf.as_flat_mut(), out_err.as_flat_mut())
  let mut saw_cvtt: bool = false
  let mut saw_cvti: bool = false
  if check_elf64_header(out_elf.as_flat(), e_cast) && e_cast >= 6i64 {
    let mut bi: usize = 0usize
    while bi + 5usize <= (e_cast as usize) {
      if out_elf[bi] == 0xf2u8 && out_elf[bi + 1usize] == 0x48u8 && out_elf[bi + 2usize] == 0x0fu8 && out_elf[bi + 3usize] == 0x2cu8 && out_elf[bi + 4usize] == 0xc0u8 { saw_cvtt = true }
      if out_elf[bi] == 0xf2u8 && out_elf[bi + 1usize] == 0x48u8 && out_elf[bi + 2usize] == 0x0fu8 && out_elf[bi + 3usize] == 0x2au8 && out_elf[bi + 4usize] == 0xc0u8 { saw_cvti = true }
      bi += 1usize
    }
  }
  if saw_cvtt && saw_cvti { ok_cnt += 1i32 } else { eprintln("FAIL float_int_cast: len={e_cast} cvtt={saw_cvtt} cvti={saw_cvti}"); fail_cnt += 1i32 }

  // fabs + tensor_fp8_e4m3_quant_f32 + tensor_fp8_e4m3_dequant_f32 emit valid ELF64.
  let m_fp8: str = "mir_module \"fp8\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: f32 = const float -3.5\n      %1: f32 = call fabs(%0)\n      %2: [f32; 1] = make_agg array(%1)\n      %3: u8 = const uint 0\n      %4: [u8; 1] = make_agg array(%3)\n      %5: u64 = const uint 0\n      %6: u64 = const uint 1\n      %7: &[f32] = intrinsic \"subslice\"(%2, %5, %6)\n      %8: &mut [u8] = intrinsic \"subslice_mut\"(%4, %5, %6)\n      %9: f32 = const float 1.0\n      %10: i32 = call tensor_fp8_e4m3_quant_f32(%7, %8, %6, %9)\n      %11: &[u8] = intrinsic \"subslice\"(%4, %5, %6)\n      %12: &mut [f32] = intrinsic \"subslice_mut\"(%2, %5, %6)\n      %13: i32 = call tensor_fp8_e4m3_dequant_f32(%11, %12, %6, %9)\n      return %13\n  }\n}\n"
  let n_fp8: usize = str_to_buf(in_buf.as_flat_mut(), m_fp8)
  let e_fp8: i64 = compile_mir_to_elf_x64(&in_buf[0usize..n_fp8], out_elf.as_flat_mut(), out_err.as_flat_mut())
  if check_elf64_header(out_elf.as_flat(), e_fp8) {
    ok_cnt += 1i32
  } else {
    eprintln("FAIL fp8_e4m3_and_fabs: len={e_fp8}")
    fail_cnt += 1i32
  }

  // mmap_live_handles + mmap_open + mmap_close: 2 PT_LOAD segments (RX code + RW zero-file .bss page, W^X intact).
  let m_live: str = "mir_module \"mmap_live\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = call mmap_live_handles()\n      %1: str = const str \"/tmp/phase_live.bin\"\n      %2: i64 = call mmap_open(%1)\n      %3: i64 = call mmap_close(%2)\n      %4: i64 = binop add %0, %3\n      %5: i32 = cast %4 to i32\n      return %5\n  }\n}\n"
  let n_live: usize = str_to_buf(in_buf.as_flat_mut(), m_live)
  let e_live: i64 = compile_mir_to_elf_x64(&in_buf[0usize..n_live], out_elf.as_flat_mut(), out_err.as_flat_mut())
  if e_live > 176i64 &&
     rd_u16(out_elf.as_flat(), 56usize) == 2u16 &&
     rd_u64(out_elf.as_flat(), 24usize) == 0x4000b0u64 &&
     rd_u32(out_elf.as_flat(), 64usize) == 1u32 &&
     rd_u32(out_elf.as_flat(), 68usize) == 5u32 &&
     rd_u32(out_elf.as_flat(), 120usize) == 1u32 &&
     rd_u32(out_elf.as_flat(), 124usize) == 6u32 &&
     rd_u64(out_elf.as_flat(), 152usize) == 0u64 &&
     rd_u64(out_elf.as_flat(), 160usize) == 0x1000u64 {
    ok_cnt += 1i32
  } else {
    eprintln("FAIL mmap_live_handles_wx_bss: len={e_live}")
    fail_cnt += 1i32
  }

  // mmap_read_u8, mmap_read_u32_le, mmap_read_i64_le (RT_MMAP_READ_SCALAR: stateless lseek + stack read).
  let m_mmap_sc: str = "mir_module \"mmap_sc\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 3\n      %1: i64 = const int 0\n      %2: i64 = call mmap_read_u8(%0, %1)\n      %3: i64 = call mmap_read_u32_le(%0, %1)\n      %4: i64 = call mmap_read_i64_le(%0, %1)\n      %5: i64 = binop add %2, %3\n      %6: i64 = binop add %5, %4\n      %7: i32 = cast %6 to i32\n      return %7\n  }\n}\n"
  if test_pos(m_mmap_sc, "phase runtime trap", "mmap_read_scalar", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // read_stdin_line + stdout_flush + stderr_flush (unbuffered syscalls + CRLF-stripping RT_READ_STDIN_LINE).
  let m_stdio: str = "mir_module \"stdio_t\" {\n  fn main() -> i32\n  {\n    bb0:\n      region_enter r1\n      %0: u64 = const uint 8\n      %1: &mut [u8] = region_alloc r1 u8, %0\n      %2: i64 = call read_stdin_line(%1)\n      call stdout_flush()\n      call stderr_flush()\n      region_exit r1\n      %3: i32 = cast %2 to i32\n      return %3\n  }\n}\n"
  if test_pos(m_stdio, "phase runtime trap", "cli_stdio_line_flush", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // mmap_read_f32 (RT_MMAP_READ_F32: 512B chunked SSE2 cvtss2sd loader with fd<=0/off<0/EOF guards).
  let m_mf32: str = "mir_module \"mf32_t\" {\n  fn main() -> i32\n  {\n    bb0:\n      region_enter r1\n      %0: i64 = const int 3\n      %1: i64 = const int 0\n      %2: u64 = const uint 4\n      %3: &mut [f32] = region_alloc r1 f32, %2\n      %4: i64 = call mmap_read_f32(%0, %1, %3)\n      region_exit r1\n      %5: i32 = cast %4 to i32\n      return %5\n  }\n}\n"
  if test_pos(m_mf32, "phase runtime trap", "mmap_read_f32", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // tensor_matmul_f32 (RT_TENSOR_MATMUL_F32: 8B-strided SSE2 f64->f32 GEMM with guards).
  let m_mm: str = "mir_module \"mm_t\" {\n  fn main() -> i32\n  {\n    bb0:\n      region_enter r1\n      %0: u64 = const uint 4\n      %1: &mut [f32] = region_alloc r1 f32, %0\n      %2: &mut [f32] = region_alloc r1 f32, %0\n      %3: &mut [f32] = region_alloc r1 f32, %0\n      %4: u64 = const uint 2\n      %5: i32 = call tensor_matmul_f32(%1, %2, %3, %4, %4, %4)\n      region_exit r1\n      return %5\n  }\n}\n"
  if test_pos(m_mm, "phase runtime trap", "tensor_matmul_f32", out_elf.as_flat_mut(), out_err.as_flat_mut(), in_buf.as_flat_mut()) { ok_cnt += 1i32 } else { fail_cnt += 1i32 }

  // Tiny output buffer -> ELF_ERR_OUT_FULL.
  let n_small: usize = str_to_buf(in_buf.as_flat_mut(), m1)
  let rc_small: i64 = compile_mir_to_elf_x64(&in_buf[0usize..n_small], &mut out_elf[0usize..64usize], out_err.as_flat_mut())
  if rc_small == ELF_ERR_OUT_FULL && out_err[0usize] != 0u8 { ok_cnt += 1i32 } else { eprintln("FAIL neg_small_buf: got {rc_small}"); fail_cnt += 1i32 }

  println("std_core_write_elf_x64_test: {ok_cnt} passed, {fail_cnt} failed")
  if fail_cnt > 0i32 { return 1i32 }
  0i32
}
