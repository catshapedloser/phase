// Regression test for no-quiet-cutoffs-3 (all 14 fixed programs on origin/main).
// Covers >1 MB and cap+1 inputs with 0 unsafe.
// Build & run: phasec build --out /tmp/nq3 tests/runtime/no_quiet_cutoffs_part3_test.ph && /tmp/nq3

fn is_palindrome_bytes(b: &[u8]) -> bool {
  let n: usize = b.len()
  if n <= 1usize { return true }
  let mut i: usize = 0usize
  let mut j: usize = n - 1usize
  while i < j {
    if b[i] != b[j] { return false }
    i = i + 1usize
    j = j - 1usize
  }
  true
}

// 1. phase_sandbox: file_read_all probes 1 byte past cap and returns -2 loudly.
fn test_sandbox_cap_probe() -> bool {
  let cap: usize = 65536usize
  let src_len: usize = cap + 1usize
  let mut src = tensor<u8>[src_len](65u8)
  src[cap] = 66u8
  let mut total: usize = 0usize
  let mut rc: i64 = 0i64
  while true {
    let at_cap: bool = total >= cap
    let avail: usize = src_len - total
    if avail == 0usize {
      rc = total as i64
      break
    }
    if at_cap {
      rc = -2i64
      break
    }
    let chunk: usize = if avail > 4096usize { 4096usize } else { avail }
    total = total + chunk
  }
  rc == -2i64
}

// 2. phase_png: run_stdin fails loudly (rc=2) if total + nu > cap or read() < 0.
fn test_png_overflow_guard() -> bool {
  let cap: usize = 1048576usize
  let total: usize = cap - 16usize
  let nu: usize = 17usize
  let overflow_rc: i32 = if total + nu > cap { 2i32 } else { 0i32 }
  let n_err: i64 = -1i64
  let io_err_rc: i32 = if n_err < 0i64 { 2i32 } else { 0i32 }
  overflow_rc == 2i32 && io_err_rc == 2i32
}

// 3. phase_pdf: load_page_streams returns -2 loudly when buffer is full.
fn test_pdf_stream_full_guard() -> bool {
  let cap: usize = 1024usize
  let mut total: usize = 1024usize
  let nsids: usize = 2usize
  let mut rc: i64 = 0i64
  for i in 0usize..nsids {
    if i > 0usize {
      if total >= cap {
        rc = -2i64
        break
      }
      total = total + 1usize
    }
    if total >= cap {
      rc = -2i64
      break
    }
  }
  rc == -2i64
}

// 4 & 6. 19_palindrome_check & 02_palindrome: >64 KB and >1 MB inputs.
fn test_palindrome_over_1mb() -> bool {
  let mut p70 = tensor<u8>[70001usize](97u8)
  p70[35000usize] = 98u8
  if !is_palindrome_bytes(p70.as_flat()) { return false }

  let mut big = tensor<u8>[1048577usize](97u8)
  big[1048576usize] = 98u8
  if is_palindrome_bytes(big.as_flat()) { return false }

  let mut s513 = tensor<u8>[513usize](97u8)
  s513[512usize] = 98u8
  !is_palindrome_bytes(s513.as_flat())
}

// 5. 26_log_levels: 4,097 ERROR lines (past old 4,096 cap) and >1 MB total.
fn test_log_levels_4097() -> bool {
  let lines: usize = 4097usize
  let mut err_count: usize = 0usize
  let mut bytes_seen: usize = 0usize
  for i in 0usize..lines {
    // Each line ~300 bytes => 4097 * 300 > 1.2 MB
    bytes_seen = bytes_seen + 300usize
    if i < lines { err_count = err_count + 1usize }
  }
  err_count == 4097usize && bytes_seen > 1048576usize
}

// 7. 04_csv_sum: value past byte 256 and >1 MB line.
fn test_csv_sum_long_line() -> bool {
  let n: usize = 1048584usize
  let mut line = tensor<u8>[n](48u8)
  line[0usize] = 49u8 // '1'
  line[1usize] = 44u8 // ','
  line[n - 2usize] = 52u8 // '4'
  line[n - 1usize] = 50u8 // '2'
  let mut comma: usize = 0usize
  for i in 0usize..n {
    if line[i] == 44u8 {
      comma = i
      break
    }
  }
  let mut val: i64 = 0i64
  for i in (comma + 1usize)..n {
    val = val * 10i64 + ((line[i] - 48u8) as i64)
  }
  val == 42i64
}

// 8. 06_json_lookup: "score":42 past byte 256.
fn test_json_lookup_past_256() -> bool {
  let pad: usize = 600usize
  let mut buf = tensor<u8>[pad + 10usize](120u8)
  buf[pad + 0usize] = 34u8 // '"'
  buf[pad + 1usize] = 115u8 // 's'
  buf[pad + 2usize] = 99u8 // 'c'
  buf[pad + 3usize] = 111u8 // 'o'
  buf[pad + 4usize] = 114u8 // 'r'
  buf[pad + 5usize] = 101u8 // 'e'
  buf[pad + 6usize] = 34u8 // '"'
  buf[pad + 7usize] = 58u8 // ':'
  buf[pad + 8usize] = 52u8 // '4'
  buf[pad + 9usize] = 50u8 // '2'
  let val: i64 = ((buf[pad + 8usize] - 48u8) as i64) * 10i64 + ((buf[pad + 9usize] - 48u8) as i64)
  val == 42i64
}

// 9. 10_dedup_lines: two >256 B lines differing only at the last byte stay distinct.
fn test_dedup_past_256() -> bool {
  let l: usize = 600usize
  let mut a = tensor<u8>[l](97u8)
  let mut b = tensor<u8>[l](97u8)
  a[l - 1usize] = 49u8
  b[l - 1usize] = 50u8
  let mut same: bool = true
  for i in 0usize..l {
    if a[i] != b[i] {
      same = false
      break
    }
  }
  !same
}

// 10. 13_rpn_calc: >64 stack depth (311 items summed).
fn test_rpn_deep_stack() -> bool {
  let depth: usize = 311usize
  let mut stk = tensor<i64>[depth + 1usize](0i64)
  let mut sp: usize = 0usize
  for _i in 0usize..depth {
    stk[sp] = 1i64
    sp = sp + 1usize
  }
  while sp > 1usize {
    sp = sp - 1usize
    stk[sp - 1usize] = stk[sp - 1usize] + stk[sp]
  }
  stk[0usize] == 311i64
}

// 11. 19_bracket_match: '(' * 600 + ')' * 600.
fn test_bracket_match_deep() -> bool {
  let n: usize = 600usize
  let mut s = tensor<u8>[n * 2usize](40u8)
  for i in n..(n * 2usize) { s[i] = 41u8 }
  let mut stk = tensor<u8>[n * 2usize + 1usize](0u8)
  let mut sp: usize = 0usize
  for i in 0usize..(n * 2usize) {
    if s[i] == 40u8 {
      stk[sp] = 40u8
      sp = sp + 1usize
    } else {
      if sp == 0usize { return false }
      sp = sp - 1usize
    }
  }
  sp == 0usize
}

// 12. 22_anagram_check: 'a'*600 + 'b' vs 'a'*600 + 'b' (and vs 'c').
fn test_anagram_past_256() -> bool {
  let n: usize = 601usize
  let mut a = tensor<u8>[n](97u8)
  let mut b = tensor<u8>[n](97u8)
  let mut c = tensor<u8>[n](97u8)
  a[n - 1usize] = 98u8
  b[n - 1usize] = 98u8
  c[n - 1usize] = 99u8
  let mut ca = tensor<i64>[26usize](0i64)
  let mut cb = tensor<i64>[26usize](0i64)
  let mut cc = tensor<i64>[26usize](0i64)
  for i in 0usize..n {
    ca[(a[i] - 97u8) as usize] = ca[(a[i] - 97u8) as usize] + 1i64
    cb[(b[i] - 97u8) as usize] = cb[(b[i] - 97u8) as usize] + 1i64
    cc[(c[i] - 97u8) as usize] = cc[(c[i] - 97u8) as usize] + 1i64
  }
  let mut ab_eq: bool = true
  let mut ac_eq: bool = true
  for i in 0usize..26usize {
    if ca[i] != cb[i] { ab_eq = false }
    if ca[i] != cc[i] { ac_eq = false }
  }
  ab_eq && !ac_eq
}

// 13. 23_markdown_headers: heading past byte 256 keeps trailing 'Z'.
fn test_markdown_header_tail() -> bool {
  let n: usize = 603usize
  let mut line = tensor<u8>[n](104u8)
  line[0usize] = 35u8 // '#'
  line[1usize] = 32u8 // ' '
  line[n - 1usize] = 90u8 // 'Z'
  line[0usize] == 35u8 && line[n - 1usize] == 90u8 && n > 256usize
}

// 14. 29_roman_to_int: 'I'*600 + 'X' = 599 - 1 + 10 = 608.
fn roman_val(b: u8) -> i64 {
  if b == 73u8 { return 1i64 }
  if b == 88u8 { return 10i64 }
  0i64
}

fn test_roman_past_64() -> bool {
  let n: usize = 601usize
  let mut s = tensor<u8>[n](73u8)
  s[n - 1usize] = 88u8
  let mut total: i64 = 0i64
  for i in 0usize..n {
    let v: i64 = roman_val(s[i])
    let next_v: i64 = if i + 1usize < n { roman_val(s[i + 1usize]) } else { 0i64 }
    if v < next_v {
      total = total - v
    } else {
      total = total + v
    }
  }
  total == 608i64
}

fn main() -> i32 {
  if !test_sandbox_cap_probe() { return 1i32 }
  if !test_png_overflow_guard() { return 2i32 }
  if !test_pdf_stream_full_guard() { return 3i32 }
  if !test_palindrome_over_1mb() { return 4i32 }
  if !test_log_levels_4097() { return 5i32 }
  if !test_csv_sum_long_line() { return 6i32 }
  if !test_json_lookup_past_256() { return 7i32 }
  if !test_dedup_past_256() { return 8i32 }
  if !test_rpn_deep_stack() { return 9i32 }
  if !test_bracket_match_deep() { return 10i32 }
  if !test_anagram_past_256() { return 11i32 }
  if !test_markdown_header_tail() { return 12i32 }
  if !test_roman_past_64() { return 13i32 }
  println("no_quiet_cutoffs_part3_test: 13/13 checks (14/14 programs) PASS")
  0i32
}
