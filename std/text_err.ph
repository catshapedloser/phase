// std/text_err.ph: Human-readable text parse diagnostics for JSON, numbers, CSV,
// dates, URLs, and regex patterns (pure safe Phase, zero external deps).
// Never stops the program, never makes up a value.
// Returns 1-based line & col, plain reason (what), expected, and fix hint.
use std::text::parse_hex4;

pub struct ParseErr {
  pub ok: bool,
  pub line: usize,
  pub col: usize,
  pub offset: usize,
  pub what: tensor<u8>[0],
  pub expected: tensor<u8>[0],
  pub hint: tensor<u8>[0],
}

fn te_is_digit(b: u8) -> bool {
  b >= 48u8 && b <= 57u8
}

fn te_is_alpha(b: u8) -> bool {
  (b >= 65u8 && b <= 90u8) || (b >= 97u8 && b <= 122u8)
}

fn te_is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8
}

fn te_copy_str(msg: str) -> tensor<u8>[0] {
  let m = msg.len
  let mut out = tensor<u8>[m](0u8)
  let mut i: usize = 0
  while i < m {
    out[i] = str_byte(msg, i)
    i += 1
  }
  out
}

fn te_push_byte(buf: &mut tensor<u8>[0], n: &mut usize, cap: &mut usize, b: u8) {
  if *n >= *cap {
    let nc = if *cap == 0 { 64usize } else { *cap * 2usize }
    let mut nb = tensor<u8>[nc](0u8)
    let mut i: usize = 0
    while i < *n {
      nb[i] = (*buf)[i]
      i += 1
    }
    *buf = nb
    *cap = nc
  }
  (*buf)[*n] = b
  *n += 1
}

fn te_push_str(buf: &mut tensor<u8>[0], n: &mut usize, cap: &mut usize, s: str) {
  let mut i: usize = 0
  while i < s.len {
    te_push_byte(buf, n, cap, str_byte(s, i))
    i += 1
  }
}

fn te_push_bytes(buf: &mut tensor<u8>[0], n: &mut usize, cap: &mut usize, s: &[u8]) {
  let mut i: usize = 0
  while i < s.len {
    te_push_byte(buf, n, cap, s[i])
    i += 1
  }
}

fn te_push_usize(buf: &mut tensor<u8>[0], n: &mut usize, cap: &mut usize, val: usize) {
  if val == 0 {
    te_push_byte(buf, n, cap, 48u8)
    return
  }
  let mut tmp = tensor<u8>[24](0u8)
  let mut k: usize = 0
  let mut v = val
  while v > 0 {
    tmp[k] = (48usize + (v % 10usize)) as u8
    v = v / 10usize
    k += 1
  }
  while k > 0 {
    k -= 1
    te_push_byte(buf, n, cap, tmp[k])
  }
}

fn te_trim_tensor(buf: &[u8], n: usize) -> tensor<u8>[0] {
  let mut out = tensor<u8>[n](0u8)
  let mut i: usize = 0
  while i < n {
    out[i] = buf[i]
    i += 1
  }
  out
}

pub fn parse_err_ok() -> ParseErr {
  ParseErr(true, 0, 0, 0, tensor<u8>[0](0u8), tensor<u8>[0](0u8), tensor<u8>[0](0u8))
}

pub fn parse_err_at(s: &[u8], off: usize, what: str, expected: str, hint: str) -> ParseErr {
  let limit = if off < s.len { off } else { s.len }
  let mut ln: usize = 1
  let mut cl: usize = 1
  let mut i: usize = 0
  while i < limit {
    let b = s[i]
    if b == 10u8 {
      ln += 1
      cl = 1
    } else if b == 13u8 {
      if i + 1 < limit && s[i + 1] == 10u8 {
        i += 1
      }
      ln += 1
      cl = 1
    } else {
      cl += 1
    }
    i += 1
  }
  ParseErr(false, ln, cl, limit, te_copy_str(what), te_copy_str(expected), te_copy_str(hint))
}

pub fn parse_err_format(e: &ParseErr) -> tensor<u8>[0] {
  if e.ok {
    return te_copy_str("ok")
  }
  let mut cap: usize = 128
  let mut n: usize = 0
  let mut buf = tensor<u8>[cap](0u8)
  te_push_str(&mut buf, &mut n, &mut cap, "line ")
  te_push_usize(&mut buf, &mut n, &mut cap, e.line)
  te_push_str(&mut buf, &mut n, &mut cap, ", col ")
  te_push_usize(&mut buf, &mut n, &mut cap, e.col)
  te_push_str(&mut buf, &mut n, &mut cap, ": ")
  te_push_bytes(&mut buf, &mut n, &mut cap, e.what.as_flat())
  te_push_str(&mut buf, &mut n, &mut cap, ". Expected ")
  te_push_bytes(&mut buf, &mut n, &mut cap, e.expected.as_flat())
  te_push_str(&mut buf, &mut n, &mut cap, ". Try: ")
  te_push_bytes(&mut buf, &mut n, &mut cap, e.hint.as_flat())
  te_trim_tensor(buf.as_flat(), n)
}

fn te_slice_eq(s: &[u8], lo: usize, hi: usize, lit: str) -> bool {
  if hi < lo || hi - lo != lit.len {
    return false
  }
  let mut i: usize = 0
  while i < lit.len {
    if s[lo + i] != str_byte(lit, i) {
      return false
    }
    i += 1
  }
  true
}

// ---------- 1. JSON ----------

fn json_check_string(s: &[u8], p: &mut usize) -> ParseErr {
  let m = s.len
  let start = *p
  if *p >= m || s[*p] != 34u8 {
    return parse_err_at(s, *p, "missing opening double quote for string", "a double-quoted string", "wrap the text in double quotes like \"hello\"")
  }
  *p += 1
  while *p < m {
    let ch = s[*p]
    if ch == 34u8 {
      *p += 1
      return parse_err_ok()
    }
    if ch == 10u8 || ch == 13u8 {
      return parse_err_at(s, *p, "raw line break inside string", "closing '\"' before end of line", "escape line breaks as \\n instead of pressing Enter")
    }
    if ch == 9u8 {
      return parse_err_at(s, *p, "raw tab character inside string", "escaped \\t", "replace the literal tab with \\t")
    }
    if ch < 32u8 {
      return parse_err_at(s, *p, "control character inside string", "printable text or \\uXXXX escape", "escape control bytes with \\u00XX")
    }
    if ch == 92u8 {
      if *p + 1 >= m {
        return parse_err_at(s, *p, "unfinished escape sequence at end of input", "an escape character after '\\'", "finish the escape or use \\\\ for a literal backslash")
      }
      let esc = s[*p + 1]
      if esc == 34u8 || esc == 92u8 || esc == 47u8 || esc == 98u8 || esc == 102u8 || esc == 110u8 || esc == 114u8 || esc == 116u8 {
        *p += 2
      } else if esc == 117u8 {
        if *p + 6 > m {
          return parse_err_at(s, *p, "short \\u escape sequence", "exactly 4 hex digits after \\u", "write \\u followed by 4 hex digits like \\u0041")
        }
        let cp = parse_hex4(s, *p + 2)
        if cp < 0 {
          return parse_err_at(s, *p + 2, "invalid hex digit in \\u escape", "4 hex digits (0-9, a-f, A-F)", "fix the characters after \\u to valid hex digits")
        }
        if cp >= 55296 && cp <= 56319 {
          if *p + 12 > m || s[*p + 6] != 92u8 || s[*p + 7] != 117u8 {
            return parse_err_at(s, *p, "lone high surrogate in \\u escape", "a matching low surrogate \\uDC00-\\uDFFF", "pair the high surrogate with its low surrogate or encode UTF-8 directly")
          }
          let lo = parse_hex4(s, *p + 8)
          if lo < 56320 || lo > 57343 {
            return parse_err_at(s, *p + 8, "invalid low surrogate in \\u escape", "hex value between DC00 and DFFF", "use a valid surrogate pair or plain UTF-8 text")
          }
          *p += 12
        } else if cp >= 56320 && cp <= 57343 {
          return parse_err_at(s, *p, "unexpected lone low surrogate in \\u escape", "a preceding high surrogate \\uD800-\\uDBFF", "remove the stray surrogate or encode the character as UTF-8")
        } else {
          *p += 6
        }
      } else {
        return parse_err_at(s, *p + 1, "unknown escape sequence after backslash", "one of \\\" \\\\ \\/ \\b \\f \\n \\r \\t \\uXXXX", "double the backslash (\\\\) if you meant a literal backslash")
      }
    } else {
      *p += 1
    }
  }
  parse_err_at(s, start, "unclosed string", "a closing '\"' quote", "add the missing closing double quote")
}

fn json_check_number(s: &[u8], p: &mut usize) -> ParseErr {
  let m = s.len
  let start = *p
  if *p < m && s[*p] == 45u8 {
    *p += 1
    if *p >= m {
      return parse_err_at(s, start, "bare minus sign with no digits", "at least one digit after '-'", "write a full number like -1 or -0.5")
    }
  }
  if *p >= m || !te_is_digit(s[*p]) {
    return parse_err_at(s, *p, "invalid number after '-'", "a digit 0-9", "remove the stray '-' or add digits after it")
  }
  if s[*p] == 48u8 {
    *p += 1
    if *p < m && te_is_digit(s[*p]) {
      return parse_err_at(s, start, "leading zero in number", "a single '0', '.', or exponent after '0'", "remove leading zeros (write 7 instead of 07)")
    }
  } else {
    while *p < m && te_is_digit(s[*p]) {
      *p += 1
    }
  }
  if *p < m && s[*p] == 46u8 {
    *p += 1
    if *p >= m || !te_is_digit(s[*p]) {
      return parse_err_at(s, *p, "trailing decimal point with no fractional digits", "at least one digit after '.'", "add a digit like 1.0 or remove the '.'")
    }
    while *p < m && te_is_digit(s[*p]) {
      *p += 1
    }
  }
  if *p < m && (s[*p] == 101u8 || s[*p] == 69u8) {
    *p += 1
    if *p < m && (s[*p] == 43u8 || s[*p] == 45u8) {
      *p += 1
    }
    if *p >= m || !te_is_digit(s[*p]) {
      return parse_err_at(s, *p, "missing exponent digits", "at least one digit after 'e'/'E'", "write a complete exponent like 1e3 or 1e-2")
    }
    while *p < m && te_is_digit(s[*p]) {
      *p += 1
    }
  }
  if *p < m && s[*p] == 46u8 {
    return parse_err_at(s, *p, "second decimal point in number", "a comma, closing brace/bracket, or whitespace", "keep only one decimal point per number")
  }
  parse_err_ok()
}

fn json_check_value(s: &[u8], p: &mut usize, depth: usize) -> ParseErr {
  let m = s.len
  while *p < m && te_is_ws(s[*p]) {
    *p += 1
  }
  if *p >= m {
    return parse_err_at(s, m, "unexpected end of input while looking for a value", "a JSON value ({, [, string, number, true, false, or null)", "finish the JSON value before the input ends")
  }
  if depth > 512 {
    return parse_err_at(s, *p, "nesting depth exceeded 512 levels", "shallower objects/arrays", "flatten deeply nested structures")
  }
  let ch = s[*p]
  if ch == 34u8 {
    return json_check_string(s, p)
  }
  if ch == 39u8 {
    return parse_err_at(s, *p, "single-quoted string is not valid JSON", "double-quoted string '\"...\"'", "replace single quotes with double quotes")
  }
  if ch == 60u8 {
    return parse_err_at(s, *p, "found '<' which looks like HTML or XML instead of JSON", "a JSON value starting with {, [, \", digit, true, false, or null", "check the HTTP status or response body before parsing as JSON")
  }
  if ch == 43u8 {
    return parse_err_at(s, *p, "leading '+' sign is not allowed in JSON numbers", "a number without '+'", "remove the leading '+' sign")
  }
  if ch == 46u8 {
    return parse_err_at(s, *p, "number starts with '.'", "a leading digit before '.'", "write 0.5 instead of .5")
  }
  if ch == 45u8 || te_is_digit(ch) {
    return json_check_number(s, p)
  }
  if ch == 123u8 {
    let open_pos = *p
    *p += 1
    while *p < m && te_is_ws(s[*p]) { *p += 1 }
    if *p < m && s[*p] == 125u8 {
      *p += 1
      return parse_err_ok()
    }
    while *p < m {
      while *p < m && te_is_ws(s[*p]) { *p += 1 }
      if *p >= m {
        return parse_err_at(s, open_pos, "unclosed object '{'", "a quoted key name or closing '}'", "add the missing '}' at the end of the object")
      }
      if s[*p] == 125u8 {
        return parse_err_at(s, *p, "trailing comma before '}'", "another \"key\": value pair", "remove the comma right before '}'")
      }
      if s[*p] == 39u8 {
        return parse_err_at(s, *p, "single-quoted object key", "a double-quoted key name like \"name\"", "replace single quotes with double quotes around the key")
      }
      if s[*p] != 34u8 {
        return parse_err_at(s, *p, "unquoted or invalid object key", "a double-quoted string key like \"key\"", "wrap the key name in double quotes")
      }
      let ke = json_check_string(s, p)
      if !ke.ok { return ke }
      while *p < m && te_is_ws(s[*p]) { *p += 1 }
      if *p >= m {
        return parse_err_at(s, *p, "unexpected end of input after object key", "':' followed by a value", "add ':' and a value after the key")
      }
      if s[*p] == 61u8 {
        return parse_err_at(s, *p, "found '=' instead of ':' after object key", "':' between key and value", "replace '=' with ':'")
      }
      if s[*p] != 58u8 {
        return parse_err_at(s, *p, "missing ':' after object key", "':' between key and value", "add ':' right after the quoted key name")
      }
      *p += 1
      let ve = json_check_value(s, p, depth + 1)
      if !ve.ok { return ve }
      while *p < m && te_is_ws(s[*p]) { *p += 1 }
      if *p >= m {
        return parse_err_at(s, open_pos, "unclosed object '{'", "',' or closing '}'", "add the missing '}' at the end of the object")
      }
      if s[*p] == 125u8 {
        *p += 1
        return parse_err_ok()
      }
      if s[*p] == 44u8 {
        *p += 1
        continue
      }
      if s[*p] == 59u8 {
        return parse_err_at(s, *p, "found ';' instead of ',' between object entries", "',' or '}'", "replace ';' with ','")
      }
      return parse_err_at(s, *p, "missing ',' between object entries", "',' or '}'", "add a comma after the value before the next key")
    }
    return parse_err_at(s, open_pos, "unclosed object '{'", "closing '}'", "add the missing '}'")
  }
  if ch == 91u8 {
    let open_pos = *p
    *p += 1
    while *p < m && te_is_ws(s[*p]) { *p += 1 }
    if *p < m && s[*p] == 93u8 {
      *p += 1
      return parse_err_ok()
    }
    while *p < m {
      while *p < m && te_is_ws(s[*p]) { *p += 1 }
      if *p >= m {
        return parse_err_at(s, open_pos, "unclosed array '['", "a value or closing ']'", "add the missing ']' at the end of the array")
      }
      if s[*p] == 93u8 {
        return parse_err_at(s, *p, "trailing comma before ']'", "another array element", "remove the comma right before ']'")
      }
      let ve = json_check_value(s, p, depth + 1)
      if !ve.ok { return ve }
      while *p < m && te_is_ws(s[*p]) { *p += 1 }
      if *p >= m {
        return parse_err_at(s, open_pos, "unclosed array '['", "',' or closing ']'", "add the missing ']' at the end of the array")
      }
      if s[*p] == 93u8 {
        *p += 1
        return parse_err_ok()
      }
      if s[*p] == 44u8 {
        *p += 1
        continue
      }
      return parse_err_at(s, *p, "missing ',' between array elements", "',' or ']'", "add a comma between array items")
    }
    return parse_err_at(s, open_pos, "unclosed array '['", "closing ']'", "add the missing ']'")
  }
  if ch == 125u8 || ch == 93u8 {
    return parse_err_at(s, *p, "unexpected closing delimiter", "a JSON value", "remove the extra closing brace/bracket or match its opening delimiter")
  }
  if ch == 44u8 {
    return parse_err_at(s, *p, "unexpected comma where a value was expected", "a JSON value", "remove the extra comma or add a value before it")
  }
  let start = *p
  while *p < m && (te_is_alpha(s[*p]) || te_is_digit(s[*p]) || s[*p] == 95u8) {
    *p += 1
  }
  if *p == start {
    return parse_err_at(s, start, "unexpected character while reading JSON value", "a JSON value ({, [, \", number, true, false, or null)", "remove the invalid character or quote it as a string")
  }
  if te_slice_eq(s, start, *p, "true") || te_slice_eq(s, start, *p, "false") || te_slice_eq(s, start, *p, "null") {
    return parse_err_ok()
  }
  if te_slice_eq(s, start, *p, "True") || te_slice_eq(s, start, *p, "False") || te_slice_eq(s, start, *p, "None") || te_slice_eq(s, start, *p, "Null") {
    return parse_err_at(s, start, "Python-style literal is not valid JSON", "lowercase true, false, or null", "use lowercase true, false, or null")
  }
  if te_slice_eq(s, start, *p, "undefined") {
    return parse_err_at(s, start, "'undefined' is not valid JSON", "null or a quoted string", "replace undefined with null")
  }
  if te_slice_eq(s, start, *p, "NaN") || te_slice_eq(s, start, *p, "Infinity") {
    return parse_err_at(s, start, "NaN/Infinity is not allowed in standard JSON", "a finite number or null", "replace NaN or Infinity with null or a string")
  }
  parse_err_at(s, start, "unknown bare word where a JSON value was expected", "true, false, null, or a double-quoted string", "wrap text in double quotes or fix the spelling of true/false/null")
}

pub fn json_check(s: &[u8]) -> ParseErr {
  let m = s.len
  if m == 0 {
    return parse_err_at(s, 0, "input is empty", "a JSON value like {} or []", "provide non-empty JSON text")
  }
  if m >= 3 && s[0] == 239u8 && s[1] == 187u8 && s[2] == 191u8 {
    return parse_err_at(s, 0, "UTF-8 byte-order mark (BOM) at start of JSON", "JSON starting directly with {, [, \", digit, or keyword", "save the file as UTF-8 without BOM or strip the first 3 bytes")
  }
  let mut p: usize = 0
  while p < m && te_is_ws(s[p]) { p += 1 }
  if p >= m {
    return parse_err_at(s, 0, "input contains only whitespace", "a JSON value like {} or []", "provide non-empty JSON text")
  }
  let ve = json_check_value(s, &mut p, 0)
  if !ve.ok { return ve }
  while p < m && te_is_ws(s[p]) { p += 1 }
  if p < m {
    return parse_err_at(s, p, "extra text after end of JSON value", "end of input", "remove trailing characters or wrap multiple values in an array [...]")
  }
  parse_err_ok()
}

// ---------- 2. Numbers (int & float) ----------

pub fn int_check(s: &[u8]) -> ParseErr {
  let m = s.len
  if m == 0 {
    return parse_err_at(s, 0, "empty input where an integer was expected", "digits like 42 or -7", "provide at least one digit")
  }
  let mut p: usize = 0
  while p < m && te_is_ws(s[p]) { p += 1 }
  if p >= m {
    return parse_err_at(s, 0, "input is only whitespace", "an integer like 42 or -7", "provide digits instead of blank text")
  }
  let mut neg = false
  if s[p] == 45u8 {
    neg = true
    p += 1
  } else if s[p] == 43u8 {
    p += 1
  }
  if p >= m {
    return parse_err_at(s, p, "sign with no digits", "digits after '+' or '-'", "add digits like -5")
  }
  if !te_is_digit(s[p]) {
    return parse_err_at(s, p, "non-digit character in integer", "digits 0-9", "remove letters or punctuation from the number")
  }
  let d_start = p
  let mut acc: u64 = 0u64
  let limit: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  while p < m && te_is_digit(s[p]) {
    let d: u64 = (s[p] - 48u8) as u64
    if acc > (limit - d) / 10u64 {
      return parse_err_at(s, d_start, "integer overflows 64-bit signed range", "a value between -9223372036854775808 and 9223372036854775807", "use a smaller number or parse as floating point")
    }
    acc = acc * 10u64 + d
    p += 1
  }
  if p < m && s[p] == 46u8 {
    return parse_err_at(s, p, "decimal point found in integer", "a whole number with no '.'", "remove the decimal part or use float_check / parse_float")
  }
  while p < m && te_is_ws(s[p]) { p += 1 }
  if p < m {
    return parse_err_at(s, p, "unexpected trailing character in integer", "digits only (or end of input)", "remove extra characters after the number")
  }
  parse_err_ok()
}

pub fn float_check(s: &[u8]) -> ParseErr {
  let m = s.len
  if m == 0 {
    return parse_err_at(s, 0, "empty input where a number was expected", "a number like 3.14 or -2", "provide numeric digits")
  }
  let mut p: usize = 0
  while p < m && te_is_ws(s[p]) { p += 1 }
  if p >= m {
    return parse_err_at(s, 0, "input is only whitespace", "a number like 3.14", "provide numeric digits instead of blank text")
  }
  if s[p] == 45u8 || s[p] == 43u8 {
    p += 1
    if p >= m {
      return parse_err_at(s, p, "sign with no digits", "digits after '+' or '-'", "add digits like -0.5")
    }
  }
  let mut has_digits = false
  while p < m && te_is_digit(s[p]) {
    has_digits = true
    p += 1
  }
  if p < m && s[p] == 46u8 {
    p += 1
    while p < m && te_is_digit(s[p]) {
      has_digits = true
      p += 1
    }
    if p < m && s[p] == 46u8 {
      return parse_err_at(s, p, "multiple decimal points in number", "at most one '.'", "remove the extra decimal point")
    }
  }
  if !has_digits {
    return parse_err_at(s, p, "invalid floating-point number", "digits 0-9 (optionally with '.' and exponent)", "write a valid number like 1.25")
  }
  if p < m && (s[p] == 101u8 || s[p] == 69u8) {
    p += 1
    if p < m && (s[p] == 43u8 || s[p] == 45u8) {
      p += 1
    }
    if p >= m || !te_is_digit(s[p]) {
      return parse_err_at(s, p, "missing exponent digits", "at least one digit after 'e'/'E'", "write a complete exponent like 1e-3")
    }
    while p < m && te_is_digit(s[p]) {
      p += 1
    }
  }
  while p < m && te_is_ws(s[p]) { p += 1 }
  if p < m {
    return parse_err_at(s, p, "unexpected trailing character in number", "end of number", "remove non-numeric characters after the value")
  }
  parse_err_ok()
}

// ---------- 3. CSV ----------

pub fn csv_check(s: &[u8]) -> ParseErr {
  let m = s.len
  if m == 0 {
    return parse_err_at(s, 0, "CSV input is empty", "at least one header or data row", "provide CSV text separated by commas")
  }
  let mut p: usize = 0
  let mut row_idx: usize = 0
  let mut expected_cols: usize = 0
  while p < m {
    let row_start = p
    let mut cols: usize = 0
    while true {
      cols += 1
      if p < m && s[p] == 34u8 {
        let q_start = p
        p += 1
        let mut closed = false
        while p < m {
          if s[p] == 34u8 {
            if p + 1 < m && s[p + 1] == 34u8 {
              p += 2
            } else {
              p += 1
              closed = true
              break
            }
          } else {
            p += 1
          }
        }
        if !closed {
          return parse_err_at(s, q_start, "unclosed quoted CSV field", "a closing '\"' quote", "add the missing closing quote or double literal quotes inside the field")
        }
        if p < m && s[p] != 44u8 && s[p] != 10u8 && s[p] != 13u8 {
          return parse_err_at(s, p, "unexpected text after closing quote in CSV field", "',' or end of line", "wrap the whole field in quotes and escape inner quotes as \"\"")
        }
      } else {
        while p < m && s[p] != 44u8 && s[p] != 10u8 && s[p] != 13u8 {
          if s[p] == 34u8 {
            return parse_err_at(s, p, "quote character inside unquoted CSV field", "quoted field starting with '\"' or no quotes", "wrap the whole field in double quotes and double any inner quotes")
          }
          p += 1
        }
      }
      if p < m && s[p] == 44u8 {
        p += 1
        continue
      }
      break
    }
    if row_idx == 0 {
      expected_cols = cols
    } else if cols != expected_cols {
      return parse_err_at(s, row_start, "wrong number of columns on this CSV row", "same column count as the header row", "check for missing or extra commas, or quote fields containing commas")
    }
    row_idx += 1
    if p < m && s[p] == 13u8 {
      p += 1
      if p < m && s[p] == 10u8 {
        p += 1
      }
    } else if p < m && s[p] == 10u8 {
      p += 1
    }
  }
  parse_err_ok()
}

// ---------- 4. Dates (ISO-8601 YYYY-MM-DD[THH:MM:SS]) ----------

fn te_parse_fixed_digits(s: &[u8], off: usize, count: usize, val: &mut i64) -> bool {
  if off + count > s.len {
    return false
  }
  let mut acc: i64 = 0
  let mut i: usize = 0
  while i < count {
    let b = s[off + i]
    if !te_is_digit(b) {
      return false
    }
    acc = acc * 10 + ((b - 48u8) as i64)
    i += 1
  }
  *val = acc
  true
}

fn te_is_leap(year: i64) -> bool {
  (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn te_days_in_month(year: i64, month: i64) -> i64 {
  if month == 2 {
    return if te_is_leap(year) { 29 } else { 28 }
  }
  if month == 4 || month == 6 || month == 9 || month == 11 {
    return 30
  }
  31
}

pub fn date_check(s: &[u8]) -> ParseErr {
  let m = s.len
  if m == 0 {
    return parse_err_at(s, 0, "empty date string", "ISO-8601 date YYYY-MM-DD", "use a format like 2026-12-28")
  }
  let mut o: usize = 0
  while o < m && te_is_ws(s[o]) {
    o += 1
  }
  if o == m {
    return parse_err_at(s, 0, "empty date string", "ISO-8601 date YYYY-MM-DD", "use a format like 2026-12-28")
  }
  let mut end = m
  while end > o && te_is_ws(s[end - 1]) {
    end -= 1
  }
  let len = end - o
  if len < 10 {
    return parse_err_at(s, o + len, "date is too short", "ISO-8601 date YYYY-MM-DD (10 characters)", "pad month and day to 2 digits like 2026-01-05")
  }
  let mut year: i64 = 0
  if !te_parse_fixed_digits(s, o, 4, &mut year) {
    return parse_err_at(s, o, "invalid year in date", "4 digits YYYY", "start the date with a 4-digit year like 2026-12-28")
  }
  if s[o + 4] != 45u8 {
    return parse_err_at(s, o + 4, "wrong separator after year", "'-'", "use hyphens like 2026-12-28 instead of slashes or spaces")
  }
  let mut month: i64 = 0
  if !te_parse_fixed_digits(s, o + 5, 2, &mut month) {
    return parse_err_at(s, o + 5, "invalid month digits in date", "2 digits MM (01-12)", "write a 2-digit month like 04")
  }
  if month < 1 || month > 12 {
    return parse_err_at(s, o + 5, "month is out of range", "a month between 01 and 12", "use a valid month from 01 to 12")
  }
  if s[o + 7] != 45u8 {
    return parse_err_at(s, o + 7, "wrong separator after month", "'-'", "use hyphens like 2026-12-28")
  }
  let mut day: i64 = 0
  if !te_parse_fixed_digits(s, o + 8, 2, &mut day) {
    return parse_err_at(s, o + 8, "invalid day digits in date", "2 digits DD", "write a 2-digit day like 09")
  }
  let max_d = te_days_in_month(year, month)
  if day < 1 || day > max_d {
    return parse_err_at(s, o + 8, "day is out of range for that month", "a valid day for that month and year", "check the month length and leap-year rules for February")
  }
  if len == 10 {
    return parse_err_ok()
  }
  if s[o + 10] != 84u8 {
    return parse_err_at(s, o + 10, "unexpected character after date", "'T' or end of string", "separate date and time with 'T' like 2026-12-28T15:30:00")
  }
  if len < 19 {
    return parse_err_at(s, o + len, "time part is too short", "HH:MM:SS after date", "provide hours, minutes, and seconds like 15:30:00")
  }
  let mut hh: i64 = 0
  let mut mm: i64 = 0
  let mut ss: i64 = 0
  if !te_parse_fixed_digits(s, o + 11, 2, &mut hh) || hh > 23 {
    return parse_err_at(s, o + 11, "hour is invalid or out of range", "00-23", "use 24-hour time from 00 to 23")
  }
  if s[o + 13] != 58u8 {
    return parse_err_at(s, o + 13, "wrong separator after hour", "':'", "use colons like 15:30:00")
  }
  if !te_parse_fixed_digits(s, o + 14, 2, &mut mm) || mm > 59 {
    return parse_err_at(s, o + 14, "minute is invalid or out of range", "00-59", "use minutes from 00 to 59")
  }
  if s[o + 16] != 58u8 {
    return parse_err_at(s, o + 16, "wrong separator after minute", "':'", "use colons like 15:30:00")
  }
  if !te_parse_fixed_digits(s, o + 17, 2, &mut ss) || ss > 59 {
    return parse_err_at(s, o + 17, "second is invalid or out of range", "00-59", "use seconds from 00 to 59")
  }
  let mut cur: usize = 19
  if cur < len && s[o + cur] == 46u8 {
    cur += 1
    let frac_start = cur
    while cur < len && te_is_digit(s[o + cur]) {
      cur += 1
    }
    if cur == frac_start {
      return parse_err_at(s, o + cur, "missing digits in fractional seconds", "one or more digits after '.'", "write fractional seconds like .123 or remove the '.'")
    }
  }
  if cur < len {
    let tz = s[o + cur]
    if tz == 90u8 {
      if cur + 1 != len {
        return parse_err_at(s, o + cur + 1, "unexpected trailing text after 'Z'", "end of string", "remove extra characters after 'Z'")
      }
    } else if tz == 43u8 || tz == 45u8 {
      if cur + 6 != len || s[o + cur + 3] != 58u8 {
        return parse_err_at(s, o + cur, "invalid timezone offset format", "+HH:MM or -HH:MM", "write a timezone offset like +05:30 or Z")
      }
      let mut th: i64 = 0
      let mut tm: i64 = 0
      if !te_parse_fixed_digits(s, o + cur + 1, 2, &mut th) || th > 23 {
        return parse_err_at(s, o + cur + 1, "timezone hour is out of range", "00-23", "use a timezone hour between 00 and 23")
      }
      if !te_parse_fixed_digits(s, o + cur + 4, 2, &mut tm) || tm > 59 {
        return parse_err_at(s, o + cur + 4, "timezone minute is out of range", "00-59", "use a timezone minute between 00 and 59")
      }
    } else {
      return parse_err_at(s, o + cur, "unexpected trailing text after timestamp", "'.' fractional seconds, 'Z', timezone offset, or end of string", "remove extra characters after seconds")
    }
  }
  parse_err_ok()
}

// ---------- 5. Web addresses (URL) ----------

fn te_is_hex(b: u8) -> bool {
  te_is_digit(b) || (b >= 65u8 && b <= 70u8) || (b >= 97u8 && b <= 102u8)
}

pub fn url_check(s: &[u8]) -> ParseErr {
  let m = s.len
  if m == 0 {
    return parse_err_at(s, 0, "URL is empty", "a URL with scheme and host", "include scheme and host")
  }
  let mut o: usize = 0
  while o < m && te_is_ws(s[o]) {
    o += 1
  }
  if o == m {
    return parse_err_at(s, 0, "URL is only whitespace", "a URL with scheme and host", "provide a non-empty URL")
  }
  let mut end = m
  while end > o && te_is_ws(s[end - 1]) {
    end -= 1
  }
  let mut i: usize = o
  while i < end {
    if te_is_ws(s[i]) {
      return parse_err_at(s, i, "whitespace inside URL", "no spaces or newlines in URL", "percent-encode spaces as %20")
    }
    if s[i] < 32u8 {
      return parse_err_at(s, i, "control character inside URL", "printable URL characters", "remove control bytes from the URL")
    }
    i += 1
  }
  let mut sep: usize = end
  i = o
  while i + 2 < end {
    if s[i] == 58u8 && s[i + 1] == 47u8 && s[i + 2] == 47u8 {
      sep = i
      break
    }
    i += 1
  }
  if sep == end {
    return parse_err_at(s, o, "missing '://' in URL", "a scheme followed by '://'", "add a scheme followed by '://' at the start")
  }
  if sep == o {
    return parse_err_at(s, o, "missing scheme before '://'", "a scheme name like https or http", "add a scheme name before '://'")
  }
  if !te_is_alpha(s[o]) {
    return parse_err_at(s, o, "URL scheme must start with a letter", "a letter a-z or A-Z", "start the scheme with a letter")
  }
  i = o + 1
  while i < sep {
    let b = s[i]
    if !te_is_alpha(b) && !te_is_digit(b) && b != 43u8 && b != 45u8 && b != 46u8 {
      return parse_err_at(s, i, "invalid character in URL scheme", "letters, digits, '+', '-', or '.'", "fix the scheme name before '://'")
    }
    i += 1
  }
  let host_start = sep + 3
  if host_start >= end || s[host_start] == 47u8 || s[host_start] == 63u8 || s[host_start] == 35u8 {
    return parse_err_at(s, host_start, "missing host name after '://'", "a domain or IP address", "add a host name after '://'")
  }
  if s[host_start] == 91u8 {
    let mut closed = false
    i = host_start + 1
    while i < end {
      if s[i] == 93u8 {
        closed = true
        i += 1
        break
      }
      if s[i] == 47u8 || s[i] == 63u8 {
        break
      }
      i += 1
    }
    if !closed {
      return parse_err_at(s, host_start, "unclosed IPv6 '[' bracket in URL host", "a closing ']' bracket", "close the IPv6 address with ']'")
    }
  } else {
    i = host_start
    while i < end && s[i] != 47u8 && s[i] != 63u8 && s[i] != 35u8 && s[i] != 58u8 {
      i += 1
    }
    if i == host_start {
      return parse_err_at(s, host_start, "empty host before port ':'", "a host name before ':'", "add a host name before the port colon")
    }
  }
  if i < end && s[i] == 58u8 {
    let port_start = i + 1
    i = port_start
    let mut port_val: i64 = 0
    let mut has_pd = false
    while i < end && s[i] != 47u8 && s[i] != 63u8 && s[i] != 35u8 {
      if !te_is_digit(s[i]) {
        return parse_err_at(s, i, "non-digit character in URL port", "digits 0-9 for port number", "use a numeric port between 1 and 65535")
      }
      has_pd = true
      port_val = port_val * 10 + ((s[i] - 48u8) as i64)
      if port_val > 65535 {
        return parse_err_at(s, port_start, "URL port exceeds maximum 65535", "a port between 1 and 65535", "use a valid TCP/UDP port number")
      }
      i += 1
    }
    if !has_pd {
      return parse_err_at(s, port_start, "empty port after ':'", "a numeric port like 443 or 8080", "add a port number or remove the trailing ':'")
    }
    if port_val == 0 {
      return parse_err_at(s, port_start, "URL port cannot be 0", "a port between 1 and 65535", "use a positive port number like 80 or 443")
    }
  }
  while i < end {
    if s[i] == 37u8 {
      if i + 2 >= end || !te_is_hex(s[i + 1]) || !te_is_hex(s[i + 2]) {
        return parse_err_at(s, i, "invalid percent-encoding in URL", "'%' followed by 2 hex digits like %20", "encode '%' as %25 or fix the hex digits")
      }
      i += 3
    } else {
      i += 1
    }
  }
  parse_err_ok()
}

// ---------- 6. Patterns (Regex) ----------

pub fn regex_check(pat: &[u8]) -> ParseErr {
  let m = pat.len
  if m == 0 {
    return parse_err_at(pat, 0, "regex pattern is empty", "a non-empty pattern", "provide a pattern like [a-z]+ or foo|bar")
  }
  let mut p: usize = 0
  let mut paren_depth: usize = 0
  let mut paren_cap: usize = 64usize
  let mut paren_stack = tensor<usize>[64](0usize)
  let mut can_quantify = false
  while p < m {
    let ch = pat[p]
    if ch == 92u8 {
      if p + 1 >= m {
        return parse_err_at(pat, p, "trailing backslash at end of pattern", "a character to escape after '\\'", "remove the lone '\\' or double it to \\\\")
      }
      let ec = pat[p + 1]
      if te_is_alpha(ec) && ec != 100u8 && ec != 68u8 && ec != 119u8 && ec != 87u8 && ec != 115u8 && ec != 83u8 && ec != 98u8 && ec != 66u8 && ec != 110u8 && ec != 114u8 && ec != 116u8 && ec != 102u8 && ec != 118u8 {
        return parse_err_at(pat, p, "unknown regex escape sequence", "a metacharacter or standard escape like \\d, \\w, \\s, \\n, or \\t", "remove the unnecessary backslash or check the escape letter")
      }
      p += 2
      can_quantify = true
    } else if ch == 91u8 {
      let c_start = p
      p += 1
      if p < m && pat[p] == 94u8 { p += 1 }
      let body_start = p
      let mut closed = false
      let mut prev_ch: u8 = 0u8
      let mut has_prev = false
      while p < m {
        let cb = pat[p]
        if cb == 92u8 {
          if p + 1 >= m {
            return parse_err_at(pat, p, "trailing backslash inside character class", "an escaped character before ']'", "finish the escape or close the class with ']'")
          }
          prev_ch = pat[p + 1]
          has_prev = true
          p += 2
          continue
        }
        if cb == 93u8 && p > body_start {
          p += 1
          closed = true
          break
        }
        if cb == 45u8 && has_prev && p + 1 < m && pat[p + 1] != 93u8 {
          let end_ch = pat[p + 1]
          if prev_ch > end_ch {
            return parse_err_at(pat, p, "inverted character range in [...]", "start character <= end character", "reverse the range like [a-z] instead of [z-a]")
          }
          p += 2
          has_prev = false
          continue
        }
        prev_ch = cb
        has_prev = true
        p += 1
      }
      if !closed {
        return parse_err_at(pat, c_start, "unclosed character class '['", "a closing ']' bracket", "add the missing ']' to close the character class")
      }
      can_quantify = true
    } else if ch == 93u8 {
      return parse_err_at(pat, p, "unmatched closing ']'", "an opening '[' before ']'", "escape it as \\] if you meant a literal bracket")
    } else if ch == 40u8 {
      if paren_depth >= paren_cap {
        let nc = paren_cap * 2usize
        let mut ns = tensor<usize>[nc](0usize)
        let mut k: usize = 0usize
        while k < paren_depth {
          ns[k] = paren_stack[k]
          k += 1usize
        }
        paren_stack = ns
        paren_cap = nc
      }
      paren_stack[paren_depth] = p
      paren_depth += 1
      p += 1
      if p < m && pat[p] == 63u8 {
        if p + 1 < m && (pat[p + 1] == 58u8 || pat[p + 1] == 61u8 || pat[p + 1] == 33u8) {
          p += 2
        } else if p + 2 < m && pat[p + 1] == 60u8 && (pat[p + 2] == 61u8 || pat[p + 2] == 33u8) {
          p += 3
        } else {
          return parse_err_at(pat, p, "invalid group qualifier after '(?'", "(?:...), (?=...), (?!...), (?<=...), or (?<!...)", "use (?:...) for a non-capturing group or remove '?'")
        }
      }
      can_quantify = false
    } else if ch == 41u8 {
      if paren_depth == 0 {
        return parse_err_at(pat, p, "unmatched closing ')'", "an opening '(' before ')'", "escape it as \\) or add the missing '('")
      }
      paren_depth -= 1
      p += 1
      can_quantify = true
    } else if ch == 42u8 || ch == 43u8 || ch == 63u8 {
      if !can_quantify {
        return parse_err_at(pat, p, "quantifier has nothing to repeat", "an atom before *, +, or ?", "escape it as \\*, \\+, or \\? or put it after a character/group")
      }
      p += 1
      if p < m && pat[p] == 63u8 {
        p += 1
      }
      can_quantify = false
    } else if ch == 123u8 {
      if !can_quantify {
        return parse_err_at(pat, p, "brace quantifier '{...}' has nothing to repeat", "an atom before '{'", "escape '{' as \\{ or place it after a character/group")
      }
      let b_start = p
      p += 1
      let mut min_v: i64 = 0
      let mut has_min = false
      while p < m && te_is_digit(pat[p]) {
        has_min = true
        if min_v > 1000000 {
          return parse_err_at(pat, b_start, "quantifier repeat count is too large", "a repeat count <= 1000000", "use a smaller repeat count or '+'")
        }
        min_v = min_v * 10 + ((pat[p] - 48u8) as i64)
        p += 1
      }
      if !has_min {
        return parse_err_at(pat, b_start, "invalid '{' quantifier", "a repeat count like {3} or {2,5}", "escape literal '{' as \\{ or add digits")
      }
      if min_v > 1000000 {
        return parse_err_at(pat, b_start, "quantifier repeat count is too large", "a repeat count <= 1000000", "use a smaller repeat count or '+'")
      }
      if p < m && pat[p] == 44u8 {
        p += 1
        let mut max_v: i64 = 0
        let mut has_max = false
        while p < m && te_is_digit(pat[p]) {
          has_max = true
          if max_v > 1000000 {
            return parse_err_at(pat, b_start, "quantifier repeat count is too large", "a repeat count <= 1000000", "use a smaller repeat count or '+'")
          }
          max_v = max_v * 10 + ((pat[p] - 48u8) as i64)
          p += 1
        }
        if max_v > 1000000 {
          return parse_err_at(pat, b_start, "quantifier repeat count is too large", "a repeat count <= 1000000", "use a smaller repeat count or '+'")
        }
        if has_max && max_v < min_v {
          return parse_err_at(pat, b_start, "quantifier range min is greater than max", "min <= max inside {min,max}", "swap the numbers so the smaller comes first")
        }
      }
      if p >= m || pat[p] != 125u8 {
        return parse_err_at(pat, b_start, "unclosed '{' quantifier", "a closing '}' brace", "close the quantifier with '}'")
      }
      p += 1
      if p < m && pat[p] == 63u8 {
        p += 1
      }
      can_quantify = false
    } else if ch == 124u8 || ch == 94u8 || ch == 36u8 {
      p += 1
      can_quantify = false
    } else {
      p += 1
      can_quantify = true
    }
  }
  if paren_depth > 0 {
    return parse_err_at(pat, paren_stack[paren_depth - 1], "unclosed group '('", "a closing ')' parenthesis", "add the missing ')' to close the group")
  }
  parse_err_ok()
}
