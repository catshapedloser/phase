// This app has its own numeric utilities. They must not control the
// library's acceptance of a whole field, even when unused by main.
use std::str::parse_f64;

fn bitcast_f64_u64(f: f64) -> u64 { 0u64 }
fn bitcast_u64_f64(n: u64) -> f64 { 0.0 }
fn parse_float(s: &[u8]) -> f64 { 9.0 }
fn umulh_u64(n: i64) -> i64 { n + 1 }
fn is_space(c: u8) -> bool { c == ',' }

fn expect(input: str, valid: bool, want: f64) -> bool {
  let mut bytes = tensor<u8>[input.len](0)
  for i in 0..input.len { bytes[i] = str_byte(input, i) }
  let mut value = 13.75
  let ok = try_float(bytes.as_flat(), &mut value)
  if !valid { return !ok && value == 13.75 }
  ok && value == want && parse_f64(bytes.as_flat()) == want
}

fn main() -> i32 {
  if !expect("12x", false, 0.0) || !expect("123,", false, 0.0) { return 1 }
  if !expect("1e999", false, 0.0) || !expect("-1.7976931348623159e308", false, 0.0) { return 2 }
  if !expect("1e2", true, 100.0) || !expect("1.2345678901234567", true, 1.2345678901234567) { return 3 }
  if !expect("5e-324", true, 5e-324) || !expect("1e-999", true, 0.0) { return 4 }
  if !expect("1.7976931348623157e308", true, 1.7976931348623157e308) { return 5 }
  0
}
