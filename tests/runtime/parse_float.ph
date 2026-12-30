// phasec build tests/runtime/parse_float.ph -o /tmp/phase-decimal && /tmp/phase-decimal
// Compare the bits, including signed zero. Parsing from a nonzero offset
// catches readers that accidentally use the start of the backing buffer.
use std::str::parse_f64;

// An app can already have helpers with these names. The standard reader
// must never call them when importing the decimal routines.
fn __phase_std_str_binary(x: u64, flag: &mut bool) -> f64 { 17.0 }
fn leading(x: u64) -> u64 { 32u64 }
fn mul_hi(x: u64, y: u64) -> u64 { 0u64 }
fn add_lo(x: u64, y: u64) -> u64 { 0u64 }
fn mul_lo(x: u64, y: u64) -> u64 { 0u64 }
fn is_digit(c: u8) -> bool { (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') }
fn is_space(c: u8) -> bool { c == ' ' || c == ',' }
fn __phase_std_str_decimal(s: &[u8], whole: bool) -> f64 { 100.0 }
fn decimal_scale(s: u64, q: i64) -> u64 { 0u64 }
fn clz64(n: u64) -> u64 { 17u64 }
fn wrapping_mul(x: u64, y: u64) -> u64 { 0u64 }
fn wrapping_sub(x: u64, y: u64) -> u64 { 0u64 }
fn round(x: f64) -> f64 { 0.0 }
fn wrapping_add(x: u64, y: u64) -> u64 { 0u64 }
fn umulh_u64(x: u64, y: u64) -> u64 { 0u64 }
fn decimal_mul_hi(x: u64, y: u64) -> u64 { 0u64 }
fn decimal_exact(s: &[u8], first: usize, stop: usize, order: i64) -> f64 { 0.0 }

fn check_number(input: str, expected: u64, valid: bool) -> i64 {
  let mut data = tensor<u8>[input.len + 2](0)
  data[0] = '7' as u8
  for i in 0..input.len { data[i + 1] = str_byte(input, i) }
  data[input.len + 1] = '9' as u8
  let s = &data.as_flat()[1..(input.len + 1)]
  let mut v = 13.75
  let want = valid && (expected & 0x7ff0000000000000u64) != 0x7ff0000000000000u64
  if try_float(s, &mut v) != want || bitcast_f64_u64(v) != (if want { expected } else { bitcast_f64_u64(13.75) }) {
    eprintln("Failed whole number conversion of {input}")
    return 1
  }
  let got = bitcast_f64_u64(parse_float(s))
  if got != expected || bitcast_f64_u64(parse_f64(s)) != expected || is_valid_float(s) != valid {
    eprintln("Failed {input} expected {expected:016x} got {got:016x}")
    return 1
  }
  0
}

fn check_units(input: str, expected: str, valid: bool) -> i64 {
  let mut data = tensor<u8>[input.len](0)
  for i in 0..input.len { data[i] = str_byte(input, i) }
  let mut units = 13
  let ok = parse_fixed(data.as_flat(), 2, &mut units)
  if ok == valid && (if ok { eq_lit(format_fixed(units, 2).as_flat(), expected) } else { units == 13 }) {
    return 0
  }
  eprintln("Failed fixed-point conversion of {input}")
  1
}

// /tmp/phase-decimal --emit 2>&1 | /tmp/phase-decimal --read
// Check both output streams at the two ends of the fixed precision range.
// A truncated prefix can pass a parse-only test, so also check the widths.
fn fixed_roundtrip() -> i32 {
  let mut arg = tensor<u8>[16](0)
  let n = cli_arg_bytes(1, arg.as_flat_mut())
  let bits = 0xffefffffffffffffu64
  if n == 6 && eq_lit(&arg.as_flat()[0..6], "--emit") {
    let x = bitcast_u64_f64(bits)
    println("{x:.0f}")
    eprintln("{x:.18f}")
    return 0
  }
  if n != 6 || !eq_lit(&arg.as_flat()[0..6], "--read") { return 2 }
  let data = read_all_stdin()
  if data.len != 641 || data[310] != '\n' || data[621] != '.' || data[640] != '\n' { return 1 }
  for i in 0..310 { if data[i] != data[311 + i] { return 1 } }
  for i in 622..640 { if data[i] != '0' { return 1 } }
  // -(2^53 - 1) * 2^971. Parsing alone cannot see a changed low digit.
  let exact = "-179769313486231570814527423731704356798070567525844996598917476803157260780028538760589558632766878171540458953514382464234321326889464182768467546703537516986049910576551282076245490090389328944075868508455133942304583236903222948165808559332123348274797826204144723168738177180919299881250404026184124858368"
  if !eq_lit(&data.as_flat()[0..310], exact) { return 1 }
  if bitcast_f64_u64(parse_float(&data.as_flat()[0..310])) != bits { return 1 }
  0
}

fn main() -> i32 {
  if cli_arg_count() > 1 { return fixed_roundtrip() }
  let mut failures = 0
  failures += check_number("123,", 0x405ec00000000000u64, false)
  failures += check_number("1e2", 0x4059000000000000u64, true)
  failures += check_number("12a", 0x4028000000000000u64, false)
  failures += check_number("0", 0x0000000000000000u64, true)
  failures += check_number("-0.0", 0x8000000000000000u64, true)
  failures += check_number("1.995", 0x3fffeb851eb851ecu64, true)
  failures += check_number("1.15", 0x3ff2666666666666u64, true)
  failures += check_number("0.3", 0x3fd3333333333333u64, true)
  failures += check_number("0.05", 0x3fa999999999999au64, true)
  failures += check_number("1.7976931348623157e308", 0x7fefffffffffffffu64, true)
  failures += check_number("1.7976931348623159e308", 0x7ff0000000000000u64, true)
  failures += check_number("-5e308", 0xfff0000000000000u64, true)
  failures += check_number("5e-324", 0x0000000000000001u64, true)
  failures += check_number("-1e-99999999999999999999999999", 0x8000000000000000u64, true)
  failures += check_number("1e+999999999999999999999999999", 0x7ff0000000000000u64, true)
  failures += check_number("0e999999999999", 0x0000000000000000u64, true)
  failures += check_number("851320834936440e-324", 0x00009cb6dff3d004u64, true)
  failures += check_number("2.2250738585072014e-308", 0x0010000000000000u64, true)
  failures += check_number("2.2250738585072011e-308", 0x000fffffffffffffu64, true)
  failures += check_number("2.4703282292062327e-324", 0x0000000000000000u64, true)
  failures += check_number("2.4703282292062328e-324", 0x0000000000000001u64, true)
  failures += check_number("9999999999999999999", 0x43e158e460913d00u64, true)
  failures += check_number("9007199254740993", 0x4340000000000000u64, true)
  failures += check_number("1.00000000000000011102230246251565404236316680908203125", 0x3ff0000000000000u64, true)
  failures += check_number("1.0000000000000001110223024625156540423631668090820312501", 0x3ff0000000000001u64, true)
  failures += check_number("1.00000000000000033306690738754696212708950042724609375", 0x3ff0000000000002u64, true)
  failures += check_number("1.00000000000000033306690738754696212708950042724609374999999999999", 0x3ff0000000000001u64, true)
  failures += check_number(" +.5", 0x3fe0000000000000u64, true)
  failures += check_number("3.", 0x4008000000000000u64, true)
  failures += check_number("-12.5e+2", 0xc093880000000000u64, true)

  // Prefix conversion and whole-field validation are deliberately separate.
  failures += check_number("12.5kg", 0x4029000000000000u64, false)
  failures += check_number("1.0e-", 0x3ff0000000000000u64, false)
  failures += check_number(".", 0u64, false)
  failures += check_number("", 0u64, false)
  failures += check_number("0e-", 0u64, false)
  failures += check_number(" .e4 ", 0u64, false)
  failures += check_number(" + ", 0u64, false)
  failures += check_number("0.0x", 0u64, false)
  failures += check_number("-000e1111111111111111", 0x8000000000000000u64, true)
  failures += check_number("-0.0e1111111111111111!", 0x8000000000000000u64, false)
  failures += check_number(" 0.1e+1  ", 0x3ff0000000000000u64, true)
  failures += check_number("1e-9999999999999x", 0u64, false)
  failures += check_number("nan", 0u64, false)
  failures += check_units("  +123.459 ", "123.45", true)
  failures += check_units("-.7599", "-0.75", true)
  failures += check_units("-.009", "0.00", true)
  failures += check_units("1", "1.00", true)
  failures += check_units("-1.", "-1.00", true)
  failures += check_units("0.1", "0.10", true)
  failures += check_units("92233720368547758.07", "92233720368547758.07", true)
  failures += check_units("-92233720368547758.08", "-92233720368547758.08", true)
  failures += check_units("92233720368547758.08", "", false)
  failures += check_units("-92233720368547758.09", "", false)
  failures += check_units("99999999999999999999", "", false)
  failures += check_units("0.50.0", "", false)
  failures += check_units("1.111x", "", false)
  failures += check_units("1e2", "", false)
  failures += check_units("-", "", false)
  failures += check_units(".", "", false)
  failures += check_units("", "", false)
  if round_to(1.125, 2) != 1.13 || round_to(-1.125, 2) != -1.13 { return 1 }
  if bitcast_f64_u64(round_to(-0.001, 2)) != 0u64 { return 1 }
  if round_to(562949953421213.0, 2) != 562949953421213.0 { return 1 }
  if round_to(-562949953421213.0, 2) != -562949953421213.0 { return 1 }
  if round_to(35184372088832.02, 2) != 35184372088832.02 { return 1 }
  if round_to(35184372088832.125, 2) != 35184372088832.13 { return 1 }
  if round_to(31.0, 22) != 31.0 { return 1 }
  if is_finite(bitcast_u64_f64(0x7ff0000000000000u64)) || is_finite(bitcast_u64_f64(0xfff8000000000001u64)) { return 1 }
  let mut total = 9223372036854775807
  if add_checked(&mut total, 1) || total != 9223372036854775807 { return 1 }
  total = -9223372036854775807 - 1
  if add_checked(&mut total, -1) || total != -9223372036854775807 - 1 { return 1 }
  if failures == 0 { return 0 }
  1
}
