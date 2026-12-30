// Deterministic parity test: single-quoted char literals and escape sequences
// ('A', '\n', '\t', '\r', '\\', '\'', '\0') matching Stage-0 phasec.

fn classify_char(c: i64) -> i64 {
  if c == ('A' as i64) {
    65
  } else if c == ('\n' as i64) {
    10
  } else if c == ('\t' as i64) {
    9
  } else if c == ('\r' as i64) {
    13
  } else if c == ('\\' as i64) {
    92
  } else if c == ('\'' as i64) {
    39
  } else if c == ('\0' as i64) {
    0
  } else {
    -1
  }
}

fn main() -> i64 {
  let a: i64 = classify_char('A' as i64);
  let nl: i64 = classify_char('\n' as i64);
  let tab: i64 = classify_char('\t' as i64);
  let cr: i64 = classify_char('\r' as i64);
  let bs: i64 = classify_char('\\' as i64);
  let sq: i64 = classify_char('\'' as i64);
  let z: i64 = classify_char('\0' as i64);
  // 65 + 10 + 9 + 13 + 92 + 39 + 0 = 228 -> 228 - 158 = 70
  return a + nl + tab + cr + bs + sq + z - 158;
}
