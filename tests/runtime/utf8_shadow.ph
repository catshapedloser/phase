// Legal application names must not redirect the standard library.
struct VecI64 { x: i64 }

fn utf8_next(s: &[u8], i: &mut usize) -> i64 { -1 }
fn index_lines(x: i64) -> i64 { 0 }
fn slice_copy(x: i64) -> i64 { 0 }
fn read_all_stdin(x: i64) -> i64 { 0 }

fn to_upper(x: i64) -> i64 { 0 }
fn to_lower(x: i64) -> i64 { 0 }
fn sort_bytes(x: i64) -> i64 { 0 }
fn reverse_bytes(x: i64) -> i64 { 0 }
fn vi_sort(x: i64) -> i64 { 0 }

fn main() -> i32 {
  let value = "aéb🍎"
  let mut bytes = tensor<u8>[value.len](0)
  for i in 0..value.len { bytes[i] = str_byte(value, i) }
  if utf8_len(bytes.as_flat()) != 4 || utf8_count(bytes.as_flat(), 0xe9) != 1 { return 1 }
  let back = utf8_reverse(bytes.as_flat())
  if !eq_s(&back, "🍎béa") { return 2 }
  let sorted = sorted_chars(&bytes)
  let up = upper(&bytes)
  let down = lower(&up)
  let rev2 = rev(&bytes)
  if !eq_s(&sorted, "abé🍎") || !eq_s(&up, "AÉB🍎") { return 5 }
  if !eq(&down, &bytes) || !eq(&back, &rev2) { return 6 }
  let rows = text_lines()
  if !rows.valid { return 3 }
  if rows.n > 0 {
    let first = line(&rows, 0)
    if utf8_len(first.as_flat()) != rows.width[0] { return 4 }
  }
  0
}
