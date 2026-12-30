// stops: index out of bounds
// fixed: 0be5cfe one letter of a text, and a stop past its end
fn letter(s: str, i: usize) -> u8 { s[i] }
pub fn main() {
  let word: str = "CAT"
  for i in 0usize..4usize { print_i64(letter(word, i) as i64) }
}
