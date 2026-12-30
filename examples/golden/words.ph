// Counts the words in some text.
pub fn count_words(text: &[u8]) -> i64 {
  let mut words = 0i64
  let mut inside = false
  for i in 0usize..text.len {
    let gap = text[i] == 32u8 || text[i] == 10u8 || text[i] == 9u8
    if !gap && !inside {
      words += 1
    }
    inside = !gap
  }
  words
}
