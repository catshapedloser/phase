let mut gs = groups()
for w in stdin().words() { gs.add(w.lower().sorted_chars(), w) }
for i in 0..gs.len() {
  let same = gs.joined(i, " ")
  println("{gs.key(i)}: {same}")
}
