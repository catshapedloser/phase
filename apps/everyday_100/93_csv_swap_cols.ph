for s in lines() {
  let c1 = end_of(s, 0, b',')
  if c1 == s.len { println("{s}") }
  else {
    let c2 = end_of(s, c1 + 1, b',')
    println("{s[(c1 + 1)..c2]},{s[0..c1]}{s[c2..s.len]}")
  }
}
