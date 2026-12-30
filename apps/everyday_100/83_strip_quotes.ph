for s in lines() {
  if s.len >= 2 && s[0] == b'"' && s[s.len - 1] == b'"' {
    println("{s[1..(s.len - 1)]}")
  } else { println("{s}") }
}
