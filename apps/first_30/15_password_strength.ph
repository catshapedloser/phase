for pw in nonempty_lines() {
  let n = [pw.len >= 8, pw.any(is_lower), pw.any(is_upper), pw.any(is_digit), !pw.all(is_alnum)].count(true)
  let label = if n <= 2 { "weak" } else if n <= 4 { "fair" } else { "strong" }
  println("{pw}: score={n}/5 ({label})")
}
