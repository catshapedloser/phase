for l in nonempty_lines() {
  let norm = l.alnum_lower()
  println(if norm == rev(norm) { format("YES: {norm}") } else { format("NO: {norm}") })
}
