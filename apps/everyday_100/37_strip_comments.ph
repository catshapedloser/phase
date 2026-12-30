for s in lines() {
  let t = trim(s)
  if t.len > 0 && t[0] != b'#' { println("{s}") }
}
