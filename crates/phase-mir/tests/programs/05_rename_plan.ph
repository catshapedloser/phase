for name in nonempty_lines() {
  let dot = last_dot(name)
  let end = if dot > 0 { dot as usize } else { name.len }
  let ws = head(name, end) |> extract_alnum_words
  let mut out = buf()
  sb_push_bytes(&mut out, join(&ws, "_"))
  sb_push_bytes(&mut out, tail(name, end) |> to_lower)
  let nn = sb_bytes(&out)
  if nn == name { println("SKIP {name}") }
  else { println("MV {name} -> {nn}") }
}
