for name in nonempty_lines() {
  let dot = last_dot(name)
  let end = if dot > 0 { dot as usize } else { name.len }
  let stem = name.head(end).alnum_words().join("_")
  let new = format("{stem}{name.tail(end).lower()}")
  if new == name { println("SKIP {name}") } else { println("MV {name} -> {new}") }
}
