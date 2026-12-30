let ls = nonempty_lines()
for lv in ["DEBUG", "INFO", "WARN", "ERROR"] {
  let mut n = 0
  for l in ls {
    if first_field(l, ' ') == lv { n += 1 }
  }
  println("{lv}: {n}")
}
for l in ls {
  if first_field(l, ' ') == "ERROR" { println("! {l}") }
}
