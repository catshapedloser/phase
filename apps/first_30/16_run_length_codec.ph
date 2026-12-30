for l in lines() {
  let b = l.tail(2)
  if l.starts_with("E ") {
    for run in b.runs() { print("{run.len}{run.head(1)}") }
    println("")
  } else if l.starts_with("D ") {
    for part in re_findall("[0-9]*[^0-9]", b) { print("{part.tail(part.len - 1).repeat(parse_int(part))}") }
    println("")
  }
}
