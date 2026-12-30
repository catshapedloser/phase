let mut fence = false
for l in lines() {
  let deep = l.take(|c| c == '#').len
  if l.starts_with("```") { fence = !fence }
  else if !fence && deep >= 1 && deep <= 6 && l.tail(deep).starts_with(" ") {
    let title = l.tail(deep).trim()
    let slug = title.lower().replace(" ", "-").filter(|c| is_alnum(c) || c == '-')
    println("{repeat(' ', deep * 2 - 2)}- [{title}](#{slug})")
  }
}
