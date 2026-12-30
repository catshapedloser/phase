let mut fence = false
for l in lines() {
  if starts_with_lit(l, "```") {
    fence = !fence
  } else if !fence {
    let mut h = 0
    while h < l.len && l[h] == '#' { h += 1 }
    if h >= 1 && h <= 6 && h < l.len && l[h] == ' ' {
      let title = tail(l, h + 1) |> trim_bytes
      print("{repeat(' ', (h - 1) * 2)}- [{title}](#")
      for j in 0..title.len {
        let c = lower_byte(title[j])
        if is_alnum(c) || c == '-' { print("{c as char}") }
        else if c == ' ' { print("-") }
      }
      println(")")
    }
  }
}
