for l in lines() {
  let b = tail(l, 2)
  let mut j = 0
  match head(l, 2) {
    "E " => {
      while j < b.len {
        let s = j
        while j < b.len && b[j] == b[s] { j += 1 }
        print("{j - s}{b[s] as char}")
      }
      println("")
    }
    "D " => {
      while j < b.len {
        let s = j
        while j < b.len && is_digit(b[j]) { j += 1 }
        if j < b.len {
          print("{repeat(b[j] as char, parse_int(sub(b, s, j)))}")
          j += 1
        }
      }
      println("")
    }
    _ => {}
  }
}
