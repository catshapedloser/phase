let labels = ["weak", "weak", "weak", "fair", "fair", "strong"]
for pw in nonempty_lines() {
  let mut f = [0, 0, 0, 0]
  for j in 0..pw.len {
    f[match pw[j] { 'a'..='z' => 0, 'A'..='Z' => 1, '0'..='9' => 2, _ => 3 }] = 1
  }
  let sc = (pw.len >= 8) as i64 + f[0] + f[1] + f[2] + f[3]
  println("{pw}: score={sc}/5 ({labels[sc]})")
}
