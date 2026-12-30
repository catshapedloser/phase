let xs = stdin_nums()
if xs.len < 2 { return }
println("{xs[1]} {xs[0]}")
for c in 0..xs[1] {
  let mut row = tensor<i64>[xs[0]](0)
  for r in 0..xs[0] { row[r] = xs[2 + r * xs[1] + c] }
  let s = join_arr(&row, " ")
  println("{s}")
}
