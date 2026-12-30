let a = lines()
let mut best = ""
for i in 0..2 {
  best = bytes_to_str(a[i], a[i].len)
}
println("[{best}]")
