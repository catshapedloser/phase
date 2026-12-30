// prints: [Hello There]|[long second line]
let a = lines()
for i in 0..2 {
  let s = bytes_to_str(a[i], a[i].len)
  println("[{s}]")
}
