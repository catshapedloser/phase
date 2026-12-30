let ls = lines()
if ls.n == 0 { return }
let w = get_int(&ls, 0)
let ww = if w > 0 { w as usize } else { 0 }
for i in 1..ls.n {
  println("{zfill(trim(get(&ls, i)), ww)}")
}
