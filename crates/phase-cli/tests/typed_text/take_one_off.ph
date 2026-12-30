struct Item { n: i64, name: str }
let mut xs = [1, 2, 3]
xs.push(4)
xs.remove(1)
println("{xs.len()}")
let mut ys = [Item(1, "a"), Item(2, "b")]
ys.push(Item(3, "c"))
ys.remove(0)
remove(&mut ys, 0)
println("{ys.len()} {ys[0].name}")
let mut zs = ["a", "b"]
zs.push("c")
zs.remove(0)
println("{zs[0]} {zs.len()}")
