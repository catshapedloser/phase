struct Node { name: str, kids: i64 }
fn f(n: str) -> str { return n }
fn g() -> str { let t = ask("? ")
 return f(t) }
let a = g()
let b = f(f("q"))
println("{a} {b}")
let n = Node(f(a), 1)
println("{n.name}")
