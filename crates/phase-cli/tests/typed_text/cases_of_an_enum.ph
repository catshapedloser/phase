enum Shape { Named(str), Sized(i64, str), Plain }
struct Pet { name: str }
fn show(s: Shape) { match s { Shape::Named(n) => println("{n}"), Shape::Sized(k, n) => println("{k} {n}"), Shape::Plain => println("plain") } }
let t = ask("? ")
let s = Shape::Named(t)
show(s)
show(Shape::Sized(2, "lit"))
let s2 = Shape::Named(ask("? "))
match s2 { Shape::Named(n) => { let p = Pet(n)
 println("{p.name} {n}") }, _ => println("plain") }
