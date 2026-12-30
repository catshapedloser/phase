struct Pet { name: str, age: i64 }
fn name_of(p: &Pet) -> str { return p.name }
fn best(a: str, b: str) -> str { if a.len() > b.len() { a } else { b } }
fn first(line: str) -> str {
  let p = line.split(",")
  if p.len() < 2 { return "none" }
  return p[0]
}
fn read() -> str { return ask("? ") }
let t = read()
let u: str = first(t)
let z = first("zz")
println("{t} {u} {z}")
let p = Pet(u, 3)
let b = best("a", "bcd")
println("{name_of(&p)} {best(t, u)} {b}")
let mut longest = ""
for w in t.split(",") { if w.len() > longest.len() { longest = w } }
println("{longest}")
let mut names = ["x", "y"]
names[1] = read()
println("{names[0]} {names[1]}")
