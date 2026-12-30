struct Pair { a: str, b: str }
struct Team { lead: Pair, name: str }
fn swap(p: Pair) -> Pair { return Pair(p.b, p.a) }
fn twice(p: &Pair) -> Pair { return Pair { a: format("{p.a}{p.a}"), b: p.b } }
let x = ask("? ")
let p = Pair(x, x)
let q = swap(p)
let r = twice(&q)
let t = Team(q, "T")
let u = Team(q, r.a)
let l = t.lead
println("{p.a} {q.b} {r.a} {t.lead.a} {u.name} {l.a} {t.lead.b}")
let mut ps = [p, q]
ps.push(r)
for z in ps { println("{z.a}/{z.b}") }
let mut n = 0
while n < 3 { let c = p
 let m = c.a
 n += m.len() as i64 }
println("{n}")
match p.a { "x" => println("x"), _ => println("other") }
