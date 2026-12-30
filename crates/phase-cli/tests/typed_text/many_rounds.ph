struct Address { street: str, city: str }
struct Contact { name: str, home: Address, n: i64 }
enum Say { Word(str), Quiet }
fn mk(name: str, i: i64) -> Contact { return Contact(name, Address(format("{i} Elm"), "Rome"), i) }
fn label(c: Contact) -> str { if c.n > 2 { c.name } else { "small" } }
fn go(rounds: i64) -> i64 {
  let mut total = 0
  let mut book = map()
  for i in 0..rounds {
    let mut all = []
    for j in 0..5 { all.push(mk(format("name number {i} {j} with a long tail"), j)) }
    all[1].name = format("changed {i}")
    all[2].home.city = format("city {i}")
    all.remove(0)
    let c = all[1]
    let d = c
    all.push(d)
    all[0] = c
    let mut best = ""
    for x in all { if x.name.len() > best.len() { best = x.name } }
    total += best.len() as i64 + label(c).len() as i64 + label(all[0]).len() as i64
    let w = Say::Word(best)
    match w { Say::Word(t) => total += t.len() as i64, Say::Quiet => total += 1 }
    let k = i % 7
    book[format("k{k}")] = best
    let seen = book[format("k{k}")]
    total += seen.len() as i64
    let last = all.pop()
    let kept = all.filter(|p| p.n > 1)
    let sorted = kept.sorted_by(|p| p.name)
    total += sorted.len() as i64 + last.home.street.len() as i64
  }
  return total
}
println("{go(40)}")
