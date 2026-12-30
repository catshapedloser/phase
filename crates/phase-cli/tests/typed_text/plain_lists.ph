struct Pet { name: str, age: i64 }
fn total(pets: &[Pet]) -> i64 {
  let mut t = 0
  for p in pets { t += p.age }
  return t
}
let a = ask("? ")
let pets = [Pet(a, 1), Pet("b", 2)]
println("{pets[0].name} {pets[1].name} {pets.len()} {total(&pets)}")
let names = [ask("? "), "lit"]
println("{names[0]} {names[1]} {names.len()}")
