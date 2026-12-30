let name = ask("Who's playing? ")
if lower(&name) == "rex" { println("A dog!") }
let secret = 37
let mut tries = 0
while tries < 5 {
  let guess = int(&ask("Your guess: "))
  tries += 1
  if guess == secret {
    println("Yes, {name}! Tries: {tries}")
    break
  }
  if guess < secret { println("Higher.") } else { println("Lower.") }
}
