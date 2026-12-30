let names = ["Rex", "Mochi"]
let food = [12.5, 8.05]
let mut total = 0.0
for i in 0..names.len() {
  println("{names[i]} eats ${food[i]:.2f} a week")
  total += food[i]
}
println("Together: ${total:.2f}")
