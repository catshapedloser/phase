let qs = [
  "Q1: Which keyword introduces a scoped arena in Phase?\na) pool\nb) region\nc) arena\nd) zone",
  "Q2: Which loop runs iterations in parallel across cores?\na) par for\nb) async for\nc) go for\nd) map for",
  "Q3: Which command builds a Phase file natively?\na) phasec mk\nb) phasec cc\nc) phasec build\nd) phasec link",
  "Q4: What is the 8-bit unsigned integer type in Phase?\na) byte\nb) u8\nc) uint8\nd) char",
  "Q5: Which tool formats a Phase source file?\na) phasec fmt\nb) phasec tidy\nc) phasec style\nd) phasec pretty"
]
let ans = ['b', 'a', 'c', 'b', 'a']
let ls = lines()
let mut score = 0
for i in 0..5 {
  println("{qs[i]}")
  if i < ls.n {
    let u = trim(ls[i])
    if u.len > 0 && lower_byte(u[0]) == ans[i] {
      println("Correct!")
      score += 1
      continue
    }
  }
  println("Wrong (answer: {ans[i]})")
}
println("Score: {score}/5 ({score * 20}%)")
