let qs = [
  "Q1: Which keyword introduces a scoped arena in Phase?\na) pool\nb) region\nc) arena\nd) zone",
  "Q2: Which loop runs iterations in parallel across cores?\na) par for\nb) async for\nc) go for\nd) map for",
  "Q3: Which command builds a Phase file natively?\na) phasec mk\nb) phasec cc\nc) phasec build\nd) phasec link",
  "Q4: What is the 8-bit unsigned integer type in Phase?\na) byte\nb) u8\nc) uint8\nd) char",
  "Q5: Which tool formats a Phase source file?\na) phasec fmt\nb) phasec tidy\nc) phasec style\nd) phasec pretty"
]
let answers = "bacba"
let mut score = 0
for (i, q) in qs {
  println(q)
  if read_line().trim().lower().head(1) == answers.slice(i, i + 1) {
    println("Correct!")
    score += 1
  } else { println("Wrong (answer: {answers.slice(i, i + 1)})") }
}
println("Score: {score}/5 ({score * 20}%)")
