struct Score { player: str, points: i64 }
fn load(path: str) -> List<Score> {
  let mut out = []
  for line in read_lines(path) {
    let part = line.split(",")
    out.push(Score(part[0], part[1].int()))
  }
  return out
}
save_file("scores.txt", &format("Ann,3\nBob,{4}\nAnn,5\n"))
let scores = load("scores.txt")
let mut total = map()
for s in scores { total[s.player] += s.points }
for (name, n) in total.most_first() { println("{name} {n}") }
let mut best = scores[0]
for s in scores { if s.points > best.points { best = s } }
println("best: {best.player} with {best.points}")
