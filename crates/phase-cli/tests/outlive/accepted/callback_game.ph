// prints: ann 2|ann 12|8
struct Game { name: str, score: i64, log: StrBuf }
fn hit(g: &mut Game, on_hit: fn(&mut Game)) { on_hit(g); sb_push_str(&mut g.log, "hit "); on_hit(g); println("{g.name} {g.score}") }
fn main() -> i32 { let mut g = Game("ann", 0, buf()); hit(&mut g, |q: &mut Game| { q.score += 1 }); hit(&mut g, |q: &mut Game| { q.score += 5 }); println("{g.log.n}"); 0 }
