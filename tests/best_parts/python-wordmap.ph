// Python | count words with a map
// prints: the 2
let mut m = map()
for w in "the cat the".words() { m[w] += 1 }
for (k, v) in m.most_first() { println("{k} {v}"); break }
