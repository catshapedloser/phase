let rows = text_lines()
if !rows.valid { return 1 }
for i in 0..rows.n { println(if rows.line(i).is_palindrome() { "yes" } else { "no" }) }
