let mut days = if file_exists("diary.txt") { read_lines("diary.txt") } else { list() }
for day in days { println("- {day}") }
push_str(&mut days, &ask("What happened today? "))
save_lines("diary.txt", &days)
println("Saved. {days.n} so far.")
