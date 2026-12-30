let mut best = ""
for l in lines() { best = bytes_to_str(l, l.len) }
println("[{best}]")
