let s = stdin()
if utf8_len(s) < 0 { return 1 }
say(&lower(&without(s, '\r')))
