cd ~; pwd; phasec --version
phasec new hi && cd hi && cat README.md 2>/dev/null | head -12; phasec run src/main.ph; phasec test tests/basic.ph; cd ~
printf 'let name = ask("What is your name? ")\nprintln("Hi {name}, that is {name.len} letters.")\n' > hello.ph
echo Ana | phasec run hello.ph
phasec build --opt-level 2 hello.ph -o hello && echo Ana | ./hello
phasec check hello.ph
phasec run phase/examples/first/primes.ph | tail -2
which notepad.exe explorer.exe
echo "HERE: the steps are done"
(cd phase && cat test.sh | head -30; [ -x tests/tools/run.sh ] && P=$(which phasec) JOBS=4 tests/tools/run.sh | tail -6)
