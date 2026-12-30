cd ~; pwd; phasec --version
phasec new hi && cd hi && phasec run src/main.ph; phasec test tests/basic.ph; cd ~
printf 'let name = ask("What is your name? ")\nprintln("Hi {name}, that is {name.len} letters.")\n' > hello.ph
echo Ana | phasec run hello.ph
phasec build --opt-level 2 hello.ph -o hello && echo Ana | ./hello
phasec run phase/examples/first/primes.ph | tail -2
(cd phase && JOBS=4 ./test.sh > ~/test.log 2>&1; echo "test.sh exit $?"; tail -12 ~/test.log)
which notepad.exe explorer.exe
