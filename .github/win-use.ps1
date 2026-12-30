$env:Path = Get-Content "$env:RUNNER_TEMP\path.txt"
$repo = (Get-Location).Path
function Step($name, $block) { Write-Output "=== $name"; & $block 2>&1 | ForEach-Object { "$_" } | Select-Object -First 40; Write-Output "    exit $LASTEXITCODE" }
cd $env:USERPROFILE
Step 'version' { phasec --version }
Step 'new' { phasec new hi }
cd hi
Step 'run a project' { phasec run src/main.ph }
Step 'test a project' { phasec test tests/basic.ph }
cd ..
mkdir 'my programs' -Force | Out-Null; cd 'my programs'
Set-Content hello.ph 'let name = ask("What is your name? ")', 'println("Hi {name}, that is {name.len} letters.")'
Step 'typed input' { "Ana" | phasec run hello.ph }
Step 'build' { phasec build --opt-level 2 hello.ph -o hello }
Step 'run the program' { "Ana" | .\hello.exe; (Get-Item hello.exe).Length }
Step 'level 0' { phasec build --opt-level 0 hello.ph -o hello0; "Bo" | .\hello0.exe }
Step 'two workers' { phasec check "$repo\examples\first\two_writers.ph" }
Step 'primes' { phasec run "$repo\examples\first\primes.ph" }
Set-Content -Encoding utf8 files.ph @'
fn main() {
  let words = cli_args()
  for i in 0..words.len() { println("word {i}: {words[i]}") }
  save_file("café list.txt", "one\ntwo\nthree\n")
  let lines = read_lines("café list.txt")
  println("{lines.len()} lines, last {lines[2]} ✓")
  let mut out = tensor<i64>[100000](0)
  par for i in 0..100000 { out[i] = i * 2 }
  let mut s = 0
  for i in 0..100000 { s += out[i] }
  println("sum {s}")
}
'@
Step 'check files' { phasec check files.ph }
Step 'words, files and cores' { phasec build files.ph -o files; .\files.exe 'a b' 'é' '' last }
Step 'bytes' { Format-Hex 'café list.txt' }
Step 'a mistake' { Set-Content bad.ph 'println("{nme}")'; phasec check bad.ph }
Step 'trap' { Set-Content trap.ph 'let xs = [1, 2]', 'let mut i = 1', 'i += cli_args().len() + 5', 'println("{xs[i]}")'; phasec run trap.ph }
Step 'a file that is not there' { phasec run nope.ph }
Step 'the PowerShell Windows comes with' { powershell -NoProfile -Command "Set-Content -Encoding utf8 old.ph 'println(''marked é'')'.Replace([char]39,[char]34); Format-Hex old.ph | Select-Object -First 3; phasec run old.ph; phasec new hi5; cd hi5; phasec test" }
Step 'keys in a window' { phasec build "$repo\.github\win-keys.ph" -o keys; Start-Process -Wait .\keys.exe; Get-Content -Encoding utf8 typed.txt }
Step 'run again, from the kept parts' { foreach ($i in 1..3) { (Measure-Command { phasec run "$repo\examples\first\primes.ph" }).TotalSeconds }; (Get-ChildItem "$env:LOCALAPPDATA\phase\rt_cache" -Recurse -File).Count }
$full = $env:Path
$env:Path = ($env:Path -split ';' | Where-Object { $_ -notmatch 'MinGW|WinGet' }) -join ';'
Step 'no clang' { phasec run hello.ph }
$env:Path = $full
exit 0
