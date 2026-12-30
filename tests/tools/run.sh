#!/usr/bin/env bash
# Checks the everyday command line tools in apps against the ones your system ships.
# Usage: tests/tools/run.sh [TOOL...]   The checks are in cases.txt. JOBS=2 uses fewer cores.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd) root=$(cd "$(dirname "$0")/../.." && pwd)
P=${P:-$root/target/release/phasec} jobs=${JOBS:-4}
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT; mkdir -p "$w/bin" "$w/in/tree/a/b"
export P PHASE_HOME=$root LC_ALL=C

# the files every check starts from
cd "$w/in"
printf '%s\n' 'the cat sat on the mat' '' 'a quick brown fox jumps over a lazy dog' 'banana' 'apple pie' 'the cat sat on the mat' \
  'Zebra crossing' 'one two  three' 'banana' 'caf\303\251 au lait' 'last but one' '  two spaces first' 'end' > words.txt
printf '%s\n' day,item,price mon,tea,3 mon,cake,12 tue,tea,4 wed,cake,11 wed,cake,11 thu,milk,2 > sales.csv
printf '%s\n' ant bee cow dog eel > a.txt; printf '%s\n' ant bat cow dog emu > b.txt
printf '%s\n' 10 -3 7 200 0 45 7 > numbers.txt; printf 'a\tbb\tccc\n        eight\tx\n    four  two\n' > tabs.txt
printf '%s\n' 1,ann 2,bob 4,dee > one.csv; printf '%s\n' 1,tea 2,milk 3,cake > two.csv
echo '{"shop":"Corner","people":[{"name":"Mia","age":41,"city":"Rome"},{"name":"Bo","age":29,"city":"Oslo"},{"name":"Al","age":35,"city":"Rome"}]}' > shop.json
awk 'BEGIN { for (i = 0; i < 900; i++) printf "%c%s", (i * 37) % 128, (i % 50 ? "" : "readable text") }' > photo.bin
diff -u --label a.txt --label a.txt a.txt b.txt > change.diff
cp words.txt tree/top.txt; cp a.txt tree/a/one.txt; cp b.txt tree/a/b/two.md; cp b.txt tree/a/b/two.txt; cd "$root"

names=$(grep -v '^#' "$here/cases.txt" | cut -d' ' -f1 | sort -u); [ $# = 0 ] || names=$*
printf '%s\n' $names | xargs -P "$jobs" -I{} sh -c '"$P" build --opt-level 2 "apps/phase_$1/phase_$1.ph" -o "$2/bin/$1" > "$2/bin/$1.log" 2>&1 < /dev/null || echo "FAIL $1 does not build"' _ {} "$w"

go() { # run one command in a fresh copy of the files; prints its output, then its exit code
  rm -rf "$w/at"; cp -r "$w/in" "$w/at"; (cd "$w/at" && timeout 20 bash -o pipefail -c "$1" 2> "$w/err" < /dev/null); echo "exit $?"
}
# Git Bash turns words that look like paths into Windows ones, and jq and sha256sum have their own habits there.
windows=; case $(uname -s) in MINGW* | MSYS*) windows=1; export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' ;; esac
pass=0 fail=0 skip=0
while IFS= read -r line; do
  case $line in '#'* | '') continue ;; esac
  tool=${line%% *} rest=${line#* | }; how=${rest%% *} cmd=${rest#* | }
  case " $(echo $names) " in *" $tool "*) ;; *) continue ;; esac
  sys=$tool; [ "$tool" = sha256 ] && { sys=sha256sum; command -v sha256sum > /dev/null || sys='shasum -a 256'; }
  case $windows$tool in 1jq) sys='jq --binary' ;; 1sha256) sys='sha256sum --text' ;; esac
  need=${sys%% *}; case $how in back) need=$(echo "$cmd" | grep -oE '\b(gzip|tar|unzip|zip|zstd|lz4) -' | head -n 1 | cut -d' ' -f1) ;; yes | no) need= ;; esac
  if [ -n "$need" ] && ! type -P "$need" > /dev/null; then skip=$((skip + 1)); echo "skip $tool, no $need here: $cmd"; continue; fi
  mine=$(go "${cmd//@/$w/bin/$tool}" | od -An -c)
  case $how in
    same | loose) want=$(go "${cmd//@/command $sys}" | od -An -c) ;;
    back) want=$( (cat "$w/in/words.txt"; echo 'exit 0') | od -An -c) ;;
    yes) want=$(echo 'exit 0' | od -An -c) ;;
    no) case $mine in *'0  \n') want=refused ;; *) want=$mine ;; esac ;;
  esac
  if [ "$how" = loose ]; then
    mine=$(go "${cmd//@/$w/bin/$tool}" | sed 's/^ *//' | tr -s ' '); want=$(go "${cmd//@/command $sys}" | sed 's/^ *//' | tr -s ' ')
  fi
  if [ "$mine" = "$want" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL $line"; fi
done < "$here/cases.txt"
echo "tools: $pass pass, $fail fail, $skip skipped"
[ "$fail" = 0 ]
