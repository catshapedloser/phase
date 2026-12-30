# Builds and runs the 100 everyday programs and the library's own tests, one line each:
# name, exit code, checksum of what it printed. The same script made win-expected.txt on Linux.
# Left out: a table that never ends on this input, random numbers, and one that prints how long PATH is.
# Usage: win-everyday.sh PHASEC OUTFILE
set -u
P=$1 out=$2 root=$PWD; w=$(mktemp -d); export P w root PHASE_HOME="$root"
one() {
  n=$(basename "$1" .ph); d=$w/$n; mkdir -p "$d"; in=${1%.ph}.in; [ -f "$in" ] || in=apps/first_30/sample_text.txt
  tr -d '\r' < "$in" > "$d/typed"
  if ! "$P" build "$1" -o "$d/prog" > "$d/log" 2>&1; then echo "$n build $(grep -m1 error "$d/log" | tr -d '\r' | cut -c1-150)"; return; fi
  mkdir "$d/at"; (cd "$d/at" && timeout 30 ../prog < ../typed > ../said 2> ../err); code=$?
  echo "$n $code $(cksum < "$d/said" | tr ' ' .)"
  cp "$d/said" "$w/$n.said"
}
export -f one
ls apps/everyday_100/*.ph apps/first_30/*.ph tests/std_*_test.ph | grep -vE '32_temp_table|std_time_rand|std_env_test' | xargs -P 4 -I{} bash -c 'one {}' | LC_ALL=C sort > "$out"
echo "$w"
