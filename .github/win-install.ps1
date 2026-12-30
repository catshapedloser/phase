# What someone with a new Windows computer types into PowerShell. The test machine comes with Rust, so that goes first.
rustup self uninstall -y 2>&1 | Select-Object -Last 1
Remove-Item -Recurse -Force "$env:USERPROFILE\.cargo\bin", "$env:USERPROFILE\.rustup" -ErrorAction SilentlyContinue
foreach ($id in 'MartinStorsjo.LLVM-MinGW.UCRT', 'Rustlang.Rustup') {
  winget install --id $id -e --accept-source-agreements --accept-package-agreements --disable-interactivity | Select-Object -Last 2
}
# A new PowerShell window: only what Windows itself and the installers put on the path.
$keep = ([Environment]::GetEnvironmentVariable('Path','User') -split ';' | Where-Object { $_ -match 'WinGet|\.cargo|WindowsApps' })
$env:Path = (@($keep) + 'C:\Windows\System32' + 'C:\Windows' + 'C:\Windows\System32\WindowsPowerShell\v1.0' + 'C:\Program Files\Git\cmd') -join ';'
$env:Path > "$env:RUNNER_TEMP\path.txt"
$env:Path
clang --version | Select-Object -First 2
rustup default stable-x86_64-pc-windows-gnullvm 2>&1 | Select-Object -Last 2
cargo --version
exit 0
