# What someone with a new Windows computer types into PowerShell.
winget install --id MartinStorsjo.LLVM-MinGW.UCRT -e --accept-source-agreements --accept-package-agreements --disable-interactivity | Select-Object -Last 2
# A new PowerShell window: only what Windows itself and the installers put on the path.
$keep = ([Environment]::GetEnvironmentVariable('Path','User') -split ';' | Where-Object { $_ -match 'WinGet|\.cargo|WindowsApps' })
$env:Path = (@($keep) + "$env:USERPROFILE\.cargo\bin" + 'C:\Windows\System32' + 'C:\Windows' + 'C:\Windows\System32\WindowsPowerShell\v1.0' + 'C:\Program Files\Git\cmd') -join ';'
$env:Path > "$env:RUNNER_TEMP\path.txt"
clang --version | Select-Object -First 2
rustup toolchain install stable-x86_64-pc-windows-gnullvm --profile minimal 2>&1 | Select-Object -Last 1
rustup default stable-x86_64-pc-windows-gnullvm 2>&1 | Select-Object -Last 1
