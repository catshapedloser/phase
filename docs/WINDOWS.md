# Phase on Windows, through Ubuntu

Windows can run Ubuntu in a window of its own (Windows calls this WSL). Phase works in there. Step 3 took about 5 minutes on a test machine.

1. Right-click Start, choose **Terminal (Admin)**, and type:

   ```powershell
   wsl --install
   ```

   Restart if Windows asks.

2. Open **Ubuntu** from the Start menu. The first time, it asks you to make up a name and a password. The password stays invisible while you type it.

3. Paste these in the Ubuntu window. The first line matters: in a Windows folder, `git clone` fails.

   ```sh
   cd ~
   sudo apt update && sudo apt install -y git clang cargo
   git clone https://github.com/catshapedloser/phase
   cd phase
   cargo install --locked --force --path crates/phase-cli
   echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.bashrc
   source ~/.bashrc
   ```

4. Check it:

   ```sh
   phasec --version
   ```

To write a program, type `notepad.exe hello.ph`. To see your files in a Windows window, type `explorer.exe .` (with the dot).

If `cargo` says your Rust is too old, your Ubuntu is older than 26.04. Get a newer Rust from [rustup.rs](https://rustup.rs).
