set -e
cd ~
sudo apt update -qq 2>/dev/null
sudo apt install -y git clang cargo >/dev/null 2>&1
git clone -q https://github.com/catshapedloser/phase
cd phase
time cargo install --locked --force --path crates/phase-cli 2>&1 | tail -4
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.bashrc
