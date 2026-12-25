#!/bin/sh
# Install ripgrep on a hosted runner. Homebrew has no packages for Intel Macs any more:
# it compiles ripgrep, OpenSSL and CMake there until the job times out.
set -eu
if [ "$RUNNER_OS" != macOS ]; then
    sudo apt-get install -y ripgrep
    exit
fi
version=16.0.0
case "$(uname -m)" in
x86_64)
    target=x86_64-apple-darwin
    digest=aa9183b0e0bfac03c5818895ad18b75001c402d230063898abfe5a58cd413caa
    ;;
arm64)
    target=aarch64-apple-darwin
    digest=5a145656d5067144001bfce6648767fd3254599aa736f1ffdb7fb907760b8ca1
    ;;
*)
    echo "no ripgrep for $(uname -m)" >&2
    exit 1
    ;;
esac
name="ripgrep-$version-$target"
dir="$(mktemp -d "$RUNNER_TEMP/ripgrep.XXXXXX")"
curl -fsSL --proto '=https' --retry 3 -o "$dir/$name.tar.gz" \
    "https://github.com/BurntSushi/ripgrep/releases/download/$version/$name.tar.gz"
echo "$digest  $dir/$name.tar.gz" | shasum -a 256 -c -
tar -xzf "$dir/$name.tar.gz" -C "$dir"
sudo install -m 755 "$dir/$name/rg" /usr/local/bin/rg
rg --version
