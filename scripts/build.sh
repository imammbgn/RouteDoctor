#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."
build_target=${1:-all}
case "$build_target" in linux|windows|all) ;; *) echo 'Usage: scripts/build.sh [linux|windows|all]' >&2; exit 2 ;; esac
mkdir -p dist

if [ "$build_target" = linux ] || [ "$build_target" = all ]; then
    cargo build --locked --release
    elf_header=$(od -An -tx1 -N6 target/release/routedoctor | tr -d ' \n')
    case "$elf_header" in 7f454c46010[12]|7f454c46020[12]) ;; *) echo 'Linux build did not produce an ELF executable' >&2; exit 1 ;; esac
    set -- $(od -An -tu1 -j18 -N2 target/release/routedoctor)
    case "$elf_header" in *01) machine=$(($1 + 256 * $2)) ;; *02) machine=$(($2 + 256 * $1)) ;; esac
    case "$elf_header:$machine" in
        7f454c460201:62) arch=amd64 ;;
        7f454c460201:183) arch=arm64 ;;
        *) arch="elf-$machine-${elf_header#7f454c46}" ;;
    esac
    cp target/release/routedoctor "dist/routedoctor-linux-$arch"
    cp target/release/routedoctor routedoctor.new
    mv -f routedoctor.new routedoctor
fi

if [ "$build_target" = windows ] || [ "$build_target" = all ]; then
    cargo build --locked --release --target x86_64-pc-windows-gnu
    cp target/x86_64-pc-windows-gnu/release/routedoctor.exe dist/routedoctor.exe
    cp dist/routedoctor.exe dist/routedoctor-windows-amd64.exe
fi
