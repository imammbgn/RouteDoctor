#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."
build_target=${1:-all}
case "$build_target" in linux|windows|all) ;; *) echo 'Usage: scripts/build.sh [linux|windows|all]' >&2; exit 2 ;; esac
mkdir -p dist

if [ "$build_target" = linux ] || [ "$build_target" = all ]; then
    cargo build --locked --release
    cp target/release/routedoctor dist/routedoctor-linux-amd64
    cp target/release/routedoctor routedoctor.new
    mv -f routedoctor.new routedoctor
fi

if [ "$build_target" = windows ] || [ "$build_target" = all ]; then
    cargo build --locked --release --target x86_64-pc-windows-gnu
    cp target/x86_64-pc-windows-gnu/release/routedoctor.exe dist/routedoctor.exe
    cp dist/routedoctor.exe dist/routedoctor-windows-amd64.exe
fi
