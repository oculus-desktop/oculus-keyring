#!/bin/sh
# Builds the library for meson: build.sh <webauthn folder> <cargo target folder> <profile> <output>
set -eu
# meson names the output from its own folder
output=$(realpath -m "$4")
# From the folder itself, so that a package build's .cargo/config.toml there is found
cd "$1"
# The library's own name, which what links to it records
cargo rustc --lib --crate-type cdylib --profile "$3" --target-dir "$2" -- -C link-arg=-Wl,-soname,liboculuswebauthn.so
cp "$2/$3/liboculuswebauthn.so" "$output"
