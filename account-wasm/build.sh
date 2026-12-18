#!/bin/sh

set -ex

# Ensure wasm-opt is installed
if ! command -v wasm-opt >/dev/null 2>&1; then
    echo "Installing wasm-opt..."
    npm install -g binaryen@132.0.0
fi

# Change to the account-wasm directory
cd "$(dirname "$0")"

# Create output directories if they don't exist
mkdir -p pkg-controller
mkdir -p pkg-session

# Build account bundle
RUSTFLAGS='-C link-arg=-s -C opt-level=z -C codegen-units=1 -C target-feature=+bulk-memory' \
    wasm-pack build --target bundler --out-dir "$(pwd)/pkg-controller" --release --features "controller_account,wee_alloc"

# Build session bundle
RUSTFLAGS='-C link-arg=-s -C opt-level=z -C codegen-units=1 -C target-feature=+bulk-memory' \
    wasm-pack build --target bundler --out-dir "$(pwd)/pkg-session" --out-name session_wasm --release --features "session_account,wee_alloc"

rm -f pkg-controller/.gitignore
rm -f pkg-session/.gitignore

node --input-type=module <<'NODE'
import { readFileSync } from 'node:fs';

for (const path of ['pkg-controller/account_wasm_bg.wasm', 'pkg-session/session_wasm_bg.wasm']) {
    console.log('Checking WebAssembly compilation:', path);
    await WebAssembly.compile(readFileSync(path));
}
NODE
