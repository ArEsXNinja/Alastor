#!/bin/bash
echo "Building Alastor for Linux (AppImage & Deb)..."
npm run tauri build -- --target x86_64-unknown-linux-gnu
echo "Build complete! Artifacts are in src-tauri/target/release/bundle/"
