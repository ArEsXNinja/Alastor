@echo off
echo Building Alastor for Windows...
npm run tauri build -- --target x86_64-pc-windows-msvc
echo Build complete! Installer is in src-tauri/target/release/bundle/nsis/
