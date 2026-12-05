$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    $previousFlags = $env:RUSTFLAGS
    # GNU runtime contains CRT/import libraries; use the bundled LLD linker.
    $env:RUSTFLAGS = '-C linker=rust-lld -C linker-flavor=ld.lld -C link-self-contained=yes'
    & "$env:USERPROFILE/.cargo/bin/cargo.exe" +stable-gnu build --release --manifest-path rust/Cargo.toml
    if ($LASTEXITCODE -ne 0) { throw 'Rust build failed' }
} finally {
    $env:RUSTFLAGS = $previousFlags
    Pop-Location
}
