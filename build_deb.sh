#!/usr/bin/env bash
set -e
PKG="jorma-afc_1.0.0_all"
rm -rf "$PKG"
mkdir -p "$PKG/DEBIAN" "$PKG/usr/local/bin" "$PKG/opt/jorma"
cat << 'CTRL' > "$PKG/DEBIAN/control"
Package: jorma-afc
Version: 1.0.0
Section: utils
Priority: optional
Architecture: all
Depends: python3, python3-cryptography, python3-mnemonic
Maintainer: jormapablo <founder@jorma.local>
Description: Jorma African Coins (AFC) Cryptographic Terminal Wallet
 Send and receive African Coins (AFC) on the Jorma Ed25519 ledger from Kali Linux.
CTRL
cp jorma_cli.py "$PKG/opt/jorma/jorma_cli.py"
chmod +x "$PKG/opt/jorma/jorma_cli.py"
cat << 'BIN' > "$PKG/usr/local/bin/jorma"
#!/bin/bash
exec python3 /opt/jorma/jorma_cli.py "$@"
BIN
chmod +x "$PKG/usr/local/bin/jorma"
dpkg-deb --build "$PKG"
rm -rf "$PKG"
echo "[+] Built $PKG.deb — install anywhere on Kali with: sudo apt install ./$PKG.deb"
