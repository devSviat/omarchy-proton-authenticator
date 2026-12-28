# Changelog

## Unreleased

- Tested on Omarchy 4.6.2 and 4.6.3: works unchanged.

## 0.1.4 — 2026-12-21

- Fix: Proton Authenticator 1.1.7 (database v5) no longer stores the issuer and account
  labels in cleartext, and every panel showed "Vault format not recognised". The helper
  now reads the labels from the decrypted item, falling back to the cleartext copy that
  records not rewritten since the upgrade still carry. Privacy mode decrypts such items
  for their labels only and still computes at most one code.
- Tested with Proton Authenticator 1.1.7.
- Dependencies: rusqlite 0.44.0 (tests only).

## 0.1.3 — 2026-12-10

- Security: serde_json 1.0.154 → 1.0.157, fixing [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649),
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650) and
  [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659); serde 1.0.230 (1.0.229 was yanked).
- Tested on Omarchy 4.6.1: works unchanged.
- Dependencies: lockfile refreshed (ctutils 0.4.9, getrandom 0.4.4, hybrid-array 0.4.16, r-efi 7.2.0 and others).
- CI: dtolnay/rust-toolchain pinned to its 2026-12-10 master.

## 0.1.2 — 2026-12-07

- Tested on Omarchy 4.6.0 (Qt 6.12.1): works unchanged.
- Dependencies: sha2 0.11.3 (0.11.2 was yanked); lockfile refreshed (cc 1.13.0, memchr 2.8.4).
- CI: Rust 1.100.1, cargo-deny-action 2.1.5, actions/setup-node 7.2.0.

## 0.1.1 — 2026-11-27

- Security: `ctutils` 0.4.3 → 0.4.8, fixing [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385)
  (non-constant-time mask generation; pulled in by `aes-gcm` and `hmac`). The 0.1.0 helper is
  affected; rebuild it with `./install.sh`.
- Works with Omarchy 4.5 on Qt 6.12: the palette is read as `Commons.Color`.
- Dependencies: sha2 0.11.2, zeroize 1.9.2, rusqlite 0.43.0 (tests only), refreshed lockfile.
- CI: Rust 1.100.0, cargo-deny-action 2.1.4, actions/checkout 7.0.1, actions/setup-node 7.1.0.

## 0.1.0 — 2026-10-20

First release.

- Keyboard-driven bar panel for Proton Authenticator TOTP codes: fuzzy search, pinned and recent
  ordering, privacy mode, issuer glyphs, theme-aware styling.
- Hardened Rust helper `pa-helper` that reads the official app's local vault read-only, with no
  SQLite or network at runtime, and copies codes through a detached, self-clearing clipboard holder.
- `install.sh` builds the helper from source with locked dependencies.
