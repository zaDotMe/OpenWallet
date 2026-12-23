<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <img src="assets/hero-light.svg" width="100%" alt="OpenWallet">
</picture>

[![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![ratatui](https://img.shields.io/badge/TUI-ratatui-7699fe)](https://ratatui.rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D4?logo=windows&logoColor=white)](https://github.com/zaDotMe/OpenWallet)
[![Release](https://img.shields.io/badge/release-v0.2.0-9ee77a)](https://github.com/zaDotMe/OpenWallet/releases/tag/v0.2.0)

**Vault multi-chain di terminal: kunci tetap di tanganmu.**
Tanpa akun · tanpa cloud · tanpa browser

</div>

OpenWallet adalah wallet manager berbasis TUI yang dibangun dengan Rust + ratatui. Satu vault
terenkripsi untuk 11 chain, vanity address finder multithread, info wallet on-chain, dan
pengiriman transaksi testnet (dan mainnet dengan guardrail) lewat API publik.

## ✨ Fitur

| | |
|---|---|
| 🔐 **Vault lokal** | Argon2id 64 MiB + XChaCha20-Poly1305, tulis atomik + backup |
| ⛓️ **13 chain** | BTC (3 format), EVM, SOL, Gram/TON (W5 & v4r2), TRX, LTC (2), DOGE, Cosmos, XRP, BCH, Kaspa |
| 📥 **Import fleksibel** | WIF, private key hex, seed, mnemonic BIP39, mnemonic TON 24 kata |
| 🔤 **Mnemonic per kata** | `F4`: satu field per kata bernomor, spasi pindah, backspace mundur, `F2` 12/24 |
| ✨ **Vanity finder** | Multithread, batch point-addition, mode raw / mnemonic |
| 📊 **Info wallet** | Saldo, NFT, domain, dan riwayat transaksi dari API publik |
| 📡 **Kirim** | Testnet semua chain; mainnet BTC/EVM/TON/TRX/LTC/DOGE dengan konfirmasi `y` |
| ⚙️ **Settings** | `,` - bahasa, tema, jaringan, threads, endpoint |
| 🖱️ **Mouse penuh** | Klik menu, wallet, chain, field, scroll daftar |
| 🎨 **Tema** | Gelap/terang seketika dengan `Ctrl+T` |
| 🌐 **i18n** | English (default) & Indonesia; terjemahan komunitas di `locales/` |

## 🚀 Mulai cepat (Windows)

```powershell
cargo build --release
.\target\release\ocw.exe
```

1. `enter` → buat vault (password minimal 8 karakter - **lupa password = dana hilang**).
2. `Ctrl+N` → pindah jaringan: mainnet → testnet4 → signet.
3. `i` import wallet · `a` wallet otomatis · `v` vanity finder.
4. Pilih wallet → `t` untuk kirim (testnet) → `r` untuk muat info on-chain.

## ⛓️ Chain & format import

| Chain | Address | Import |
|---|---|---|
| Bitcoin P2WPKH / Legacy / Taproot | `bc1q…` / `1…` / `bc1p…` | hex, WIF, BIP39 |
| Ethereum / EVM | `0x…` | hex, BIP39 |
| Solana | base58 | base58 64/32 B, seed hex, BIP39 |
| Gram/TON W5 & v4r2 | `UQ…` (mainnet) / `0Q…` (testnet) | 24 kata TON, seed hex, base58 32 B |
| Tron | `T…` | hex |
| Litecoin / Legacy | `ltc1q…` / `L…` | hex, WIF |
| Dogecoin | `D…` | hex, WIF |

WIF harus cocok dengan chain dan jaringan · BIP39 12/15/18/21/24 kata untuk BTC/ETH/SOL.

## 📡 Kirim transaksi (testnet)

Hanya di testnet/signet. `t` di vault → isi tujuan, jumlah, fee → **Enter** (review) →
**`y`/Enter lagi** untuk broadcast. `o` membuka explorer setelah txid muncul.

BTC · ETH Sepolia · SOL Devnet · Gram/TON · TRX Nile · LTC · DOGE

> [!WARNING]
> Mainnet diizinkan dengan banner merah + konfirmasi `y` (Enter tidak cukup). Tetap: aplikasi ini belum diaudit - uji dulu dengan nominal kecil.

## ✨ Vanity address

`v` di menu utama. `Ctrl+M` untuk ganti mode:

- **raw key** - cepat; hasil berupa WIF/hex/seed mentah.
- **mnemonic** - lebih lambat; hasil 24 kata yang bisa diimpor wallet (BIP39 untuk BTC/ETH/SOL, mnemonic TON untuk TON).

> [!WARNING]
> Hasil vanity ditulis plaintext (termasuk secret) ke `ocw_found.txt`. Pindahkan dananya lalu hapus file itu.

<details>
<summary><b>Keys lengkap</b></summary>

| Tombol | Aksi |
|---|---|
| `enter` / `n` | buka vault / mulai |
| `i` | import WIF / private key / mnemonic |
| `a` | wallet otomatis (generate address acak) |
| `v` | vanity finder |
| `s` | tampil/sembunyi secret |
| `c` / `y` | copy address / secret |
| `o` | buka explorer / NFT di browser |
| `t` | kirim (testnet/mainnet dengan guard) |
| `T` | kirim NFT ERC-721 (EVM) |
| `F3` | mode watch-only di dialog import |
| `r` | muat ulang info wallet |
| `l` | kunci vault |
| `d` | hapus wallet (`y` = ya) |
| `ctrl+n` | ganti jaringan |
| `F2` | lupa password: pindahkan vault lama, buat baru |
| `ctrl+g` | mode mnemonic |
| `ctrl+g` | mode mnemonic |
| `ctrl+k` | buat notebook Colab |
| `ctrl+t` | ganti tema |
| `q` | keluar (2x dalam 2 detik) |

</details>

<details>
<summary><b>Keamanan & penyimpanan</b></summary>

- Vault: `~/.ocw/vault.json` (Argon2id 64 MiB/t=3/p=1 + XChaCha20-Poly1305; parameter KDF disimpan di header; AAD mengikat metadata entry).
- Backup otomatis: `vault.json.bak` (ciphertext versi sebelumnya).
- Secret di clipboard dibersihkan otomatis setelah 30 detik (best effort) dan saat lock/keluar.
- Auto-lock setelah 5 menit tanpa aktivitas.
- Lupa password: `F2` memindahkan vault lama ke `vault.json.old-<waktu>` lalu membuat vault baru; vault lama tetap tidak bisa dibuka tanpa password-nya.
- Kunci yang pernah muncul di chat/log harus dianggap bocor.
- Binary Windows belum di-code-sign.

</details>

## 🧪 Tes

```powershell
cargo test
```

47 tes jalan (+9 live/print yang di-ignore): vektor resmi BIP84/BIP86/BIP350, BIP39/BIP44/BIP32/SLIP-0010,
EIP-55, WIF, TRON, Ed25519 RFC 8032, TON W5/v4r2/mnemonic (`@ton/core`, `@ton/crypto`, `@ton/ton`),
BOC parser, enkripsi vault, render TUI 1x1, 5x3, 10x5, 20x6, 30x10, 100x32, mouse, dan vanity BTC/SOL.

<div align="center">

**[Release v0.2.0](https://github.com/zaDotMe/OpenWallet/releases/tag/v0.2.0)** · **[Semua repository](https://github.com/zaDotMe?tab=repositories)**

<sub>Cirebon, ID · Rust & Go · dibuat dengan OpenWallet + ratatui</sub>

</div>
