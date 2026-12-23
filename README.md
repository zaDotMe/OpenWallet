# OpenWallet · OpenCode-style Wallet TUI

Wallet multi-chain di terminal, dibuat dengan Rust + ratatui. Desain visual mengikuti
OpenCode TUI: palet gelap `#080808`, panel raised `#141414`, aksen biru `#7699fe`,
logo block glyph, prompt bergaya `┃` rail, spinner braille.

## Fitur

- **Vault terenkripsi** di `~/.ocw/vault.json` (Argon2id 64 MiB + XChaCha20-Poly1305, AAD mengikat metadata entry, tulis atomik + backup `.bak`).
- **11 chain**: Bitcoin (P2WPKH, Legacy, Taproot), EVM (ETH/BSC/Polygon/Base), Solana, Gram/TON (wallet W5 & v4r2), Tron, Litecoin (2 format), Dogecoin.
- **Import WIF / private key / seed / mnemonic** per chain (WIF divalidasi per chain; BIP39 untuk BTC/ETH/SOL dengan path standar; TON 24 kata).
- **Wallet otomatis**: generate kunci acak (mnemonic BIP39 untuk BTC/ETH/SOL, mnemonic TON untuk TON).
- **Vanity finder** multi-thread: BTC/ETH/LTC/DOGE/TRX pakai point-addition batch (cepat), TON mendukung mode mnemonic yang bisa diimpor Tonkeeper.
- **Buka explorer/NFT di browser** dari address terpilih.
- Dukungan **mouse** (klik menu, wallet, chain, field; scroll daftar).
- Tema gelap/terang (`Ctrl+T`), panic hook yang memulihkan terminal.

Catatan: jaringan TON berganti nama tokennya menjadi **Gram** (Juni 2026). Alamat wallet
diturunkan dari StateInit wallet W5R1 / v4r2 dan diverifikasi terhadap `@ton/core`/`@ton/ton`.

App ini adalah **pengelola kunci & address** (vault) dengan pengiriman transaksi **khusus testnet**.
`Ctrl+N` berpindah jaringan (mainnet → testnet4 → signet), dan `t` di vault membuka dialog kirim;
di mainnet aksi itu ditolak. Tersedia untuk BTC (rust-bitcoin), ETH Sepolia, SOL Devnet,
Gram/TON Testnet (W5 & v4r2), TRX Nile, LTC & DOGE Testnet.

⚠ Hasil vanity ditulis (termasuk secret) ke `ocw_found.txt` di folder aktif dalam bentuk plaintext.
Pindahkan dananya, lalu hapus file itu.

## Build & jalan

```powershell
cd D:\oc-wallet
cargo build --release
.\target\release\ocw.exe
```

Toolchain: `stable-x86_64-pc-windows-gnu` (rustup override di folder proyek ini).

## Keys

| Tombol | Aksi |
|---|---|
| `enter` / `n` | buka vault / mulai |
| `i` | import WIF / private key / mnemonic |
| `a` | wallet otomatis (generate address acak) |
| `v` | vanity finder |
| `↑↓` / `j k` | pilih wallet / menu |
| mouse | klik menu, wallet, chain, field; scroll daftar |
| `s` | tampil/sembunyi secret |
| `c` / `y` | copy address / secret (clipboard dibersihkan otomatis 30 dtk) |
| `o` | buka explorer / NFT di browser |
| `l` | kunci vault |
| `d` | hapus wallet (`y` = ya, enter = batal) |
| `tab` | ganti field |
| `← →` | ubah chain / threads |
| `esc` | kembali / stop |
| `ctrl+m` | mode mnemonic TON (default) vs raw key |
| `ctrl+k` | buat notebook Colab (`colab_vanity.ipynb`) |
| `ctrl+t` | ganti tema |
| `alt+s` | tampilkan secret di dialog import |
| `ctrl+c` | keluar langsung |
| `q` | keluar (tekan 2x dalam 2 detik) |

## Format import

| Chain | Yang diterima |
|---|---|
| BTC / LTC / DOGE | hex 32 byte, WIF (prefix harus cocok), atau mnemonic BIP39 (BTC) |
| EVM / Tron | hex 32 byte (`0x` opsional), mnemonic BIP39 (EVM) |
| Solana | base58 keypair (64/32 byte, pubkey diverifikasi), seed hex, atau mnemonic BIP39 |
| TON | 24 kata mnemonic TON, seed hex 32 byte, atau base58 32 byte |

## Tes

```powershell
cargo test
```

40 tes jalan (8 di-ignore: live broadcast/RPC dan speed probe): vektor resmi BIP84/BIP86/BIP350,
BIP39/BIP44/BIP32/SLIP-0010, EIP-55, WIF, TRON, Ed25519 RFC 8032, TON CRC + alamat W5/v4r2 + mnemonic
(vektor `@ton/core`, `@ton/crypto`, `@ton/ton`), BOC parser/hash, roundtrip + stabilitas salt +
penolakan vault korup, render semua layar termasuk 1x1/5x3/10x5, navigasi keyboard, klik mouse,
notebook Colab, dan pencarian vanity BTC/SOL.
