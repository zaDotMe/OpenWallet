# Contributing

Terima kasih sudah mau berkontribusi ke OpenWallet!

## Menambah atau memperbaiki bahasa

UI memakai file JSON di `locales/`. English (`en.json`) adalah default dan sumber
key yang sah.

1. Fork repo dan clone.
2. Salin `locales/en.json` menjadi `locales/<kode>.json` (mis. `fr.json`, `es.json`, `zh.json`).
3. Terjemahkan **value**-nya saja - jangan ubah key.
4. Validasi JSON-nya: `python -m json.tool locales/fr.json > /dev/null`.
5. Daftarkan kode bahasa di `src/i18n.rs` (`enum Lang`) bila belum ada.
6. Buka Pull Request.

Saat ini yang didukung di UI: **English** (default) dan **Bahasa Indonesia**.

## Kode

- `cargo test` harus lulus.
- Ikuti gaya yang ada (Rust 2021, ratatui).
- Jangan pernah commit secret, vault, atau file hasil vanity (`ocw_found.txt`).

## Melaporkan bug

Sertakan: langkah reproduksi, versi (`ocw --version` belum ada - sebutkan commit),
OS, dan output error. Untuk masalah keamanan, jangan buka issue publik - hubungi
pemilik repo secara pribadi.
