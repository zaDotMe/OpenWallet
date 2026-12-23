use crate::models::{Chain, Network};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

#[allow(dead_code)]
pub const SECP_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

pub fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push(HEX_LOWER[(byte >> 4) as usize] as char);
        s.push(HEX_LOWER[(byte & 0xf) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().into()
}

pub fn hash160(b: &[u8]) -> [u8; 20] {
    let s = sha256(b);
    let mut h = Ripemd160::new();
    h.update(s);
    h.finalize().into()
}

pub fn keccak256(b: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(b);
    h.finalize().into()
}

fn sha256d(b: &[u8]) -> [u8; 32] {
    sha256(&sha256(b))
}

// ---------------- base58 ----------------

pub const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// Alfabet base58 milik XRP Ledger - karena itu semua address klasik diawali 'r'.
pub const XRP_ALPHABET: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

pub fn b58encode_alpha(data: &[u8], alphabet: &[u8; 58]) -> String {
    let zeros = data.iter().take_while(|b| **b == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &byte in &data[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) * 256;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut s = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        s.push(alphabet[0] as char);
    }
    for d in digits.iter().rev() {
        s.push(alphabet[*d as usize] as char);
    }
    s
}

pub fn b58encode(data: &[u8]) -> String {
    b58encode_alpha(data, B58)
}

pub fn b58decode_alpha(s: &str, alphabet: &[u8; 58]) -> Option<Vec<u8>> {
    let zero = alphabet[0] as char;
    let zeros = s.chars().take_while(|c| *c == zero).count();
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.chars().skip(zeros) {
        if !c.is_ascii() {
            return None;
        }
        let val = alphabet.iter().position(|b| *b == c as u8)? as u32;
        let mut carry = val;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

pub fn b58decode(s: &str) -> Option<Vec<u8>> {
    b58decode_alpha(s, B58)
}

pub fn b58check(payload: &[u8]) -> String {
    let mut d = payload.to_vec();
    d.extend_from_slice(&sha256d(payload)[..4]);
    b58encode(&d)
}

pub fn b58check_decode(s: &str) -> Option<Vec<u8>> {
    let d = b58decode(s)?;
    if d.len() < 5 {
        return None;
    }
    let (payload, chk) = d.split_at(d.len() - 4);
    if &sha256d(payload)[..4] != chk {
        return None;
    }
    Some(payload.to_vec())
}

pub fn xrp_address(h160: &[u8]) -> String {
    let mut d = vec![0x00];
    d.extend_from_slice(h160);
    d.extend_from_slice(&sha256d(&d)[..4]);
    b58encode_alpha(&d, XRP_ALPHABET)
}

pub fn xrp_valid(a: &str) -> bool {
    match b58decode_alpha(a, XRP_ALPHABET) {
        Some(d) if d.len() == 25 && d[0] == 0 => sha256d(&d[..21])[..4] == d[21..25],
        _ => false,
    }
}

// ---------------- cashaddr (BCH) ----------------

fn cashaddr_polymod(values: &[u8]) -> u64 {
    let gen: [u64; 5] = [0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470];
    let mut chk: u64 = 1;
    for &v in values {
        let b = chk >> 35;
        chk = ((chk & 0x07ffffffff) << 5) ^ v as u64;
        for (i, g) in gen.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn cashaddr_prefix_expand(prefix: &str) -> Vec<u8> {
    let mut v: Vec<u8> = prefix.bytes().map(|c| c & 31).collect();
    v.push(0);
    v
}

pub fn cashaddr_encode(prefix: &str, version: u8, hash: &[u8]) -> String {
    const A: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut raw = vec![version];
    raw.extend_from_slice(hash);
    let payload = convertbits(&raw, 8, 5, true);
    let mut values = cashaddr_prefix_expand(prefix);
    values.extend(&payload);
    values.extend([0u8; 8]);
    let pm = cashaddr_polymod(&values) ^ 1;
    let mut s = String::from(prefix);
    s.push(':');
    for d in &payload {
        s.push(A[*d as usize] as char);
    }
    for i in 0..8 {
        s.push(A[((pm >> (5 * (7 - i))) & 31) as usize] as char);
    }
    s
}

pub fn cashaddr_verify(addr: &str) -> bool {
    let (prefix, payload) = match addr.rsplit_once(':') {
        Some((p, d)) => (p, d),
        None => ("bitcoincash", addr),
    };
    let mut values = cashaddr_prefix_expand(prefix);
    for c in payload.chars() {
        let Some(v) = CHARSET.iter().position(|b| *b == c as u8) else { return false };
        values.push(v as u8);
    }
    values.len() > 8 && cashaddr_polymod(&values) == 1
}

// ---------------- bech32 ----------------
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    let gen: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v as u32;
        for (i, g) in gen.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|c| c & 31));
    v
}

fn convertbits(data: &[u8], from: u32, to: u32, pad: bool) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    let maxv: u32 = (1 << to) - 1;
    for &b in data {
        acc = (acc << from) | b as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad && bits > 0 {
        out.push(((acc << (to - bits)) & maxv) as u8);
    }
    out
}

pub fn segwit_addr(hrp: &str, witver: u8, prog: &[u8], bech32m: bool) -> String {
    if witver > 16 || prog.len() < 2 || prog.len() > 40 || (witver == 0 && prog.len() != 20 && prog.len() != 32) {
        return String::new();
    }
    let data = {
        let mut d = vec![witver];
        d.extend(convertbits(prog, 8, 5, true));
        d
    };
    let mut values = hrp_expand(hrp);
    values.extend(&data);
    values.extend([0, 0, 0, 0, 0, 0]);
    let constant: u32 = if bech32m { 0x2bc830a3 } else { 1 };
    let pm = polymod(&values) ^ constant;
    let mut s = String::from(hrp);
    s.push('1');
    for d in &data {
        s.push(CHARSET[*d as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    s
}

/// bech32 generik (BIP-173) untuk address akun, mis. Cosmos: hrp + hash160.
pub fn bech32_encode(hrp: &str, data: &[u8]) -> String {
    let data5 = convertbits(data, 8, 5, true);
    let mut values = hrp_expand(hrp);
    values.extend(&data5);
    values.extend([0u8; 6]);
    let pm = polymod(&values) ^ 1;
    let mut s = String::from(hrp);
    s.push('1');
    for d in &data5 {
        s.push(CHARSET[*d as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    s
}

/// Verifikasi checksum bech32 (BIP-173) untuk address akun.
pub fn bech32_verify(s: &str) -> bool {
    let Some(pos) = s.rfind('1') else { return false };
    if pos == 0 || pos + 7 > s.len() || s.len() > 90 {
        return false;
    }
    let mut values = hrp_expand(&s[..pos]);
    for c in s[pos + 1..].chars() {
        let Some(v) = CHARSET.iter().position(|b| *b == c as u8) else { return false };
        values.push(v as u8);
    }
    polymod(&values) == 1
}

#[allow(dead_code)]
pub fn bech32_decode(s: &str) -> Option<(String, u8, Vec<u8>)> {
    if !s.is_ascii() || s.len() > 90 {
        return None;
    }
    let pos = s.rfind('1')?;
    let hrp = &s[..pos];
    if hrp.is_empty() || pos + 7 > s.len() {
        return None;
    }
    let data_part = &s[pos + 1..];
    let mut data = Vec::new();
    for c in data_part.chars() {
        data.push(CHARSET.iter().position(|b| *b == c as u8)? as u8);
    }
    let mut values = hrp_expand(hrp);
    values.extend(&data);
    let pm = polymod(&values);
    if data.len() < 7 {
        return None;
    }
    let witver = data[0];
    if witver > 16 {
        return None;
    }
    let expect = if witver == 0 { 1 } else { 0x2bc830a3 };
    if pm != expect {
        return None;
    }
    let prog = convertbits(&data[1..data.len() - 6], 5, 8, false);
    if prog.len() < 2 || prog.len() > 40 || (witver == 0 && prog.len() != 20 && prog.len() != 32) {
        return None;
    }
    // padding harus kanonik (sisa bit nol)
    if convertbits(&prog, 8, 5, true) != data[1..data.len() - 6] {
        return None;
    }
    Some((hrp.to_string(), witver, prog))
}

// ---------------- BIP39 / BIP32 / SLIP-0010 ----------------

pub const HARDENED: u32 = 0x8000_0000;

pub fn bip39_words() -> Vec<&'static str> {
    TON_WORDS.split_whitespace().collect()
}

pub fn bip39_from_entropy(ent: &[u8]) -> Option<String> {
    if !matches!(ent.len(), 16 | 20 | 24 | 28 | 32) {
        return None;
    }
    let words = bip39_words();
    let cs = ent.len() * 8 / 32;
    let mut bits: Vec<bool> = Vec::with_capacity(ent.len() * 8 + cs);
    for b in ent {
        for i in (0..8).rev() {
            bits.push((b >> i) & 1 == 1);
        }
    }
    let h = sha256(ent);
    for i in 0..cs {
        bits.push((h[i / 8] >> (7 - i % 8)) & 1 == 1);
    }
    let mut out = Vec::new();
    for chunk in bits.chunks(11) {
        let mut idx = 0usize;
        for b in chunk {
            idx = (idx << 1) | (*b as usize);
        }
        out.push(words[idx]);
    }
    Some(out.join(" "))
}

pub fn bip39_valid(mnemonic: &str) -> bool {
    let list = bip39_words();
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    if !matches!(words.len(), 12 | 15 | 18 | 21 | 24) {
        return false;
    }
    let mut bits: Vec<bool> = Vec::with_capacity(words.len() * 11);
    for w in &words {
        let Some(idx) = list.iter().position(|x| x == w) else { return false };
        for i in (0..11).rev() {
            bits.push((idx >> i) & 1 == 1);
        }
    }
    let cs = bits.len() / 33;
    let ent_bits = bits.len() - cs;
    let mut ent = vec![0u8; ent_bits / 8];
    for (i, b) in bits.iter().take(ent_bits).enumerate() {
        if *b {
            ent[i / 8] |= 0x80 >> (i % 8);
        }
    }
    let h = sha256(&ent);
    for i in 0..cs {
        if bits[ent_bits + i] != ((h[i / 8] >> (7 - i % 8)) & 1 == 1) {
            return false;
        }
    }
    true
}

pub fn bip39_seed(mnemonic: &str) -> [u8; 64] {
    let normalized = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    let v = pbkdf2_sha512(normalized.as_bytes(), b"mnemonic", 2048, 64);
    let mut s = [0u8; 64];
    s.copy_from_slice(&v);
    s
}

pub fn bip32_child(k: &[u8; 32], c: &[u8; 32], index: u32) -> Option<([u8; 32], [u8; 32])> {
    use k256::elliptic_curve::PrimeField;
    let mut data = Vec::with_capacity(37);
    if index >= HARDENED {
        data.push(0);
        data.extend_from_slice(k);
    } else {
        let (x, y) = secp_pub(k)?;
        data.extend_from_slice(&comp_pub(&x, &y));
    }
    data.extend_from_slice(&index.to_be_bytes());
    let i = hmac_sha512(c, &data);
    let mut il = [0u8; 32];
    il.copy_from_slice(&i[..32]);
    let mut cc = [0u8; 32];
    cc.copy_from_slice(&i[32..]);
    let il_s: Option<k256::Scalar> = k256::Scalar::from_repr(il.into()).into();
    let k_s: Option<k256::Scalar> = k256::Scalar::from_repr((*k).into()).into();
    match (il_s, k_s) {
        (Some(il), Some(ks)) if !bool::from(il.is_zero()) => {
            let child = il + ks;
            if bool::from(child.is_zero()) {
                return None;
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&child.to_repr());
            Some((out, cc))
        }
        _ => None,
    }
}

pub fn slip10_master(seed: &[u8]) -> ([u8; 32], [u8; 32]) {
    let i = hmac_sha512(b"ed25519 seed", seed);
    let mut k = [0u8; 32];
    let mut c = [0u8; 32];
    k.copy_from_slice(&i[..32]);
    c.copy_from_slice(&i[32..]);
    (k, c)
}

pub fn slip10_child(k: &[u8; 32], c: &[u8; 32], index: u32) -> ([u8; 32], [u8; 32]) {
    let idx = index | HARDENED;
    let mut data = Vec::with_capacity(37);
    data.push(0);
    data.extend_from_slice(k);
    data.extend_from_slice(&idx.to_be_bytes());
    let i = hmac_sha512(c, &data);
    let mut nk = [0u8; 32];
    let mut nc = [0u8; 32];
    nk.copy_from_slice(&i[..32]);
    nc.copy_from_slice(&i[32..]);
    (nk, nc)
}

/// BIP39 mnemonic -> private key pada path standar per chain.
pub fn bip39_supported(chain: Chain) -> bool {
    matches!(
        chain,
        Chain::BtcB32
            | Chain::BtcLegacy
            | Chain::BtcTaproot
            | Chain::Eth
            | Chain::Sol
            | Chain::Ton
            | Chain::TonV4
            | Chain::Trx
            | Chain::LtcB32
            | Chain::LtcLegacy
            | Chain::Doge
            | Chain::Cosmos
            | Chain::Xrp
            | Chain::Bch
            | Chain::Kaspa
    )
}

pub fn key_from_bip39(chain: Chain, mnemonic: &str, net: Network) -> Option<[u8; 32]> {
    if !bip39_valid(mnemonic) {
        return None;
    }
    let seed = bip39_seed(mnemonic);
    // SLIP-44: testnet UTXO memakai coin type 1.
    let btc_coin = if net.testnet() { 1 } else { 0 };
    let ltc_coin = if net.testnet() { 1 } else { 2 };
    let doge_coin = if net.testnet() { 1 } else { 3 };
    let path: &[u32] = match chain {
        Chain::BtcB32 => &[84 + HARDENED, btc_coin + HARDENED, HARDENED, 0, 0],
        Chain::BtcLegacy => &[44 + HARDENED, btc_coin + HARDENED, HARDENED, 0, 0],
        Chain::BtcTaproot => &[86 + HARDENED, btc_coin + HARDENED, HARDENED, 0, 0],
        Chain::Eth => &[44 + HARDENED, 60 + HARDENED, HARDENED, 0, 0],
        Chain::Sol => &[44 + HARDENED, 501 + HARDENED, HARDENED, HARDENED],
        Chain::Ton | Chain::TonV4 => &[44 + HARDENED, 607 + HARDENED, HARDENED],
        Chain::Trx => &[44 + HARDENED, 195 + HARDENED, HARDENED, 0, 0],
        Chain::LtcB32 => &[84 + HARDENED, ltc_coin + HARDENED, HARDENED, 0, 0],
        Chain::LtcLegacy => &[44 + HARDENED, ltc_coin + HARDENED, HARDENED, 0, 0],
        Chain::Doge => &[44 + HARDENED, doge_coin + HARDENED, HARDENED, 0, 0],
        Chain::Cosmos => &[44 + HARDENED, 118 + HARDENED, HARDENED, 0, 0],
        Chain::Xrp => &[44 + HARDENED, 144 + HARDENED, HARDENED, 0, 0],
        Chain::Bch => &[44 + HARDENED, 145 + HARDENED, HARDENED, 0, 0],
        Chain::Kaspa => &[44 + HARDENED, 111111 + HARDENED, HARDENED, 0, 0],
    };
    if matches!(chain, Chain::Sol | Chain::Ton | Chain::TonV4) {
        let (mut k, mut c) = slip10_master(&seed);
        for i in path {
            (k, c) = slip10_child(&k, &c, *i);
        }
        Some(k)
    } else {
        let i = hmac_sha512(b"Bitcoin seed", &seed);
        let mut k = [0u8; 32];
        let mut c = [0u8; 32];
        k.copy_from_slice(&i[..32]);
        c.copy_from_slice(&i[32..]);
        for idx in path {
            (k, c) = bip32_child(&k, &c, *idx)?;
        }
        Some(k)
    }
}

// ---------------- keys ----------------

pub fn k_from_hex(s: &str) -> Option<[u8; 32]> {
    let b = from_hex(s)?;
    if b.len() != 32 {
        return None;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&b);
    Some(k)
}

#[allow(dead_code)]
pub fn wif_decode(s: &str) -> Option<[u8; 32]> {
    wif_decode_full(s).map(|(_, _, k)| k)
}

/// (version byte, compressed, key)
pub fn wif_decode_full(s: &str) -> Option<(u8, bool, [u8; 32])> {
    let d = b58check_decode(s)?;
    if d.len() != 34 {
        return None; // hanya WIF compressed
    }
    let compressed = true;
    if d[33] != 1 {
        return None;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&d[1..33]);
    SecretKey::from_slice(&k).ok()?;
    Some((d[0], compressed, k))
}

pub fn wif(prefix: u8, k: &[u8; 32]) -> String {
    let mut d = vec![prefix];
    d.extend_from_slice(k);
    d.push(1);
    b58check(&d)
}

pub fn eip55(addr_hex: &str) -> String {
    let lower = addr_hex.trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase();
    if lower.len() != 40 || !lower.chars().all(|c| c.is_ascii_hexdigit()) {
        return addr_hex.to_string();
    }
    let h = keccak256(lower.as_bytes());
    let hx = to_hex(&h);
    let mut s = String::from("0x");
    for (i, c) in lower.chars().enumerate() {
        if c.is_ascii_alphabetic() && hx.as_bytes().get(i).map(|b| *b >= b'8').unwrap_or(false) {
            s.push(c.to_ascii_uppercase());
        } else {
            s.push(c);
        }
    }
    s
}

/// Validasi address EVM: 40 hex, dan jika mixed-case harus cocok checksum EIP-55.
pub fn eth_address_valid(s: &str) -> bool {
    let h = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if h.len() != 40 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let has_alpha = h.chars().any(|c| c.is_ascii_alphabetic());
    if !has_alpha || h == h.to_ascii_lowercase() || h == h.to_ascii_uppercase() {
        return true;
    }
    eip55(h)[2..] == *h
}

pub fn eth_addr(x: &[u8; 32], y: &[u8; 32]) -> String {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(x);
    buf.extend_from_slice(y);
    let h = keccak256(&buf);
    eip55(&to_hex(&h[12..]))
}

pub fn secp_pub(k: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
    let sk = SecretKey::from_slice(k).ok()?;
    let pk = sk.public_key();
    let ep = pk.to_encoded_point(false);
    let b = ep.as_bytes();
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&b[1..33]);
    y.copy_from_slice(&b[33..65]);
    Some((x, y))
}

pub fn comp_pub(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(33);
    v.push(if y[31] & 1 == 0 { 0x02 } else { 0x03 });
    v.extend_from_slice(x);
    v
}

pub fn bech32_hrp(chain: Chain, net: Network) -> &'static str {
    match chain {
        Chain::BtcB32 | Chain::BtcTaproot => {
            if net.testnet() {
                "tb"
            } else {
                "bc"
            }
        }
        Chain::LtcB32 => {
            if net.testnet() {
                "tltc"
            } else {
                "ltc"
            }
        }
        _ => "bc",
    }
}

pub fn base_for(chain: Chain, net: Network) -> &'static str {
    if !net.testnet() {
        return crate::models::chain_spec(chain).base;
    }
    match chain {
        Chain::BtcB32 => "tb1q",
        Chain::BtcTaproot => "tb1p",
        Chain::BtcLegacy => "m",
        Chain::Ton | Chain::TonV4 => "0Q",
        Chain::LtcB32 => "tltc1q",
        Chain::Bch => "bchtest:q",
        Chain::Kaspa => "kaspadev:",
        Chain::LtcLegacy => "m",
        Chain::Doge => "n",
        _ => crate::models::chain_spec(chain).base,
    }
}

fn p2pkh_version(chain: Chain, net: Network) -> u8 {
    if net.testnet() {
        match chain {
            Chain::BtcLegacy | Chain::LtcLegacy => 0x6f,
            Chain::Doge => 0x71,
            _ => 0x6f,
        }
    } else {
        match chain {
            Chain::BtcLegacy => 0x00,
            Chain::LtcLegacy => 0x30,
            Chain::Doge => 0x1e,
            _ => 0x00,
        }
    }
}

fn p2pkh(ver: u8, h160: &[u8]) -> String {
    let mut d = vec![ver];
    d.extend_from_slice(h160);
    b58check(&d)
}

fn btc_network(net: Network) -> bitcoin::Network {
    match net {
        Network::Mainnet => bitcoin::Network::Bitcoin,
        _ => bitcoin::Network::Testnet, // testnet4 & signet memakai format yang sama
    }
}

/// Address BTC memakai rust-bitcoin (bukan encoding buatan sendiri).
fn btc_address(chain: Chain, x: &[u8; 32], y: &[u8; 32], net: Network) -> Option<String> {
    use bitcoin::secp256k1::Secp256k1;
    let comp = comp_pub(x, y);
    let pk = bitcoin::PublicKey::from_slice(&comp).ok()?;
    let bn = btc_network(net);
    Some(match chain {
        Chain::BtcB32 => bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(pk.inner), bn).to_string(),
        Chain::BtcTaproot => {
            let xonly = bitcoin::XOnlyPublicKey::from_slice(x).ok()?;
            bitcoin::Address::p2tr(&Secp256k1::verification_only(), xonly, None, bn).to_string()
        }
        _ => bitcoin::Address::p2pkh(&pk, bn).to_string(),
    })
}

pub fn btc_wif(k: &[u8; 32], net: Network) -> Option<String> {
    let sk = bitcoin::secp256k1::SecretKey::from_slice(k).ok()?;
    Some(bitcoin::PrivateKey::new(sk, btc_network(net)).to_wif())
}

pub fn address_from_key(chain: Chain, k: &[u8; 32], net: Network) -> Option<String> {
    let (x, y) = secp_pub(k)?;
    address_from_point(chain, &x, &y, net)
}

/// Address dari titik publik yang sudah dihitung (dipakai worker batch).
pub fn address_from_point(chain: Chain, x: &[u8; 32], y: &[u8; 32], net: Network) -> Option<String> {
    let comp = comp_pub(x, y);
    let a = match chain {
        Chain::BtcB32 | Chain::BtcLegacy | Chain::BtcTaproot => return btc_address(chain, x, y, net),
        Chain::Eth => eth_addr(x, y),
        Chain::Trx => {
            let mut buf = Vec::new();
            buf.extend_from_slice(x);
            buf.extend_from_slice(y);
            let h = keccak256(&buf);
            let mut d = vec![0x41];
            d.extend_from_slice(&h[12..]);
            b58check(&d)
        }
        Chain::LtcB32 => segwit_addr(bech32_hrp(chain, net), 0, &hash160(&comp), false),
        Chain::LtcLegacy => p2pkh(p2pkh_version(chain, net), &hash160(&comp)),
        Chain::Doge => p2pkh(p2pkh_version(chain, net), &hash160(&comp)),
        Chain::Cosmos => bech32_encode("cosmos", &hash160(&comp)),
        Chain::Xrp => xrp_address(&hash160(&comp)),
        Chain::Bch => cashaddr_encode(if net.testnet() { "bchtest" } else { "bitcoincash" }, 0, &hash160(&comp)),
        Chain::Kaspa => cashaddr_encode(if net.testnet() { "kaspadev" } else { "kaspa" }, 0, x),
        _ => return None,
    };
    if a.is_empty() {
        None
    } else {
        Some(a)
    }
}

pub fn ed_pub(seed: &[u8; 32]) -> [u8; 32] {
    let sk = ed25519_dalek::SigningKey::from_bytes(seed);
    sk.verifying_key().to_bytes()
}

pub fn sol_address(seed: &[u8; 32]) -> String {
    bs58::encode(ed_pub(seed)).into_string()
}

// Wallet V5R1 (W5) dan V4R2 -- code cell hash & depth dihitung dari BOC resmi.
const W5_CODE_HASH: [u8; 32] = [
    0x20, 0x83, 0x4b, 0x7b, 0x72, 0xb1, 0x12, 0x14, 0x7e, 0x1b, 0x2f, 0xb4, 0x57, 0xb8, 0x4e, 0x74,
    0xd1, 0xa3, 0x0f, 0x04, 0xf7, 0x37, 0xd4, 0xf6, 0x2a, 0x66, 0x8e, 0x95, 0x52, 0xd2, 0xb7, 0x2f,
];
const W5_CODE_DEPTH: u16 = 6;
const WALLET_ID_V5R1_MAINNET: u32 = 2147483409;

const V4_CODE_HASH: [u8; 32] = [
    0xfe, 0xb5, 0xff, 0x68, 0x20, 0xe2, 0xff, 0x0d, 0x94, 0x83, 0xe7, 0xe0, 0xd6, 0x2c, 0x81, 0x7d,
    0x84, 0x67, 0x89, 0xfb, 0x4a, 0xe5, 0x80, 0xc8, 0x78, 0x86, 0x6d, 0x95, 0x9d, 0xab, 0xd5, 0xc0,
];
const V4_CODE_DEPTH: u16 = 7;
const WALLET_ID_V4R2_MAINNET: u32 = 698983191;

struct BitWriter {
    bytes: Vec<u8>,
    bits: usize,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter { bytes: Vec::new(), bits: 0 }
    }
    fn bit(&mut self, b: bool) {
        if self.bits % 8 == 0 {
            self.bytes.push(0);
        }
        if b {
            let i = self.bits / 8;
            self.bytes[i] |= 0x80 >> (self.bits % 8);
        }
        self.bits += 1;
    }
    fn u32(&mut self, v: u32) {
        for i in (0..32).rev() {
            self.bit((v >> i) & 1 == 1);
        }
    }
    fn data(&mut self, d: &[u8]) {
        for b in d {
            for i in (0..8).rev() {
                self.bit((b >> i) & 1 == 1);
            }
        }
    }
    /// selesaikan sel: jika bit tidak kelipatan 8, tambahkan bit 1 lalu nol.
    fn finish(mut self) -> (Vec<u8>, u8) {
        if self.bits % 8 != 0 {
            let i = self.bits / 8;
            self.bytes[i] |= 0x80 >> (self.bits % 8);
        }
        let d2 = ((self.bits / 8) * 2 + if self.bits % 8 != 0 { 1 } else { 0 }) as u8;
        (self.bytes, d2)
    }
}

/// Alamat wallet W5 (StateInit = code W5R1 + data: seqno 0, wallet_id, pubkey).
pub fn ton_address(pubkey: &[u8; 32], net: Network) -> String {
    ton_addr(pubkey, &W5_CODE_HASH, W5_CODE_DEPTH, WALLET_ID_V5R1_MAINNET, true, net)
}

/// Alamat wallet v4r2 (legacy, masih dipakai banyak wallet).
pub fn ton_address_v4(pubkey: &[u8; 32], net: Network) -> String {
    ton_addr(pubkey, &V4_CODE_HASH, V4_CODE_DEPTH, WALLET_ID_V4R2_MAINNET, false, net)
}

fn ton_addr(pubkey: &[u8; 32], code_hash: &[u8; 32], code_depth: u16, wallet_id: u32, v5: bool, net: Network) -> String {
    // data cell
    let mut w = BitWriter::new();
    if v5 {
        w.bit(true); // signature auth allowed (khusus W5)
    }
    w.u32(0); // seqno
    w.u32(wallet_id);
    w.data(pubkey);
    w.bit(false); // plugin dict kosong
    let (data_bytes, data_d2) = w.finish();
    let mut data_repr = vec![0x00u8, data_d2];
    data_repr.extend_from_slice(&data_bytes);
    let data_hash = sha256(&data_repr);

    // StateInit cell: 0 0 1(code) 1(data) 0(library), refs = [code, data]
    // representation: descriptor, data, SEMUA depth refs, lalu SEMUA hash refs
    let mut si = vec![0x02u8, 0x01, 0x34];
    si.extend_from_slice(&code_depth.to_be_bytes());
    si.extend_from_slice(&0u16.to_be_bytes());
    si.extend_from_slice(code_hash);
    si.extend_from_slice(&data_hash);
    let account_id = sha256(&si);

    let mut d = vec![if net.testnet() { 0xD1 } else { 0x51 }, 0x00]; // non-bounceable; testnet flag
    d.extend_from_slice(&account_id);
    let crc = crc16(&d);
    d.extend_from_slice(&crc.to_be_bytes());
    base64_url(&d)
}

pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

pub fn base64_url(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

// ---------------- TON mnemonic (24 kata) ----------------

const TON_WORDS: &str = include_str!("bip39.txt");

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(key).expect("hmac menerima semua key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn pbkdf2_sha512(pass: &[u8], salt: &[u8], iters: u32, out_len: usize) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut out = Vec::with_capacity(out_len);
    let mut block: u32 = 1;
    while out.len() < out_len {
        let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(pass).expect("hmac menerima semua key");
        mac.update(salt);
        mac.update(&block.to_be_bytes());
        let mut u: [u8; 64] = mac.finalize().into_bytes().into();
        let mut t = u;
        for _ in 1..iters {
            let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(pass).expect("hmac menerima semua key");
            mac.update(&u);
            u = mac.finalize().into_bytes().into();
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= *b;
            }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(out_len);
    out
}

/// entropy TON = HMAC-SHA512(key=24 kata, msg=password) sesuai implementasi ton-crypto
fn ton_mnemonic_entropy(phrase: &str) -> [u8; 64] {
    hmac_sha512(phrase.as_bytes(), b"")
}

fn ton_basic_seed_ok(entropy: &[u8; 64]) -> bool {
    pbkdf2_sha512(entropy, b"TON seed version", 390, 1)[0] == 0
}

/// 24 kata -> private key ed25519 (0 jika checksum TON gagal).
pub fn ton_mnemonic_key(phrase: &str) -> Option<[u8; 32]> {
    let n = phrase.split_whitespace().count();
    if n != 24 {
        return None;
    }
    let entropy = ton_mnemonic_entropy(phrase);
    if !ton_basic_seed_ok(&entropy) {
        return None;
    }
    let seed = pbkdf2_sha512(&entropy, b"TON default seed", 100_000, 64);
    let mut k = [0u8; 32];
    k.copy_from_slice(&seed[..32]);
    Some(k)
}

/// Cari 24 kata acak yang lolos checksum TON, kembalikan (phrase, private key).
pub fn ton_mnemonic_try() -> Option<(String, [u8; 32])> {
    let words: Vec<&str> = TON_WORDS.split_whitespace().collect();
    loop {
        let mut phrase = String::with_capacity(24 * 10);
        for i in 0..24 {
            if i > 0 {
                phrase.push(' ');
            }
            let idx = rand::random::<u16>() as usize % words.len();
            phrase.push_str(words[idx]);
        }
        let entropy = ton_mnemonic_entropy(&phrase);
        if ton_basic_seed_ok(&entropy) {
            let seed = pbkdf2_sha512(&entropy, b"TON default seed", 100_000, 64);
            let mut k = [0u8; 32];
            k.copy_from_slice(&seed[..32]);
            return Some((phrase, k));
        }
    }
}

pub fn secret_display(chain: Chain, seed: &[u8; 32]) -> String {
    match chain {
        Chain::Sol => {
            let pubkey = ed_pub(seed);
            let mut full = seed.to_vec();
            full.extend_from_slice(&pubkey);
            format!("seed_hex={} phantom_b58={}", to_hex(seed), bs58::encode(full).into_string())
        }
        Chain::Ton | Chain::TonV4 => format!("seed_hex={} pub_hex={}", to_hex(seed), to_hex(&ed_pub(seed))),
        _ => to_hex(seed),
    }
}

pub fn parse_secret(chain: Chain, input: &str, net: Network) -> Result<String, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("secret kosong".into());
    }
    // mnemonic BIP39 standar (BTC/ETH/SOL)
    let nwords = s.split_whitespace().count();
    if !matches!(chain, Chain::Ton | Chain::TonV4)
        && matches!(nwords, 12 | 15 | 18 | 21 | 24)
        && bip39_supported(chain)
    {
        let phrase = s.split_whitespace().collect::<Vec<_>>().join(" ");
        if !bip39_valid(&phrase) {
            return Err("mnemonic BIP39 tidak valid (kata atau checksum)".into());
        }
        if key_from_bip39(chain, &phrase, net).is_none() {
            return Err("mnemonic tidak bisa diturunkan untuk chain ini".into());
        }
        return Ok(format!("bip39={}", phrase));
    }
    if chain == Chain::Sol {
        if let Ok(d) = bs58::decode(s).into_vec() {
            if d.len() == 64 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&d[..32]);
                if ed_pub(&seed) != d[32..] {
                    return Err("Solana: public key di keypair tidak cocok dengan seed".into());
                }
                return Ok(secret_display(chain, &seed));
            }
            if d.len() == 32 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&d);
                return Ok(secret_display(chain, &seed));
            }
        }
        if let Some(k) = k_from_hex(strip_0x(s)) {
            return Ok(secret_display(chain, &k));
        }
        return Err("Solana: butuh base58 keypair (64 byte) atau seed hex 32 byte".into());
    }    if matches!(chain, Chain::Ton | Chain::TonV4) {
        if s.split_whitespace().count() == 24 {
            let normalized = s.split_whitespace().collect::<Vec<_>>().join(" ");
            if ton_mnemonic_key(&normalized).is_some() {
                return Ok(format!("mnemonic={}", normalized));
            }
            return Err("mnemonic TON tidak valid (checksum 24 kata)".into());
        }
        if let Some(k) = k_from_hex(strip_0x(s)) {
            return Ok(secret_display(chain, &k));
        }
        if let Some(d) = b58decode(s) {
            if d.len() == 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&d);
                return Ok(secret_display(chain, &k));
            }
        }
        return Err("TON: butuh seed hex 32 byte atau base58 32 byte".into());
    }
    // secp256k1 chains
    if let Some(k) = k_from_hex(strip_0x(s)) {
        if SecretKey::from_slice(&k).is_err() {
            return Err("private key di luar range secp256k1".into());
        }
        return Ok(to_hex(&k));
    }
    if let Some((ver, _compressed, k)) = wif_decode_full(s) {
        if !matches!(
            chain,
            Chain::BtcB32 | Chain::BtcLegacy | Chain::BtcTaproot | Chain::LtcB32 | Chain::LtcLegacy | Chain::Doge
        ) {
            return Err("WIF hanya untuk chain Bitcoin, Litecoin, Dogecoin".into());
        }
        let expect = wif_prefix(chain, net);
        if ver != expect {
            return Err(format!(
                "WIF ini untuk chain lain (versi 0x{:02x}, butuh 0x{:02x})",
                ver, expect
            ));
        }
        return Ok(to_hex(&k));
    }
    Err("format tidak dikenali (hex 32 byte atau WIF)".into())
}

fn strip_0x(s: &str) -> &str {
    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s)
}

pub fn key_from_secret(secret: &str) -> Option<[u8; 32]> {
    if let Some(rest) = secret.strip_prefix("mnemonic=") {
        return ton_mnemonic_key(rest);
    }
    if let Some(rest) = secret.strip_prefix("seed_hex=") {
        let hex = rest.split(' ').next()?;
        return k_from_hex(hex);
    }
    if let Some(pos) = secret.find("phantom_b58=") {
        let b58 = &secret[pos + "phantom_b58=".len()..];
        let b58 = b58.split(' ').next()?;
        if let Ok(d) = bs58::decode(b58).into_vec() {
            if d.len() == 64 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&d[..32]);
                if ed_pub(&k) != d[32..] {
                    return None;
                }
                return Some(k);
            }
            if d.len() == 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&d);
                return Some(k);
            }
        }
    }
    if let Some(k) = k_from_hex(strip_0x(secret)) {
        if SecretKey::from_slice(&k).is_err() {
            return None;
        }
        return Some(k);
    }
    if let Ok(d) = bs58::decode(secret).into_vec() {
        if d.len() == 64 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&d[..32]);
            if ed_pub(&k) != d[32..] {
                return None;
            }
            return Some(k);
        }
        if d.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&d);
            return Some(k);
        }
    }
    None
}

pub fn key_for_secret(chain: Chain, secret: &str, net: Network) -> Option<[u8; 32]> {
    if let Some(m) = secret.strip_prefix("bip39=") {
        key_from_bip39(chain, m, net)
    } else {
        key_from_secret(secret)
    }
}

pub fn address_for_secret(chain: Chain, secret: &str, net: Network) -> Option<String> {
    let k = key_for_secret(chain, secret, net)?;
    match chain {
        Chain::Sol => Some(sol_address(&k)),
        Chain::Ton => Some(ton_address(&ed_pub(&k), net)),
        Chain::TonV4 => Some(ton_address_v4(&ed_pub(&k), net)),
        _ => address_from_key(chain, &k, net),
    }
}

pub fn gen_secret(chain: Chain) -> Option<String> {
    match chain {
        Chain::Ton | Chain::TonV4 => ton_mnemonic_try().map(|(phrase, _)| format!("mnemonic={}", phrase)),
        Chain::BtcB32 | Chain::BtcLegacy | Chain::BtcTaproot | Chain::Eth | Chain::Sol => {
            let mut ent = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ent);
            bip39_from_entropy(&ent).map(|m| format!("bip39={}", m))
        }
        _ => loop {
            let mut k = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut k);
            if SecretKey::from_slice(&k).is_ok() {
                return Some(to_hex(&k));
            }
        },
    }
}

pub fn validate_target(chain: Chain, prefix: &str) -> Result<(), String> {
    let spec = crate::models::chain_spec(chain);
    let prefix = if case_sensitive(chain) { prefix.to_string() } else { prefix.to_lowercase() };
    let allowed: &str = match chain {
        Chain::BtcB32 | Chain::BtcTaproot | Chain::LtcB32 | Chain::Cosmos | Chain::Bch | Chain::Kaspa => "qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        Chain::Eth => "0123456789abcdef",
        Chain::Ton | Chain::TonV4 => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        Chain::BtcLegacy | Chain::Trx | Chain::LtcLegacy | Chain::Doge | Chain::Sol => {
            "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        }
        Chain::Xrp => "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz",
    };
    if prefix.is_empty() {
        return Err("prefix kosong".into());
    }
    if let Some(c) = prefix.chars().find(|c| !allowed.contains(*c)) {
        return Err(format!("karakter '{}' tidak valid untuk {}", c, spec.title));
    }
    if matches!(chain, Chain::Ton | Chain::TonV4) {
        if let Some(c) = prefix.chars().next() {
            if !"ABCD".contains(c) {
                return Err("karakter ke-3 alamat TON selalu A/B/C/D - awali prefix dengan salah satunya".into());
            }
        }
    }
    Ok(())
}

pub fn target_for(chain: Chain, prefix: &str, net: Network) -> String {
    target_with_header(chain, base_for(chain, net), prefix, net)
}

/// Header yang bisa dipilih user: TON punya 4 bentuk (bounceable x testnet),
/// chain lain satu bentuk tetap.
pub fn header_choices(chain: Chain, net: Network) -> Vec<&'static str> {
    match chain {
        Chain::Ton | Chain::TonV4 => {
            if net.testnet() {
                vec!["kQ", "0Q"]
            } else {
                vec!["UQ", "EQ"]
            }
        }
        _ => vec![base_for(chain, net)],
    }
}

pub fn target_with_header(chain: Chain, header: &str, prefix: &str, _net: Network) -> String {
    let (header, prefix) = if case_sensitive(chain) {
        (header.to_string(), prefix.to_string())
    } else {
        (header.to_lowercase(), prefix.to_lowercase())
    };
    format!("{}{}", header, prefix)
}

pub fn case_sensitive(chain: Chain) -> bool {
    !matches!(chain, Chain::BtcB32 | Chain::BtcTaproot | Chain::Eth | Chain::LtcB32 | Chain::Cosmos | Chain::Bch | Chain::Kaspa)
}

pub fn wif_prefix(chain: Chain, net: Network) -> u8 {
    if net.testnet() {
        return match chain {
            Chain::Doge => 0xf1,
            _ => 0xef,
        };
    }
    match chain {
        Chain::LtcB32 | Chain::LtcLegacy => 0xb0,
        Chain::Doge => 0x9e,
        _ => 0x80,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k1() -> [u8; 32] {
        let mut k = [0u8; 32];
        k[31] = 1;
        k
    }

    #[test]
    fn bch_cashaddr_matches_legacy() {
        // pasangan legacy/cashaddr untuk kunci yang sama (bitcoinjs-lib + cashaddrjs)
        let d = b58check_decode("1mW6fDEMjKrDHvLvoEsaeLxSCzZBf3Bfg").unwrap();
        assert_eq!(d[0], 0x00);
        let a = cashaddr_encode("bitcoincash", 0, &d[1..21]);
        assert_eq!(a, "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6");
        assert!(cashaddr_verify(&a));
    }

    #[test]
    fn bip39_reference_vectors() {
        // vektor dari library resmi: @cosmjs, xrpl.js, bitcoinjs-lib+cashaddrjs, tronweb
        let m = format!("{}about", "abandon ".repeat(11));
        let cases = [
            (Chain::Cosmos, "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4"),
            (Chain::Xrp, "rHsMGQEkVNJmpGWs8XUBoTBiAAbwxZN5v3"),
            (Chain::Bch, "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"),
            (Chain::LtcB32, "ltc1qjmxnz78nmc8nq77wuxh25n2es7rzm5c2rkk4wh"),
            (Chain::Doge, "DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC"),
            (Chain::Trx, "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"),
            (Chain::Kaspa, "kaspa:qqd6e65yefepe9wk0m9vuxdufxd80sphy67gwwd0vdaumzdt4tc9s3qt0lqeh"),
        ];
        for (chain, want) in cases {
            let secret = format!("bip39={}", m);
            assert_eq!(
                address_for_secret(chain, &secret, Network::Mainnet).as_deref(),
                Some(want),
                "{:?}",
                chain
            );
        }
    }

    #[test]
    fn bech32_bip173_vector() {
        // vektor resmi BIP-173
        assert_eq!(bech32_encode("a", &[]), "a12uel5l");
        assert!(bech32_verify("a12uel5l"));
        assert!(!bech32_verify("a12uel5m"));
    }

    #[test]
    fn btc_native_segwit() {
        assert_eq!(
            address_from_key(Chain::BtcB32, &k1(), Network::Mainnet).unwrap(),
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        );
    }

    #[test]
    fn btc_legacy() {
        assert_eq!(
            address_from_key(Chain::BtcLegacy, &k1(), Network::Mainnet).unwrap(),
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
        );
    }

    #[test]
    fn eth_eip55() {
        assert_eq!(
            address_from_key(Chain::Eth, &k1(), Network::Mainnet).unwrap(),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
    }

    #[test]
    fn wif_roundtrip() {
        let w = wif(0x80, &k1());
        assert_eq!(w, "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
        assert_eq!(wif_decode(&w).unwrap(), k1());
    }

    #[test]
    fn tron_known() {
        assert_eq!(
            address_from_key(Chain::Trx, &k1(), Network::Mainnet).unwrap(),
            "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC"
        );
    }

    #[test]
    fn bech32m_bip350_vector() {
        // BIP350 valid test vector: v1, program = x-coordinate of G
        let prog = from_hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
        assert_eq!(
            segwit_addr("bc", 1, &prog, true),
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
        );
    }

    #[test]
    fn bech32_v0_vector() {
        let prog = from_hex("751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        assert_eq!(segwit_addr("bc", 0, &prog, false), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    }

    #[test]
    fn ed25519_rfc8032() {
        let seed = from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
        let mut s = [0u8; 32];
        s.copy_from_slice(&seed);
        assert_eq!(
            to_hex(&ed_pub(&s)),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
    }

    #[test]
    fn ton_format() {
        let a = ton_address(&[7u8; 32], Network::Mainnet);
        assert!(a.starts_with("UQ"));
        assert_eq!(a.len(), 48);
        let raw = {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(a.as_bytes()).unwrap()
        };
        assert_eq!(raw.len(), 36);
        assert_eq!(crc16(&raw[..34]).to_be_bytes(), raw[34..36]);
    }

    #[test]
    fn ton_w5_vector() {
        // vektor dari @ton/core (wallet_v5r1.code resmi, wallet_id mainnet)
        let seed = from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
        let mut s = [0u8; 32];
        s.copy_from_slice(&seed);
        let pk = ed_pub(&s);
        assert_eq!(ton_address(&pk, Network::Mainnet), "UQCUp64SJJ505dIdcgHDG1oD8JKMLXpQzu5W6lLFdQGtA8kY");
        let seed2 = from_hex("0000000000000000000000000000000000000000000000000000000000000001").unwrap();
        let mut s2 = [0u8; 32];
        s2.copy_from_slice(&seed2);
        assert_eq!(ton_address(&ed_pub(&s2), Network::Mainnet), "UQCcCUPw6Gl_Q9MuCKaOFkqCJAnwNqDO-Tt_y4sIUdpyT6Og");
    }

    #[test]
    fn ton_v4_vector() {
        // vektor dari @ton/ton (wallet v4r2, subwallet_id 698983191)
        let seed = from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
        let mut s = [0u8; 32];
        s.copy_from_slice(&seed);
        assert_eq!(ton_address_v4(&ed_pub(&s), Network::Mainnet), "UQDNrJfJFisuFBrURjgosqcO_fh2K5foNWPzUr7PkC6Ipteq");
        let seed2 = from_hex("0000000000000000000000000000000000000000000000000000000000000001").unwrap();
        let mut s2 = [0u8; 32];
        s2.copy_from_slice(&seed2);
        assert_eq!(ton_address_v4(&ed_pub(&s2), Network::Mainnet), "UQAkxuybaeBflbgYW3vgQvcFgyAQVcLtXZwdrpeLNqzZ0xDZ");
    }

    #[test]
    fn keccak_empty() {
        assert_eq!(
            to_hex(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn taproot_bip86_vector() {
        // m/86'/0'/0'/0/0 dari "abandon x11 about" -> BIP86 test vector
        let k = k_from_hex("41f41d69260df4cf277826a9b65a3717e4eeddbeedf637f212ca096576479361").unwrap();
        assert_eq!(
            address_from_key(Chain::BtcTaproot, &k, Network::Mainnet).unwrap(),
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
        );
    }

    #[test]
    fn ton_mnemonic_roundtrip() {
        let (phrase, key) = ton_mnemonic_try().expect("mnemonic");
        eprintln!("PHRASE={}\nKEY={}", phrase, to_hex(&key));
        assert_eq!(phrase.split_whitespace().count(), 24);
        assert_eq!(ton_mnemonic_key(&phrase).unwrap(), key);
        let norm = parse_secret(Chain::Ton, &phrase, Network::Mainnet).unwrap();
        assert!(norm.starts_with("mnemonic="));
        assert_eq!(
            address_for_secret(Chain::Ton, &norm, Network::Mainnet),
            Some(ton_address(&ed_pub(&key), Network::Mainnet))
        );
    }

    #[test]
    fn bip39_vectors() {
        let ent = [0u8; 16];
        let m = bip39_from_entropy(&ent).unwrap();
        let expected = format!("{}about", "abandon ".repeat(11));
        assert_eq!(m, expected);
        assert!(bip39_valid(&m));
        assert!(!bip39_valid("abandon abandon abandon"));
        let k = key_from_bip39(Chain::BtcB32, &m, Network::Mainnet).unwrap();
        assert_eq!(
            address_from_key(Chain::BtcB32, &k, Network::Mainnet).unwrap(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
    }

    #[test]
    fn bip39_hd_eth_sol() {
        // vektor dari ethers (m/44'/60'/0'/0/0) dan ed25519-hd-key (m/44'/501'/0'/0')
        let m = format!("{}about", "abandon ".repeat(11));
        assert_eq!(
            to_hex(&bip39_seed(&m)),
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
        );
        let k = key_from_bip39(Chain::Eth, &m, Network::Mainnet).unwrap();
        assert_eq!(
            address_from_key(Chain::Eth, &k, Network::Mainnet).unwrap(),
            "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
        );
        let ks = key_from_bip39(Chain::Sol, &m, Network::Mainnet).unwrap();
        assert_eq!(sol_address(&ks), "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk");
    }

    #[test]
    fn testnet_vectors() {
        // vektor dari bitcoinjs-lib (network testnet)
        let k = k1();
        assert_eq!(
            address_from_key(Chain::BtcB32, &k, Network::Testnet).unwrap(),
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        );
        assert_eq!(
            address_from_key(Chain::BtcLegacy, &k, Network::Testnet).unwrap(),
            "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"
        );
        // signet memakai format address yang sama dengan testnet
        assert_eq!(
            address_from_key(Chain::BtcB32, &k, Network::Signet).unwrap(),
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        );
        assert_eq!(
            wif(wif_prefix(Chain::BtcB32, Network::Testnet), &k),
            "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
        );
        // WIF rust-bitcoin harus sama dengan implementasi kita
        assert_eq!(btc_wif(&k, Network::Testnet).unwrap(), wif(0xef, &k));
        // TON testnet memakai tag 0xD1 (prefix 0Q)
        let t = ton_address(&ed_pub(&[7u8; 32]), Network::Testnet);
        assert!(t.starts_with("0Q"), "{}", t);
        // base target ikut jaringan
        assert_eq!(base_for(Chain::BtcB32, Network::Testnet), "tb1q");
        assert_eq!(target_for(Chain::BtcB32, "abc", Network::Testnet), "tb1qabc");
    }

    #[test]
    fn ton_bip39_path() {
        // vektor dari ed25519-hd-key (m/44'/607'/0') + @ton/ton
        let m = format!("{}about", "abandon ".repeat(11));
        let k = key_from_bip39(Chain::Ton, &m, Network::Mainnet).unwrap();
        assert_eq!(to_hex(&k), "b477ef5ed17fb8a2b8faddd7a9835a227243a82c70b190c7af4896155aa7df9f");
        assert_eq!(
            address_for_secret(Chain::Ton, &format!("bip39={}", m), Network::Mainnet).unwrap(),
            "UQBHyu-oZVDHRYQ1-rKlGqpHy5yAqanPBirEQNMNOmfHLtaT"
        );
        assert_eq!(
            address_for_secret(Chain::TonV4, &format!("bip39={}", m), Network::Mainnet).unwrap(),
            "UQAzWZa6nM5mJev91wGc7VCSfBoIsYRqKJpV78N8Add9-RKY"
        );
    }

    #[test]
    fn target_and_validation() {
        assert_eq!(target_for(Chain::BtcB32, "zax", Network::Mainnet), "bc1qzax");
        assert_eq!(target_for(Chain::Eth, "ab", Network::Mainnet), "0xab");
        assert_eq!(target_for(Chain::Ton, "zax", Network::Mainnet), "UQzax");
        assert!(validate_target(Chain::Ton, "zax").is_err());
        assert!(validate_target(Chain::Ton, "Azax").is_ok());
        assert!(validate_target(Chain::BtcB32, "zax").is_ok());
        assert!(validate_target(Chain::BtcB32, "b1x").is_err());
        assert!(validate_target(Chain::Eth, "fff").is_ok());
    }
}
