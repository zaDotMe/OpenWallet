//! Transaksi testnet untuk semua chain:
//! - BTC Legacy (P2PKH) & Taproot (P2TR) via rust-bitcoin
//! - ETH Sepolia (EIP-155 legacy RLP)
//! - SOL Devnet (SystemProgram::Transfer)
//! - TRX Nile (unsigned tx dari TronGrid + local ECDSA sign)
//! - LTC Testnet (chain.so v3 + rust-bitcoin)
//! - DOGE Testnet (bitcore API + rust-bitcoin)
//! - TON/Gram Testnet (V4R2 & W5R1 BoC + toncenter)
use crate::crypto;
use crate::models::{Chain, Network};
use crate::tx::{self, Utxo};
use base64::Engine;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, TapTweak};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::{
    absolute::LockTime, transaction::Version, Amount, EcdsaSighashType, OutPoint, PublicKey,
    ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Txid, Witness,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::str::FromStr;

// =====================================================================
//  HTTP HELPERS
// =====================================================================
fn http_get(url: &str) -> Result<String, String> {
    let resp = ureq::get(url)
        .set("User-Agent", "openwallet/0.1")
        .call()
        .map_err(|e| format!("GET gagal: {}", e))?;
    resp.into_string().map_err(|e| e.to_string())
}

fn http_post_json(url: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
    let resp = ureq::post(url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "openwallet/0.1")
        .send_string(&body.to_string())
        .map_err(|e| match e {
            ureq::Error::Status(code, r) => {
                format!("HTTP {}: {}", code, r.into_string().unwrap_or_default().trim())
            }
            other => format!("POST gagal: {}", other),
        })?;
    let txt = resp.into_string().map_err(|e| e.to_string())?;
    serde_json::from_str(&txt).map_err(|e| format!("JSON tidak valid: {}", e))
}

// =====================================================================
//  DECIMAL PARSER (generic, 10^decimals)
// =====================================================================
pub fn parse_units(s: &str, decimals: usize) -> Result<u128, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("jumlah kosong".into());
    }
    let (int, frac) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    if int.is_empty() && frac.is_empty() {
        return Err("jumlah kosong".into());
    }
    if frac.len() > decimals {
        return Err(format!("maksimal {} desimal", decimals));
    }
    let int_val: u128 = if int.is_empty() {
        0
    } else {
        int.parse().map_err(|_| "jumlah tidak valid")?
    };
    let mut frac_s = frac.to_string();
    while frac_s.len() < decimals {
        frac_s.push('0');
    }
    let frac_val: u128 = if frac_s.is_empty() {
        0
    } else {
        frac_s.parse().map_err(|_| "jumlah tidak valid")?
    };
    let scale = 10u128
        .checked_pow(decimals as u32)
        .ok_or("desimal terlalu besar")?;
    int_val
        .checked_mul(scale)
        .and_then(|v| v.checked_add(frac_val))
        .ok_or_else(|| "jumlah terlalu besar".into())
}

// =====================================================================
//  UNIT & EXPLORER HELPERS
// =====================================================================
pub fn unit_label(chain: Chain) -> &'static str {
    match chain {
        Chain::BtcB32 | Chain::BtcLegacy | Chain::BtcTaproot => "BTC",
        Chain::Eth => "ETH",
        Chain::Sol => "SOL",
        Chain::Ton | Chain::TonV4 => "TON",
        Chain::Trx => "TRX",
        Chain::LtcB32 | Chain::LtcLegacy => "LTC",
        Chain::Doge => "DOGE",
        Chain::Cosmos => "ATOM",
        Chain::Xrp => "XRP",
        Chain::Bch => "BCH",
        Chain::Kaspa => "KAS",
    }
}

pub fn default_fee_label(chain: Chain) -> (&'static str, &'static str) {
    match chain {
        Chain::BtcB32 | Chain::BtcLegacy | Chain::BtcTaproot => ("2", "sat/vB"),
        Chain::Eth => ("1", "gwei"),
        Chain::Sol => ("5000", "lamport"),
        Chain::Ton | Chain::TonV4 => ("0.01", "TON"),
        Chain::Trx => ("0", "auto"),
        Chain::LtcB32 | Chain::LtcLegacy => ("2", "lit/vB"),
        Chain::Doge => ("1", "DOGE"),
        Chain::Cosmos => ("0.0025", "ATOM"),
        Chain::Xrp => ("12", "drop"),
        Chain::Bch => ("2", "sat/vB"),
        Chain::Kaspa => ("10", "sompi"),
    }
}

pub fn tx_explorer_url(chain: Chain, txid: &str, net: Network) -> String {
    match chain {
        Chain::BtcB32 | Chain::BtcLegacy | Chain::BtcTaproot => match net {
            Network::Mainnet => format!("https://mempool.space/tx/{}", txid),
            Network::Signet => format!("https://mempool.space/signet/tx/{}", txid),
            Network::Testnet => format!("https://mempool.space/testnet4/tx/{}", txid),
        },
        Chain::Eth => format!("https://sepolia.etherscan.io/tx/{}", txid),
        Chain::Sol => format!("https://solscan.io/tx/{}?cluster=devnet", txid),
        Chain::Ton | Chain::TonV4 => format!("https://testnet.tonviewer.com/transaction/{}", txid),
        Chain::Trx => format!("https://nile.tronscan.org/#/transaction/{}", txid),
        Chain::LtcB32 | Chain::LtcLegacy => {
            format!("https://chain.so/tx/{}/{}", if net.testnet() { "LTCTEST" } else { "LTC" }, txid)
        }
        Chain::Doge => format!("https://chain.so/tx/{}/{}", if net.testnet() { "DOGETEST" } else { "DOGE" }, txid),
        Chain::Cosmos => {
            if net.testnet() {
                format!("https://explorer.theta-testnet.polypore.xyz/transactions/{}", txid)
            } else {
                format!("https://www.mintscan.io/cosmos/tx/{}", txid)
            }
        }
        Chain::Xrp => {
            if net.testnet() {
                format!("https://test.bithomp.com/explorer/{}", txid)
            } else {
                format!("https://xrpscan.com/tx/{}", txid)
            }
        }
        Chain::Bch => {
            if net.testnet() {
                format!("https://blockchair.com/bitcoin-cash/testnet/transaction/{}", txid)
            } else {
                format!("https://blockchair.com/bitcoin-cash/transaction/{}", txid)
            }
        }
        Chain::Kaspa => {
            if net.testnet() {
                format!("https://explorer-tn10.kaspa.org/txs/{}", txid)
            } else {
                format!("https://explorer.kaspa.org/txs/{}", txid)
            }
        }
    }
}

// =====================================================================
//  DISPATCHER (TESTNET ONLY)
// =====================================================================
pub fn send_testnet(
    chain: Chain,
    k: &[u8; 32],
    from: &str,
    to: &str,
    amount_str: &str,
    fee_str: &str,
    net: Network,
) -> Result<String, String> {
    validate_destination(chain, to, net)?;
    match chain {
        Chain::BtcB32 => {
            let sats = tx::btc_to_sats(amount_str)?;
            let fr = fee_u64(fee_str, 1, 200, "sat/vB")?;
            tx::send(k, from, to, sats, fr, net)
        }
        Chain::BtcLegacy => {
            let sats = tx::btc_to_sats(amount_str)?;
            let fr = fee_u64(fee_str, 1, 200, "sat/vB")?;
            send_btc_legacy(k, from, to, sats, fr, net)
        }
        Chain::BtcTaproot => {
            let sats = tx::btc_to_sats(amount_str)?;
            let fr = fee_u64(fee_str, 1, 200, "sat/vB")?;
            send_btc_taproot(k, from, to, sats, fr, net)
        }
        Chain::Eth => {
            let wei = parse_units(amount_str, 18)?;
            let gas_gwei = if fee_str.trim().is_empty() || fee_str.trim() == "0" {
                0
            } else {
                let g = parse_units(fee_str, 9)?;
                if g > 500_000_000_000 {
                    return Err("gas price terlalu tinggi (maks 500 gwei)".into());
                }
                g
            };
            send_eth(k, from, to, wei, gas_gwei, net)
        }
        Chain::Sol => {
            let lamports = parse_units(amount_str, 9)?;
            if lamports > u64::MAX as u128 {
                return Err("jumlah terlalu besar".into());
            }
            send_sol(k, to, lamports as u64, net)
        }
        Chain::Trx => {
            let sun = parse_units(amount_str, 6)?;
            if sun > u64::MAX as u128 {
                return Err("jumlah terlalu besar".into());
            }
            send_trx(k, from, to, sun as u64, net)
        }
        Chain::LtcB32 | Chain::LtcLegacy => {
            let lits = tx::btc_to_sats(amount_str)?;
            let fr = fee_u64(fee_str, 1, 200, "lit/vB")?;
            send_ltc(chain, k, from, to, lits, fr, net)
        }
        Chain::Doge => {
            let koinu = tx::btc_to_sats(amount_str)?;
            let fee = tx::btc_to_sats(if fee_str.trim().is_empty() { "1" } else { fee_str })?;
            send_doge(k, from, to, koinu, fee, net)
        }
        Chain::Cosmos => Err("kirim Cosmos belum didukung di versi ini".into()),
        Chain::Xrp => Err("kirim XRP belum didukung di versi ini".into()),
        Chain::Bch => Err("kirim BCH belum didukung di versi ini".into()),
        Chain::Kaspa => Err("kirim Kaspa belum didukung di versi ini".into()),
        Chain::Ton | Chain::TonV4 => {
            let nano = parse_units(amount_str, 9)?;
            if nano > u64::MAX as u128 {
                return Err("jumlah terlalu besar".into());
            }
            send_ton(chain, k, from, to, nano as u64, net)
        }
    }
}

/// Validasi address tujuan (checksum & jaringan) sebelum transaksi.
pub fn validate_destination(chain: Chain, addr: &str, net: Network) -> Result<(), String> {
    let a = addr.trim();
    if a.is_empty() {
        return Err("address tujuan kosong".into());
    }
    match chain {
        Chain::BtcB32 | Chain::BtcLegacy | Chain::BtcTaproot => {
            if crate::tx::address_to_script(a).is_none() {
                return Err("address BTC tidak valid".into());
            }
            let n = crate::tx::effective_network(a, net);
            if n != net {
                return Err(format!("address BTC ini {}, mode {}", n.label(), net.label()));
            }
        }
        Chain::Eth => {
            if !crypto::eth_address_valid(a) {
                return Err("address ETH tidak valid (hex 20 byte / checksum EIP-55 salah)".into());
            }
        }
        Chain::Sol => {
            let d = bs58::decode(a).into_vec().map_err(|_| "address SOL harus base58")?;
            if d.len() != 32 {
                return Err("address SOL harus 32 byte".into());
            }
        }
        Chain::Ton | Chain::TonV4 => {
            let (_, _, _, testnet) = ton_parse_friendly(a)?;
            if !a.contains(':') && testnet != net.testnet() {
                return Err(format!(
                    "address TON ini {}, mode {}",
                    if testnet { "testnet" } else { "mainnet" },
                    net.label()
                ));
            }
        }
        Chain::Trx => {
            let d = crypto::b58check_decode(a).ok_or("address TRON tidak valid")?;
            if d.len() != 21 || d[0] != 0x41 {
                return Err("address TRON tidak valid".into());
            }
        }
        Chain::LtcB32 | Chain::LtcLegacy | Chain::Doge => {
            if crypto::b58check_decode(a).is_none() && crypto::bech32_decode(a).is_none() {
                return Err("address LTC/DOGE tidak valid".into());
            }
        }
        Chain::Cosmos => {
            if !a.starts_with(crypto::base_for(chain, net)) || !crypto::bech32_verify(a) {
                return Err("address Cosmos tidak valid (cosmos1... bech32)".into());
            }
        }
        Chain::Xrp => {
            if !crypto::xrp_valid(a) {
                return Err("address XRP tidak valid (checksum/base58 Ripple)".into());
            }
        }
        Chain::Bch => {
            if !crypto::cashaddr_verify(a) && crypto::b58check_decode(a).is_none() {
                return Err("address BCH tidak valid (cashaddr/legacy)".into());
            }
        }
        Chain::Kaspa => {
            if !a.starts_with("kaspa:") || !crypto::cashaddr_verify(a) {
                return Err("address Kaspa tidak valid (kaspa:...) ".into());
            }
        }
    }
    Ok(())
}

fn fee_u64(s: &str, min: u64, max: u64, unit: &str) -> Result<u64, String> {
    let v: u64 = s.trim().parse().map_err(|_| format!("fee harus angka ({})", unit))?;
    if v < min || v > max {
        return Err(format!("fee {} di luar batas {}-{} {}", v, min, max, unit));
    }
    Ok(v)
}

// =====================================================================
//  BTC LEGACY (P2PKH) & TAPROOT (P2TR)
// =====================================================================
fn select_utxos(utxos: &[Utxo], amount: u64, fee_rate: u64, in_vbytes: u64, out_vbytes: u64) -> Result<(Vec<Utxo>, u64, u64), String> {
    let mut chosen = Vec::new();
    let mut total = 0u64;
    for u in utxos.iter().filter(|u| u.value > 0) {
        chosen.push(u.clone());
        total += u.value;
        let fee = (10 + in_vbytes * chosen.len() as u64 + out_vbytes * 2) * fee_rate;
        if total >= amount + fee {
            return Ok((chosen, total, fee));
        }
    }
    if chosen.is_empty() {
        return Err("tidak ada UTXO terkonfirmasi di address ini".into());
    }
    let fee_no_change = (10 + in_vbytes * chosen.len() as u64 + out_vbytes) * fee_rate;
    if total >= amount + fee_no_change {
        return Ok((chosen, total, fee_no_change));
    }
    Err(format!("saldo kurang: punya {} sat, butuh {} sat + fee", total, amount))
}

pub fn build_p2pkh_tx(
    k: &[u8; 32],
    from_script: &ScriptBuf,
    to_script: &ScriptBuf,
    amount: u64,
    fee_rate: u64,
    utxos: &[Utxo],
    dust: u64,
) -> Result<String, String> {
    if amount < dust {
        return Err(format!("jumlah terlalu kecil (dust < {})", dust));
    }
    let (chosen, total, fee) = select_utxos(utxos, amount, fee_rate, 148, 34)?;
    let mut outputs = vec![TxOut { value: Amount::from_sat(amount), script_pubkey: to_script.clone() }];
    let change = total.saturating_sub(amount + fee);
    if change >= dust {
        outputs.push(TxOut { value: Amount::from_sat(change), script_pubkey: from_script.clone() });
    }
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: chosen
            .iter()
            .map(|u| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_str(&crypto::to_hex(&u.txid)).unwrap(),
                    vout: u.vout,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(k).map_err(|_| "private key tidak valid")?;
    let pk = PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk));
    let pk_bytes = pk.to_bytes();
    let sighashes: Vec<_> = {
        let cache = SighashCache::new(&tx);
        (0..chosen.len())
            .map(|i| cache.legacy_signature_hash(i, from_script, EcdsaSighashType::All.to_u32()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    for (i, sh) in sighashes.iter().enumerate() {
        let msg = Message::from_digest(sh.to_byte_array());
        let sig = bitcoin::ecdsa::Signature {
            signature: secp.sign_ecdsa(&msg, &sk),
            sighash_type: EcdsaSighashType::All,
        };
        let sig_bytes = sig.serialize();
        let mut ss = Vec::with_capacity(sig_bytes.len() + pk_bytes.len() + 2);
        ss.push(sig_bytes.len() as u8);
        ss.extend_from_slice(&sig_bytes);
        ss.push(pk_bytes.len() as u8);
        ss.extend_from_slice(&pk_bytes);
        tx.input[i].script_sig = ScriptBuf::from_bytes(ss);
    }
    Ok(serialize_hex(&tx))
}

pub fn build_taproot_tx(
    k: &[u8; 32],
    from_script: &ScriptBuf,
    to_script: &ScriptBuf,
    amount: u64,
    fee_rate: u64,
    utxos: &[Utxo],
) -> Result<String, String> {
    if amount < 330 {
        return Err("jumlah terlalu kecil (dust < 330 sat)".into());
    }
    let (chosen, total, fee) = select_utxos(utxos, amount, fee_rate, 58, 43)?;
    let mut outputs = vec![TxOut { value: Amount::from_sat(amount), script_pubkey: to_script.clone() }];
    let change = total.saturating_sub(amount + fee);
    if change >= 330 {
        outputs.push(TxOut { value: Amount::from_sat(change), script_pubkey: from_script.clone() });
    }
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: chosen
            .iter()
            .map(|u| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_str(&crypto::to_hex(&u.txid)).unwrap(),
                    vout: u.vout,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let prevouts_vec: Vec<TxOut> = chosen
        .iter()
        .map(|u| TxOut { value: Amount::from_sat(u.value), script_pubkey: from_script.clone() })
        .collect();
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(k).map_err(|_| "private key tidak valid")?;
    let kp = Keypair::from_secret_key(&secp, &sk);
    let tweaked = kp.tap_tweak(&secp, None);
    let sighashes: Vec<_> = {
        let mut cache = SighashCache::new(&tx);
        let prev = Prevouts::All(&prevouts_vec);
        (0..chosen.len())
            .map(|i| cache.taproot_key_spend_signature_hash(i, &prev, TapSighashType::Default))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    for (i, sh) in sighashes.iter().enumerate() {
        let msg = Message::from_digest(sh.to_byte_array());
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &tweaked.to_keypair());
        tx.input[i].witness = Witness::from_slice(&[sig.serialize().as_slice()]);
    }
    Ok(serialize_hex(&tx))
}

fn send_btc_legacy(k: &[u8; 32], from: &str, to: &str, sats: u64, fee_rate: u64, selected: Network) -> Result<String, String> {
    let from_s = ScriptBuf::from_bytes(tx::address_to_script(from).ok_or("address asal tidak valid")?);
    let to_s = ScriptBuf::from_bytes(tx::address_to_script(to).ok_or("address tujuan tidak valid")?);
    let net = tx::effective_network(from, selected);
    let utxos = tx::fetch_utxos_net(from, selected)?;
    let raw = build_p2pkh_tx(k, &from_s, &to_s, sats, fee_rate, &utxos, 546)?;
    tx::broadcast(&raw, net)
}

fn send_btc_taproot(k: &[u8; 32], from: &str, to: &str, sats: u64, fee_rate: u64, selected: Network) -> Result<String, String> {
    let from_s = ScriptBuf::from_bytes(tx::address_to_script(from).ok_or("address asal tidak valid")?);
    let to_s = ScriptBuf::from_bytes(tx::address_to_script(to).ok_or("address tujuan tidak valid")?);
    let net = tx::effective_network(from, selected);
    let utxos = tx::fetch_utxos_net(from, selected)?;
    let raw = build_taproot_tx(k, &from_s, &to_s, sats, fee_rate, &utxos)?;
    tx::broadcast(&raw, net)
}

// =====================================================================
//  ETH / EVM (SEPOLIA, EIP-155)
// =====================================================================
const SEPOLIA_RPC: &str = "https://ethereum-sepolia-rpc.publicnode.com";
const MAINNET_RPC: &str = "https://ethereum-rpc.publicnode.com";
const SEPOLIA_CHAIN_ID: u64 = 11_155_111;
const MAINNET_CHAIN_ID: u64 = 1;

fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return vec![b[0]];
    }
    let mut out = Vec::new();
    if b.len() <= 55 {
        out.push(0x80 + b.len() as u8);
    } else {
        let lb = b.len().to_be_bytes();
        let len_b = strip_leading_zeros(&lb);
        out.push(0xb7 + len_b.len() as u8);
        out.extend_from_slice(len_b);
    }
    out.extend_from_slice(b);
    out
}

fn rlp_u128(v: u128) -> Vec<u8> {
    if v == 0 {
        return rlp_bytes(&[]);
    }
    let be = v.to_be_bytes();
    rlp_bytes(strip_leading_zeros(&be))
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = Vec::new();
    for it in items {
        payload.extend_from_slice(it);
    }
    let mut out = Vec::new();
    if payload.len() <= 55 {
        out.push(0xc0 + payload.len() as u8);
    } else {
        let lb = payload.len().to_be_bytes();
        let len_b = strip_leading_zeros(&lb);
        out.push(0xf7 + len_b.len() as u8);
        out.extend_from_slice(len_b);
    }
    out.extend_from_slice(&payload);
    out
}

fn strip_leading_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[i..]
}

pub fn build_eth_tx(
    k: &[u8; 32],
    to_hex_addr: &str,
    nonce: u64,
    gas_price: u128,
    gas_limit: u64,
    value_wei: u128,
    chain_id: u64,
    data: &[u8],
) -> Result<String, String> {
    let to_clean = to_hex_addr.trim().trim_start_matches("0x").trim_start_matches("0X");
    let to_bytes = crypto::from_hex(to_clean).ok_or("address ETH tujuan tidak valid")?;
    if to_bytes.len() != 20 {
        return Err("address ETH harus 20 byte (0x + 40 hex)".into());
    }
    let unsigned = rlp_list(&[
        rlp_u128(nonce as u128),
        rlp_u128(gas_price),
        rlp_u128(gas_limit as u128),
        rlp_bytes(&to_bytes),
        rlp_u128(value_wei),
        rlp_bytes(data),
        rlp_u128(chain_id as u128),
        rlp_u128(0),
        rlp_u128(0),
    ]);
    let digest = crypto::keccak256(&unsigned);
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(k).map_err(|_| "private key tidak valid")?;
    let msg = Message::from_digest(digest);
    let rsig = secp.sign_ecdsa_recoverable(&msg, &sk);
    let (rec_id, compact) = rsig.serialize_compact();
    let v = chain_id as u128 * 2 + 35 + rec_id.to_i32() as u128;
    let r = strip_leading_zeros(&compact[..32]);
    let s = strip_leading_zeros(&compact[32..64]);
    let signed = rlp_list(&[
        rlp_u128(nonce as u128),
        rlp_u128(gas_price),
        rlp_u128(gas_limit as u128),
        rlp_bytes(&to_bytes),
        rlp_u128(value_wei),
        rlp_bytes(data),
        rlp_u128(v),
        rlp_bytes(r),
        rlp_bytes(s),
    ]);
    Ok(format!("0x{}", crypto::to_hex(&signed)))
}

/// Data ERC-721 `safeTransferFrom(address,address,uint256)`.
pub fn erc721_transfer_data(from: &str, to: &str, token_id: u128) -> Result<Vec<u8>, String> {
    let pad = |a: &str| -> Result<[u8; 32], String> {
        let clean = a.trim().trim_start_matches("0x").trim_start_matches("0X");
        let b = crypto::from_hex(clean).ok_or("address tidak valid")?;
        if b.len() != 20 {
            return Err("address harus 20 byte".into());
        }
        let mut out = [0u8; 32];
        out[12..].copy_from_slice(&b);
        Ok(out)
    };
    let mut d = vec![0x42, 0x84, 0x2e, 0x0e];
    d.extend(pad(from)?);
    d.extend(pad(to)?);
    let mut id = [0u8; 32];
    id[16..].copy_from_slice(&token_id.to_be_bytes());
    d.extend(id);
    Ok(d)
}

pub fn send_eth_nft(
    k: &[u8; 32],
    from: &str,
    contract: &str,
    to: &str,
    token_id: u128,
    gas_gwei: u128,
    net: Network,
) -> Result<String, String> {
    if !crypto::eth_address_valid(contract) || !crypto::eth_address_valid(to) {
        return Err("address kontrak/tujuan tidak valid".into());
    }
    let nonce = parse_hex_u128(&eth_rpc(net, "eth_getTransactionCount", serde_json::json!([from, "pending"]))?)? as u64;
    let gas_price = if gas_gwei == 0 {
        parse_hex_u128(&eth_rpc(net, "eth_gasPrice", serde_json::json!([]))?)?
    } else {
        gas_gwei
    };
    if gas_price > 500_000_000_000 {
        return Err("gas price terlalu tinggi (maks 500 gwei)".into());
    }
    let data = erc721_transfer_data(from, to, token_id)?;
    let chain_id = if net.testnet() { SEPOLIA_CHAIN_ID } else { MAINNET_CHAIN_ID };
    let raw = build_eth_tx(k, contract, nonce, gas_price, 100_000, 0, chain_id, &data)?;
    let res = eth_rpc(net, "eth_sendRawTransaction", serde_json::json!([raw]))?;
    res.as_str().map(|s| s.to_string()).ok_or_else(|| "txhash kosong".into())
}

fn eth_rpc(net: Network, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let url = crate::models::endpoint("OCW_ETH_RPC", if net.testnet() { SEPOLIA_RPC } else { MAINNET_RPC });
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let resp = http_post_json(&url, &body)?;
    if let Some(err) = resp.get("error") {
        return Err(format!("RPC ETH error: {}", err));
    }
    resp.get("result").cloned().ok_or_else(|| "RPC ETH tanpa result".into())
}

fn parse_hex_u128(v: &serde_json::Value) -> Result<u128, String> {
    let s = v.as_str().ok_or("nilai hex tidak valid")?.trim_start_matches("0x");
    if s.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(s, 16).map_err(|_| "gagal parse hex".into())
}

fn send_eth(k: &[u8; 32], from: &str, to: &str, value_wei: u128, gas_gwei: u128, net: Network) -> Result<String, String> {
    let nonce = parse_hex_u128(&eth_rpc(net, "eth_getTransactionCount", serde_json::json!([from, "pending"]))?)? as u64;
    let gas_price = if gas_gwei == 0 {
        parse_hex_u128(&eth_rpc(net, "eth_gasPrice", serde_json::json!([]))?)?
    } else {
        gas_gwei
    };
    if gas_price > 500_000_000_000 {
        return Err("gas price terlalu tinggi (maks 500 gwei)".into());
    }
    let chain_id = if net.testnet() { SEPOLIA_CHAIN_ID } else { MAINNET_CHAIN_ID };
    let raw = build_eth_tx(k, to, nonce, gas_price, 21_000, value_wei, chain_id, &[])?;
    let res = eth_rpc(net, "eth_sendRawTransaction", serde_json::json!([raw]))?;
    res.as_str().map(|s| s.to_string()).ok_or_else(|| "txhash kosong".into())
}

// =====================================================================
//  SOL (DEVNET)
// =====================================================================
const SOL_DEVNET_RPC: &str = "https://api.devnet.solana.com";
const SOL_MAINNET_RPC: &str = "https://api.mainnet-beta.solana.com";

fn compact_u16(mut v: usize, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

pub fn build_sol_transfer(seed: &[u8; 32], to_b58: &str, lamports: u64, blockhash_b58: &str) -> Result<String, String> {
    let from_pub = crypto::ed_pub(seed);
    let to_vec = bs58::decode(to_b58.trim()).into_vec().map_err(|_| "address Solana tujuan tidak valid")?;
    if to_vec.len() != 32 {
        return Err("address Solana harus 32 byte".into());
    }
    let bh_vec = bs58::decode(blockhash_b58.trim()).into_vec().map_err(|_| "blockhash tidak valid")?;
    if bh_vec.len() != 32 {
        return Err("blockhash harus 32 byte".into());
    }
    let mut msg = Vec::new();
    // header: num_req_sigs=1, num_ro_signed=0, num_ro_unsigned=1
    msg.extend_from_slice(&[1, 0, 1]);
    // 3 account keys: from, to, system_program (all zeroes)
    compact_u16(3, &mut msg);
    msg.extend_from_slice(&from_pub);
    msg.extend_from_slice(&to_vec);
    msg.extend_from_slice(&[0u8; 32]);
    // recent blockhash
    msg.extend_from_slice(&bh_vec);
    // 1 instruction: SystemProgram::Transfer (index 2, disc=u32_le(2), lamports=u64_le)
    compact_u16(1, &mut msg);
    msg.push(2); // program_id_index
    compact_u16(2, &mut msg);
    msg.extend_from_slice(&[0, 1]); // from, to
    compact_u16(12, &mut msg);
    msg.extend_from_slice(&2u32.to_le_bytes());
    msg.extend_from_slice(&lamports.to_le_bytes());

    let sk = SigningKey::from_bytes(seed);
    let sig = sk.sign(&msg).to_bytes();

    let mut wire = Vec::with_capacity(1 + 64 + msg.len());
    compact_u16(1, &mut wire);
    wire.extend_from_slice(&sig);
    wire.extend_from_slice(&msg);
    Ok(base64::engine::general_purpose::STANDARD.encode(wire))
}

fn sol_rpc(net: Network, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let url = crate::models::endpoint("OCW_SOL_RPC", if net.testnet() { SOL_DEVNET_RPC } else { SOL_MAINNET_RPC });
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let resp = http_post_json(&url, &body)?;
    if let Some(err) = resp.get("error") {
        return Err(format!("RPC SOL error: {}", err));
    }
    resp.get("result").cloned().ok_or_else(|| "RPC SOL tanpa result".into())
}

fn send_sol(seed: &[u8; 32], to: &str, lamports: u64, net: Network) -> Result<String, String> {
    let bh = sol_rpc(net, "getLatestBlockhash", serde_json::json!([{"commitment": "finalized"}]))?;
    let blockhash = bh["value"]["blockhash"]
        .as_str()
        .ok_or("blockhash tidak ditemukan")?;
    let tx_b64 = build_sol_transfer(seed, to, lamports, blockhash)?;
    let res = sol_rpc(net, "sendTransaction", serde_json::json!([tx_b64, {"encoding": "base64"}]))?;
    res.as_str().map(|s| s.to_string()).ok_or_else(|| "signature kosong".into())
}

// =====================================================================
//  TRX (NILE TESTNET) — unsigned tx dari API publik, sign lokal!
// =====================================================================
const TRON_NILE: &str = "https://nile.trongrid.io";
const TRON_MAINNET: &str = "https://api.trongrid.io";

pub fn sign_tron_txid(k: &[u8; 32], txid_hex: &str) -> Result<String, String> {
    let txid = crypto::from_hex(txid_hex.trim()).ok_or("txID tidak valid")?;
    if txid.len() != 32 {
        return Err("txID harus 32 byte".into());
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&txid);
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(k).map_err(|_| "private key tidak valid")?;
    let msg = Message::from_digest(digest);
    let rsig = secp.sign_ecdsa_recoverable(&msg, &sk);
    let (rec_id, compact) = rsig.serialize_compact();
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&compact);
    out[64] = rec_id.to_i32() as u8;
    Ok(crypto::to_hex(&out))
}

fn send_trx(k: &[u8; 32], from: &str, to: &str, sun: u64, net: Network) -> Result<String, String> {
    let base = crate::models::endpoint("OCW_TRON_API", if net.testnet() { TRON_NILE } else { TRON_MAINNET });
    let req = serde_json::json!({
        "owner_address": from,
        "to_address": to,
        "amount": sun,
        "visible": true,
    });
    let mut unsigned = http_post_json(&format!("{}/wallet/createtransaction", base), &req)?;
    if let Some(err) = unsigned.get("Error") {
        return Err(format!("Tron create gagal: {}", err));
    }
    let txid = unsigned["txID"]
        .as_str()
        .ok_or("txID tidak ada di respons Tron")?
        .to_string();
    // jangan blind-sign: txID harus sha256 dari raw_data_hex yang dikirim server
    let raw_data = unsigned["raw_data_hex"].as_str().ok_or("raw_data_hex tidak ada")?;
    let raw_bytes = crypto::from_hex(raw_data).ok_or("raw_data_hex tidak valid")?;
    let digest: [u8; 32] = Sha256::digest(&raw_bytes).into();
    if crypto::to_hex(&digest) != txid {
        return Err("txID Tron tidak cocok dengan raw_data (server tidak tepercaya)".into());
    }
    let sig_hex = sign_tron_txid(k, &txid)?;
    unsigned["signature"] = serde_json::json!([sig_hex]);
    let res = http_post_json(&format!("{}/wallet/broadcasttransaction", base), &unsigned)?;
    if res["result"].as_bool().unwrap_or(false) {
        Ok(res["txid"].as_str().unwrap_or(&txid).to_string())
    } else {
        Err(format!("Tron broadcast ditolak: {}", res))
    }
}

// =====================================================================
//  LTC TESTNET (chain.so v3) & DOGE TESTNET (bitcore API)
// =====================================================================
fn alt_script(chain: Chain, addr: &str) -> Result<ScriptBuf, String> {
    if let Some((hrp, witver, prog)) = crypto::bech32_decode(addr) {
        if (matches!(chain, Chain::LtcB32 | Chain::LtcLegacy) && (hrp == "tltc" || hrp == "ltc")) {
            let mut s = vec![if witver == 0 { 0x00 } else { 0x50 + witver }, prog.len() as u8];
            s.extend(prog);
            return Ok(ScriptBuf::from_bytes(s));
        }
        return Err("HRP bech32 tidak cocok".into());
    }
    let d = crypto::b58check_decode(addr).ok_or("address tidak valid")?;
    if d.len() != 21 {
        return Err("panjang address salah".into());
    }
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(&d[1..]);
    s.extend_from_slice(&[0x88, 0xac]);
    Ok(ScriptBuf::from_bytes(s))
}

fn build_p2wpkh_alt_tx(
    k: &[u8; 32],
    from_script: &ScriptBuf,
    to_script: &ScriptBuf,
    amount: u64,
    fee_rate: u64,
    utxos: &[Utxo],
) -> Result<String, String> {
    let (chosen, total, fee) = select_utxos(utxos, amount, fee_rate, 68, 31)?;
    let mut outputs = vec![TxOut { value: Amount::from_sat(amount), script_pubkey: to_script.clone() }];
    let change = total.saturating_sub(amount + fee);
    if change >= 546 {
        outputs.push(TxOut { value: Amount::from_sat(change), script_pubkey: from_script.clone() });
    }
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: chosen
            .iter()
            .map(|u| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_str(&crypto::to_hex(&u.txid)).unwrap(),
                    vout: u.vout,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(k).map_err(|_| "private key tidak valid")?;
    let pk = PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk));
    let sighashes: Vec<_> = {
        let mut cache = SighashCache::new(&tx);
        (0..chosen.len())
            .map(|i| cache.p2wpkh_signature_hash(i, from_script, Amount::from_sat(chosen[i].value), EcdsaSighashType::All))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    for (i, sh) in sighashes.iter().enumerate() {
        let msg = Message::from_digest(sh.to_byte_array());
        let sig = bitcoin::ecdsa::Signature { signature: secp.sign_ecdsa(&msg, &sk), sighash_type: EcdsaSighashType::All };
        tx.input[i].witness = Witness::p2wpkh(&sig, &pk.inner);
    }
    Ok(serialize_hex(&tx))
}

fn fetch_sochain_utxos(net_code: &str, addr: &str) -> Result<Vec<Utxo>, String> {
    let url = format!("https://chain.so/api/v3/unspent_outputs/{}/{}", net_code, addr);
    let txt = http_get(&url)?;
    let v: serde_json::Value = serde_json::from_str(&txt).map_err(|e| format!("JSON utxo gagal: {}", e))?;
    let arr = v["data"]["outputs"]
        .as_array()
        .ok_or_else(|| format!("utxo {} tidak tersedia: {}", net_code, txt.chars().take(120).collect::<String>()))?;
    let mut out = Vec::new();
    for item in arr {
        let txid_s = item["hash"].as_str().or_else(|| item["txid"].as_str()).unwrap_or("");
        let raw = match crypto::from_hex(txid_s) {
            Some(r) if r.len() == 32 => r,
            _ => continue,
        };
        let mut t = [0u8; 32];
        t.copy_from_slice(&raw);
        let vout = item["index"].as_u64().or_else(|| item["output_no"].as_u64()).unwrap_or(0) as u32;
        let val_s = item["value"].as_str().unwrap_or("0");
        let value = parse_units(val_s, 8).unwrap_or(0) as u64;
        if value > 0 {
            out.push(Utxo { txid: t, vout, value });
        }
    }
    Ok(out)
}

fn send_ltc(chain: Chain, k: &[u8; 32], from: &str, to: &str, lits: u64, fee_rate: u64, net: Network) -> Result<String, String> {
    let netcode = if net.testnet() { "LTCTEST" } else { "LTC" };
    let from_s = alt_script(chain, from)?;
    let to_s = alt_script(chain, to)?;
    let utxos = fetch_sochain_utxos(netcode, from)?;
    let raw = if chain == Chain::LtcB32 {
        build_p2wpkh_alt_tx(k, &from_s, &to_s, lits, fee_rate, &utxos)?
    } else {
        build_p2pkh_tx(k, &from_s, &to_s, lits, fee_rate, &utxos, 546)?
    };
    let resp = http_post_json(
        &format!("https://chain.so/api/v3/broadcast_transaction/{}", netcode),
        &serde_json::json!({ "tx_hex": raw }),
    )?;
    resp["data"]["tx_hash"]
        .as_str()
        .or_else(|| resp["data"]["txid"].as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("LTC broadcast ditolak: {}", resp))
}

fn send_doge(k: &[u8; 32], from: &str, to: &str, koinu: u64, fee_koinu: u64, net: Network) -> Result<String, String> {
    let npath = if net.testnet() { "testnet" } else { "mainnet" };
    let from_s = alt_script(Chain::Doge, from)?;
    let to_s = alt_script(Chain::Doge, to)?;
    let txt = http_get(&format!("https://api.bitcore.io/api/DOGE/{}/address/{}/?unspent=true", npath, from))?;
    let arr: Vec<serde_json::Value> = serde_json::from_str(&txt).map_err(|e| format!("JSON DOGE gagal: {}", e))?;
    let mut utxos = Vec::new();
    for item in arr {
        let txid_s = item["mintTxid"].as_str().unwrap_or("");
        let raw = match crypto::from_hex(txid_s) {
            Some(r) if r.len() == 32 => r,
            _ => continue,
        };
        let mut t = [0u8; 32];
        t.copy_from_slice(&raw);
        let vout = item["mintIndex"].as_u64().unwrap_or(0) as u32;
        let value = item["value"].as_u64().unwrap_or(0);
        if value > 0 {
            utxos.push(Utxo { txid: t, vout, value });
        }
    }
    if utxos.is_empty() {
        return Err("tidak ada UTXO di address DOGE testnet ini".into());
    }
    let mut chosen = Vec::new();
    let mut total = 0u64;
    for u in utxos {
        total += u.value;
        chosen.push(u);
        if total >= koinu + fee_koinu {
            break;
        }
    }
    if total < koinu + fee_koinu {
        return Err(format!("saldo DOGE kurang: {} koinu", total));
    }
    let mut outputs = vec![TxOut { value: Amount::from_sat(koinu), script_pubkey: to_s }];
    let change = total - koinu - fee_koinu;
    if change >= 100_000 {
        outputs.push(TxOut { value: Amount::from_sat(change), script_pubkey: from_s.clone() });
    }
    let mut tx = Transaction {
        version: Version::ONE,
        lock_time: LockTime::ZERO,
        input: chosen
            .iter()
            .map(|u| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_str(&crypto::to_hex(&u.txid)).unwrap(),
                    vout: u.vout,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(k).map_err(|_| "private key tidak valid")?;
    let pk = PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk));
    let pk_bytes = pk.to_bytes();
    let sighashes: Vec<_> = {
        let cache = SighashCache::new(&tx);
        (0..chosen.len())
            .map(|i| cache.legacy_signature_hash(i, &from_s, EcdsaSighashType::All.to_u32()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    for (i, sh) in sighashes.iter().enumerate() {
        let msg = Message::from_digest(sh.to_byte_array());
        let sig = bitcoin::ecdsa::Signature {
            signature: secp.sign_ecdsa(&msg, &sk),
            sighash_type: EcdsaSighashType::All,
        };
        let sig_bytes = sig.serialize();
        let mut ss = Vec::with_capacity(sig_bytes.len() + pk_bytes.len() + 2);
        ss.push(sig_bytes.len() as u8);
        ss.extend_from_slice(&sig_bytes);
        ss.push(pk_bytes.len() as u8);
        ss.extend_from_slice(&pk_bytes);
        tx.input[i].script_sig = ScriptBuf::from_bytes(ss);
    }
    let raw = serialize_hex(&tx);
    let resp = http_post_json(
        &format!("https://api.bitcore.io/api/DOGE/{}/tx/send", npath),
        &serde_json::json!({ "rawTx": raw }),
    )?;
    resp["txid"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| format!("DOGE broadcast ditolak: {}", resp))
}

// =====================================================================
//  TON / GRAM TESTNET (V4R2 minimal cell + BoC)
// =====================================================================
const TON_TESTNET: &str = "https://testnet.toncenter.com/api/v2";
const TON_MAINNET: &str = "https://toncenter.com/api/v2";

#[derive(Clone)]
struct Cell {
    bits: Vec<u8>,
    bit_len: usize,
    refs: Vec<Cell>,
}

impl Cell {
    fn new() -> Self {
        Cell { bits: Vec::new(), bit_len: 0, refs: Vec::new() }
    }
    /// Parse satu root cell dari Bag of Cells (format BOC standar).
    fn from_boc(data: &[u8]) -> Result<Cell, String> {
        if data.len() < 12 || data[..4] != [0xb5, 0xee, 0x9c, 0x72] {
            return Err("magic BOC salah".into());
        }
        let flags = data[4];
        let size = (flags & 7) as usize;
        let has_idx = flags & 0x80 != 0;
        let mut pos = 5usize;
        let off_bytes = data[pos] as usize;
        pos += 1;
        let rd = |pos: &mut usize, n: usize| -> u64 {
            let mut v = 0u64;
            for _ in 0..n {
                v = (v << 8) | data[*pos] as u64;
                *pos += 1;
            }
            v
        };
        let n_cells = rd(&mut pos, size) as usize;
        let n_roots = rd(&mut pos, size) as usize;
        let _absent = rd(&mut pos, size);
        let _tot = rd(&mut pos, off_bytes);
        let mut roots = Vec::new();
        for _ in 0..n_roots {
            roots.push(rd(&mut pos, size) as usize);
        }
        if has_idx {
            pos += n_cells * off_bytes;
        }
        let mut raw: Vec<(Vec<u8>, usize, Vec<usize>)> = Vec::with_capacity(n_cells);
        for _ in 0..n_cells {
            let d1 = data[pos];
            let d2 = data[pos + 1];
            pos += 2;
            let nrefs = (d1 & 7) as usize;
            let nbytes = (d2 / 2 + d2 % 2) as usize;
            let body = data[pos..pos + nbytes].to_vec();
            pos += nbytes;
            let mut bit_len = (d2 / 2) as usize * 8;
            if d2 % 2 == 1 {
                let last = *body.last().unwrap_or(&0);
                bit_len += if last == 0 { 0 } else { 7 - last.trailing_zeros() as usize };
            }
            let mut refs = Vec::new();
            for _ in 0..nrefs {
                refs.push(rd(&mut pos, size) as usize);
            }
            raw.push((body, bit_len, refs));
        }
        fn build(idx: usize, raw: &[(Vec<u8>, usize, Vec<usize>)], memo: &mut Vec<Option<Cell>>) -> Cell {
            if let Some(c) = &memo[idx] {
                return c.clone();
            }
            let (body, bit_len, refs) = &raw[idx];
            let cell = Cell {
                bits: body.clone(),
                bit_len: *bit_len,
                refs: refs.iter().map(|r| build(*r, raw, memo)).collect(),
            };
            memo[idx] = Some(cell.clone());
            cell
        }
        let mut memo = vec![None; n_cells];
        if roots.is_empty() {
            return Err("BOC tanpa root".into());
        }
        Ok(build(roots[0], &raw, &mut memo))
    }
    fn bit(&mut self, b: bool) {
        if self.bit_len % 8 == 0 {
            self.bits.push(0);
        }
        if b {
            let i = self.bit_len / 8;
            self.bits[i] |= 0x80 >> (self.bit_len % 8);
        }
        self.bit_len += 1;
    }
    fn uint(&mut self, v: u128, n: usize) {
        for i in (0..n).rev() {
            self.bit((v >> i) & 1 == 1);
        }
    }
    fn bytes(&mut self, d: &[u8]) {
        for b in d {
            self.uint(*b as u128, 8);
        }
    }
    fn coins(&mut self, v: u64) {
        if v == 0 {
            self.uint(0, 4);
            return;
        }
        let be = v.to_be_bytes();
        let trimmed = strip_leading_zeros(&be);
        self.uint(trimmed.len() as u128, 4);
        self.bytes(trimmed);
    }
    fn concat(&mut self, other: &Cell) {
        for i in 0..other.bit_len {
            let b = (other.bits[i / 8] >> (7 - i % 8)) & 1 == 1;
            self.bit(b);
        }
        self.refs.extend(other.refs.iter().cloned());
    }

    fn padded(&self) -> (Vec<u8>, u8) {
        let mut d = self.bits.clone();
        if self.bit_len % 8 != 0 {
            let i = self.bit_len / 8;
            d[i] |= 0x80 >> (self.bit_len % 8);
        }
        let d2 = ((self.bit_len / 8) * 2 + if self.bit_len % 8 != 0 { 1 } else { 0 }) as u8;
        (d, d2)
    }
    fn depth(&self) -> u16 {
        self.refs.iter().map(|r| r.depth()).max().map(|m| m + 1).unwrap_or(0)
    }
    fn hash(&self) -> [u8; 32] {
        let (d, d2) = self.padded();
        let mut h = Sha256::new();
        h.update([self.refs.len() as u8, d2]);
        h.update(&d);
        for r in &self.refs {
            h.update(r.depth().to_be_bytes());
        }
        for r in &self.refs {
            h.update(r.hash());
        }
        h.finalize().into()
    }
    fn to_boc(&self) -> Vec<u8> {
        fn size(c: &Cell) -> usize {
            1 + c.refs.iter().map(size).sum::<usize>()
        }
        fn emit(c: &Cell, start: usize, out: &mut Vec<u8>) {
            let (d, d2) = c.padded();
            let mut me = vec![c.refs.len() as u8, d2];
            me.extend_from_slice(&d);
            let mut off = start + 1;
            for r in &c.refs {
                me.push(off as u8);
                off += size(r);
            }
            out.extend_from_slice(&me);
            let mut off = start + 1;
            for r in &c.refs {
                emit(r, off, out);
                off += size(r);
            }
        }
        let n = size(self);
        let mut cells_data = Vec::new();
        emit(self, 0, &mut cells_data);
        let tot = cells_data.len();
        let off_bytes = if tot > 0xffff { 3 } else if tot > 0xff { 2 } else { 1 };
        let mut boc = vec![0xb5, 0xee, 0x9c, 0x72];
        // flags: has_idx=0, has_crc=0, cache=0, flags=0, size (1 byte cukup untuk <256 cell)
        if n > 0xff {
            return Vec::new(); // sederhana: dukung sampai 255 cell
        }
        boc.push(0x01);
        boc.push(off_bytes as u8);
        boc.push(n as u8);
        boc.push(0x01);
        boc.push(0x00);
        for i in (0..off_bytes).rev() {
            boc.push(((tot >> (8 * i)) & 0xff) as u8);
        }
        boc.push(0x00);
        boc.extend_from_slice(&cells_data);
        boc
    }
}

fn ton_parse_friendly(addr: &str) -> Result<(i8, [u8; 32], bool, bool), String> {
    let clean = addr.trim();
    if let Some((wc_s, hex_s)) = clean.split_once(':') {
        let wc: i8 = wc_s.parse().map_err(|_| "workchain TON tidak valid")?;
        let raw = crypto::from_hex(hex_s).ok_or("hash TON tidak valid")?;
        if raw.len() != 32 {
            return Err("hash TON harus 32 byte".into());
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&raw);
        return Ok((wc, h, true, false));
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(clean.trim_end_matches('='))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(clean))
        .map_err(|_| "address TON tidak valid")?;
    if decoded.len() != 36 {
        return Err("panjang address TON salah".into());
    }
    if crypto::crc16(&decoded[..34]).to_be_bytes() != decoded[34..36] {
        return Err("checksum address TON salah".into());
    }
    let bounce = decoded[0] & 0x40 == 0;
    let testnet = decoded[0] & 0x80 != 0;
    let wc = decoded[1] as i8;
    let mut h = [0u8; 32];
    h.copy_from_slice(&decoded[2..34]);
    Ok((wc, h, bounce, testnet))
}

fn ton_get_seqno(addr: &str, net: Network) -> Result<u32, String> {
    let base = crate::models::endpoint("OCW_TON_API", if net.testnet() { TON_TESTNET } else { TON_MAINNET });
    let url = format!("{}/runGetMethod?address={}&method=seqno", base, addr);
    let txt = match http_get(&url) {
        Ok(t) => t,
        // kontrak belum aktif sering dijawab 404/500 oleh toncenter
        Err(e) if e.contains("404") || e.contains("500") => return Ok(0),
        Err(e) => return Err(e),
    };
    let v: serde_json::Value = serde_json::from_str(&txt).map_err(|e| format!("JSON seqno gagal: {}", e))?;
    if v["ok"].as_bool() != Some(true) {
        return Ok(0); // kontrak belum aktif (uninit)
    }
    if let Some(arr) = v["result"]["stack"].as_array() {
        if let Some(first) = arr.first() {
            if let Some(s) = first.get(1).and_then(|x| x.as_str()) {
                return u32::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|_| "seqno tidak valid".into());
            }
        }
    }
    Ok(0)
}

pub fn build_ton_v4_external(seed: &[u8; 32], from: &str, to: &str, nanotons: u64, seqno: u32, valid_until: u32) -> Result<String, String> {
    let (_fwc, fhash, _, _) = ton_parse_friendly(from)?;
    let (twc, thash, bounce, _) = ton_parse_friendly(to)?;
    // internal message
    let mut imsg = Cell::new();
    imsg.uint(0, 1); // int_msg_info$0
    imsg.uint(1, 1); // ihr_disabled
    imsg.uint(if bounce { 1 } else { 0 }, 1);
    imsg.uint(0, 1); // bounced
    imsg.uint(0, 2); // src addr_none
    imsg.uint(0b100, 3); // dst addr_std$10, no anycast
    imsg.uint(twc as u8 as u128, 8);
    imsg.bytes(&thash);
    imsg.coins(nanotons);
    imsg.uint(0, 1); // extra currencies
    imsg.coins(0); // ihr_fee
    imsg.coins(0); // fwd_fee
    imsg.uint(0, 64); // created_lt
    imsg.uint(0, 32); // created_at
    imsg.uint(0, 1); // init
    imsg.uint(0, 1); // body inline (empty)

    // v4r2 signing body: wallet_id(32) | valid_until(32) | seqno(32) | op=0(8) | mode=3(8) | ref(imsg)
    let mut sign_body = Cell::new();
    sign_body.uint(698983191, 32);
    sign_body.uint(valid_until as u128, 32);
    sign_body.uint(seqno as u128, 32);
    sign_body.uint(0, 8); // op: send
    sign_body.uint(3, 8); // mode: pay fees + ignore errors
    sign_body.refs.push(imsg);

    let hash = sign_body.hash();
    let sk = SigningKey::from_bytes(seed);
    let sig = sk.sign(&hash).to_bytes();

    // signed body: signature(512) + sign_body
    let mut body = Cell::new();
    body.bytes(&sig);
    body.uint(698983191, 32);
    body.uint(valid_until as u128, 32);
    body.uint(seqno as u128, 32);
    body.uint(0, 8);
    body.uint(3, 8);
    body.refs = sign_body.refs;

    // ext_in_msg_info$10 + src addr_none(00) + dst addr_std(100, wc, hash) + import_fee(0)
    let mut ext = Cell::new();
    ext.uint(0b10, 2);
    ext.uint(0, 2);
    ext.uint(0b100, 3);
    ext.uint(0, 8);
    ext.bytes(&fhash);
    ext.coins(0);
    ext.uint(0, 1); // no init
    ext.uint(1, 1); // body in ref
    ext.refs.push(body);

    let _ = _fwc;
    Ok(base64::engine::general_purpose::STANDARD.encode(ext.to_boc()))
}

const W5_CODE_B64: &str = "te6cckECFAEAAoEAART/APSkE/S88sgLAQIBIAINAgFIAwQC3NAg10nBIJFbj2Mg1wsfIIIQZXh0br0hghBzaW50vbCSXwPgghBleHRuuo60gCDXIQHQdNch+kAw+kT4KPpEMFi9kVvg7UTQgQFB1yH0BYMH9A5voTGRMOGAQNchcH/bPOAxINdJgQKAuZEw4HDiEA8CASAFDAIBIAYJAgFuBwgAGa3OdqJoQCDrkOuF/8AAGa8d9qJoQBDrkOuFj8ACAUgKCwAXsyX7UTQcdch1wsfgABGyYvtRNDXCgCAAGb5fD2omhAgKDrkPoCwBAvIOAR4g1wsfghBzaWduuvLgin8PAeaO8O2i7fshgwjXIgKDCNcjIIAg1yHTH9Mf0x/tRNDSANMfINMf0//XCgAK+QFAzPkQmiiUXwrbMeHywIffArNQB7Dy0IRRJbry4IVQNrry4Ib4I7vy0IgikvgA3gGkf8jKAMsfAc8Wye1UIJL4D95w2zzYEAP27aLt+wL0BCFukmwhjkwCIdc5MHCUIccAs44tAdcoIHYeQ2wg10nACPLgkyDXSsAC8uCTINcdBscSwgBSMLDy0InXTNc5MAGk6GwShAe78uCT10rAAPLgk+1V4tIAAcAAkVvg69csCBQgkXCWAdcsCBwS4lIQseMPINdKERITAJYB+kAB+kT4KPpEMFi68uCR7UTQgQFB1xj0BQSdf8jKAEAEgwf0U/Lgi44UA4MH9Fvy4Iwi1woAIW4Bs7Dy0JDiyFADzxYS9ADJ7VQAcjDXLAgkji0h8uCS0gDtRNDSAFETuvLQj1RQMJExnAGBAUDXIdcKAPLgjuLIygBYzxbJ7VST8sCN4gAQk1vbMeHXTNC01sNe";

fn w5_code_cell() -> Result<Cell, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(W5_CODE_B64)
        .map_err(|e| e.to_string())?;
    Cell::from_boc(&raw)
}

/// Pesan eksternal W5R1 (termasuk StateInit agar wallet yang belum deploy bisa dibuat).
pub fn build_ton_v5_external(
    seed: &[u8; 32],
    from: &str,
    to: &str,
    nanotons: u64,
    seqno: u32,
    valid_until: u32,
) -> Result<String, String> {
    let (_fwc, fhash, _, _) = ton_parse_friendly(from)?;
    let (twc, thash, bounce, _) = ton_parse_friendly(to)?;
    // internal message
    let mut imsg = Cell::new();
    imsg.uint(0, 1);
    imsg.uint(1, 1);
    imsg.uint(if bounce { 1 } else { 0 }, 1);
    imsg.uint(0, 1);
    imsg.uint(0, 2);
    imsg.uint(0b100, 3);
    imsg.uint(twc as u8 as u128, 8);
    imsg.bytes(&thash);
    imsg.coins(nanotons);
    imsg.uint(0, 1);
    imsg.coins(0);
    imsg.coins(0);
    imsg.uint(0, 64);
    imsg.uint(0, 32);
    imsg.uint(0, 1);
    imsg.uint(0, 1);

    let mut action = Cell::new();
    action.uint(0x0ec3c86d, 32);
    action.uint(3, 8); // mode: pay fees + ignore errors
    let mut outlist = Cell::new();
    outlist.refs.push(Cell::new()); // prev: empty list
    outlist.refs.push(imsg); // out_msg (action di-inline di sel OutList)
    // action header ada di bits OutList, jadi salin ke outlist
    outlist.bits = action.bits;
    outlist.bit_len = action.bit_len;

    let wallet_id: u32 = 2147483409; // 0x7FFFFF11, sama dengan data wallet
    let mut signing = Cell::new();
    signing.uint(0x7369676e, 32); // auth_signed_external
    signing.uint(wallet_id as u128, 32);
    signing.uint(valid_until as u128, 32);
    signing.uint(seqno as u128, 32);
    signing.uint(1, 1); // actions: maybe ref
    signing.refs.push(outlist);
    signing.uint(0, 1); // tidak ada extended action
    let hash = signing.hash();
    let sk = SigningKey::from_bytes(seed);
    let sig = sk.sign(&hash).to_bytes();

    let mut body = Cell { bits: signing.bits.clone(), bit_len: signing.bit_len, refs: signing.refs.clone() };
    body.bytes(&sig); // signature di belakang

    // StateInit wallet W5
    let code = w5_code_cell()?;
    let mut wdata = Cell::new();
    wdata.uint(1, 1);
    wdata.uint(0, 32);
    wdata.uint(wallet_id as u128, 32);
    wdata.bytes(&crypto::ed_pub(seed));
    wdata.uint(0, 1);
    let mut si = Cell::new();
    si.uint(0, 1);
    si.uint(0, 1);
    si.uint(1, 1);
    si.refs.push(code);
    si.uint(1, 1);
    si.refs.push(wdata);
    si.uint(0, 1);

    let mut ext = Cell::new();
    ext.uint(0b10, 2);
    ext.uint(0, 2);
    ext.uint(0b100, 3);
    ext.uint(0, 8);
    ext.bytes(&fhash);
    ext.coins(0);
    ext.uint(1, 1); // init ada
    ext.uint(0, 1); // init inline (bukan ref)
    ext.concat(&si);
    ext.uint(0, 1); // body inline (bukan ref)
    ext.concat(&body);
    Ok(base64::engine::general_purpose::STANDARD.encode(ext.to_boc()))
}

fn send_ton(chain: Chain, seed: &[u8; 32], from: &str, to: &str, nanotons: u64, net: Network) -> Result<String, String> {
    let seqno = ton_get_seqno(from, net)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let boc = match chain {
        Chain::Ton => build_ton_v5_external(seed, from, to, nanotons, seqno, now + 120)?,
        _ => build_ton_v4_external(seed, from, to, nanotons, seqno, now + 120)?,
    };
    let base = crate::models::endpoint("OCW_TON_API", if net.testnet() { TON_TESTNET } else { TON_MAINNET });
    let resp = http_post_json(
        &format!("{}/sendBocReturnHash", base),
        &serde_json::json!({ "boc": boc }),
    )?;
    if resp["ok"].as_bool() == Some(true) {
        resp["result"]["hash"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "hash tidak dikembalikan".into())
    } else {
        Err(format!("TON broadcast ditolak: {}", resp))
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
    fn parse_units_works() {
        assert_eq!(parse_units("1.5", 18).unwrap(), 1_500_000_000_000_000_000);
        assert_eq!(parse_units("0.01", 9).unwrap(), 10_000_000);
        assert_eq!(parse_units("12.345678", 6).unwrap(), 12_345_678);
        assert!(parse_units("0.1234567", 6).is_err());
    }

    #[test]
    fn btc_legacy_and_taproot_build() {
        let k = k1();
        let leg = crypto::address_from_key(Chain::BtcLegacy, &k, Network::Testnet).unwrap();
        let ls = ScriptBuf::from_bytes(tx::address_to_script(&leg).unwrap());
        let utxo = Utxo { txid: [2u8; 32], vout: 0, value: 100_000 };
        let raw_leg = build_p2pkh_tx(&k, &ls, &ls, 10_000, 2, &[utxo.clone()], 546).unwrap();
        assert!(raw_leg.starts_with("0200000001"));

        let tr = crypto::address_from_key(Chain::BtcTaproot, &k, Network::Testnet).unwrap();
        let ts = ScriptBuf::from_bytes(tx::address_to_script(&tr).unwrap());
        let raw_tr = build_taproot_tx(&k, &ts, &ts, 10_000, 2, &[utxo]).unwrap();
        assert!(raw_tr.starts_with("02000000000101"));
    }

    #[test]
    fn eth_sepolia_builds_and_signs() {
        let raw = build_eth_tx(&k1(), "0x000000000000000000000000000000000000dead", 0, 1_000_000_000, 21_000, 1000, SEPOLIA_CHAIN_ID, &[]).unwrap();
        // identik dengan ethers.js
        assert_eq!(raw, "0xf86980843b9aca0082520894000000000000000000000000000000000000dead8203e8808401546d72a0602b6370e657265e11f20f3714ac29c99b1427dd90191d5dd2deff1b038ea41aa037884e8e9bc3b60e19316f3f850f73f5f5aaef4dfb7c9141e6268970dbc6d1a6");
    }

    #[test]
    fn erc721_data() {
        let d = erc721_transfer_data(
            "0x0000000000000000000000000000000000000001",
            "0x0000000000000000000000000000000000000002",
            5,
        )
        .unwrap();
        assert_eq!(d.len(), 100);
        assert_eq!(&d[..4], &[0x42, 0x84, 0x2e, 0x0e]);
        assert_eq!(d[35], 1);
        assert_eq!(d[67], 2);
        assert_eq!(u128::from_be_bytes(d[84..100].try_into().unwrap()), 5);
    }

    #[test]
    fn sol_devnet_builds_and_signs() {
        let bh = bs58::encode([9u8; 32]).into_string();
        let to = crypto::sol_address(&[2u8; 32]);
        let b64 = build_sol_transfer(&k1(), &to, 1_000_000, &bh).unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
        assert_eq!(raw[0], 1); // 1 signature
        assert!(raw.len() > 160);
    }

    #[test]
    fn trx_nile_signs_txid() {
        let sig = sign_tron_txid(&k1(), &"ab".repeat(32)).unwrap();
        assert_eq!(sig.len(), 130); // 65 bytes hex
    }

    #[test]
    fn ton_v4_boc_builds() {
        let seed = [3u8; 32];
        let addr = crypto::ton_address_v4(&crypto::ed_pub(&seed), Network::Testnet);
        let b64 = build_ton_v4_external(&seed, &addr, &addr, 10_000_000, 1, 1_800_000_000).unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
        assert_eq!(&raw[..4], &[0xb5, 0xee, 0x9c, 0x72]);
    }

    #[test]
    #[ignore]
    fn live_sol_devnet() {
        use std::time::Duration;
        let k = k1();
        let addr = crypto::sol_address(&k);
        println!("ADDR={}", addr);
        match sol_rpc(Network::Testnet, "requestAirdrop", serde_json::json!([addr, 1_000_000_000u64])) {
            Ok(v) => println!("airdrop: {}", v),
            Err(e) => {
                println!("airdrop gagal: {}", e);
                return;
            }
        }
        std::thread::sleep(Duration::from_secs(6));
        let to = crypto::sol_address(&[2u8; 32]);
        match send_sol(&k, &to, 1_000, Network::Testnet) {
            Ok(sig) => println!("SEND={}", sig),
            Err(e) => println!("send gagal: {}", e),
        }
    }

    #[test]
    #[ignore]
    fn print_testnet_wallets() {
        use crate::models::{all_chains, Network};
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
        println!("SEED_HEX={}", crypto::to_hex(&seed));
        for spec in all_chains() {
            let addr = crypto::address_for_secret(spec.id, &crypto::to_hex(&seed), Network::Testnet);
            let secret = match spec.id {
                Chain::Sol | Chain::Ton | Chain::TonV4 => crypto::secret_display(spec.id, &seed),
                Chain::BtcB32 | Chain::BtcLegacy | Chain::BtcTaproot | Chain::LtcB32 | Chain::LtcLegacy | Chain::Doge => {
                    crypto::wif(crypto::wif_prefix(spec.id, Network::Testnet), &seed)
                }
                _ => crypto::to_hex(&seed),
            };
            println!("{:<24} {:<50} {}", spec.title, addr.unwrap_or_default(), secret);
        }
    }

    #[test]
    fn boc_parse_and_hash_small_tree() {
        // dari @ton/core: cell 0xdeadbeef + ref(7 bit 5) + ref(empty)
        let boc = crypto::from_hex("b5ee9c7241010301000d000208deadbeef010200010b00002533fbe4").unwrap();
        let c = Cell::from_boc(&boc).unwrap();
        eprintln!(
            "root bit_len={} d2={} bits={} h0={} h1={} depth={}",
            c.bit_len,
            c.padded().1,
            crypto::to_hex(&c.bits),
            crypto::to_hex(&c.refs[0].hash()),
            crypto::to_hex(&c.refs[1].hash()),
            c.depth()
        );
        assert_eq!(c.bit_len, 32);
        assert_eq!(c.refs.len(), 2);
        assert_eq!(crypto::to_hex(&c.hash()), "5b5c92946d363ffbc51038f293c4b19a6d23a23c6ab15179ba5847f7d2fe3a09");
        assert_eq!(c.depth(), 1);
        // roundtrip lewat serializer kita harus bisa dibaca @ton/core juga
        let re = c.to_boc();
        let c2 = Cell::from_boc(&re).unwrap();
        assert_eq!(crypto::to_hex(&c2.hash()), crypto::to_hex(&c.hash()));
    }

    #[test]
    #[ignore]
    fn print_w5_ext_hash() {
        let raw_code = base64::engine::general_purpose::STANDARD.decode(W5_CODE_B64).unwrap();
        let code = Cell::from_boc(&raw_code).unwrap();
        assert_eq!(
            crypto::to_hex(&code.hash()),
            "20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f",
            "parser BOC / hash code W5 salah"
        );
        let seed = [3u8; 32];
        let addr = crypto::ton_address(&crypto::ed_pub(&seed), Network::Testnet);
        let b64 = build_ton_v5_external(&seed, &addr, &addr, 10_000_000, 1, 1_800_000_000).unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
        let ext = Cell::from_boc(&raw).unwrap();
        // hash harus identik dengan @ton/ton (WalletContractV5R1.createTransfer)
        assert_eq!(
            crypto::to_hex(&ext.hash()),
            "3b9f1c216c8b8c712ed519cdc29faa177577d5246ec176e52c52c65890465be0"
        );
    }

    #[test]
    #[ignore]
    fn live_ton_testnet() {
        let seed_b = crypto::from_hex("af32ebed970df13c27ee28fe34ffc72094814f89c8a93dbad4684f68759b01cc").unwrap();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_b);
        let from = crypto::ton_address(&crypto::ed_pub(&seed), Network::Testnet);
        let to = crypto::ton_address_v4(&crypto::ed_pub(&seed), Network::Testnet);
        let hash = send_ton(Chain::Ton, &seed, &from, &to, 1_000_000_000, Network::Testnet).unwrap();
        println!("TONHASH={} FROM={} TO={}", hash, from, to);
    }

    #[test]
    fn invalid_destination_rejected() {
        // address tujuan tidak valid harus ditolak sebelum jaringan disentuh
        let e = send_testnet(Chain::Eth, &k1(), "0x0", "0x0", "0.01", "1", Network::Mainnet).unwrap_err();
        assert!(e.contains("address ETH"), "{}", e);
        let e2 = send_testnet(Chain::BtcB32, &k1(), "bc1qinvalid", "bc1qinvalid", "0.001", "2", Network::Mainnet).unwrap_err();
        assert!(e2.contains("address"), "{}", e2);
    }
}
