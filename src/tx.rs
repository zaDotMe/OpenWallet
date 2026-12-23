//! Transaksi Bitcoin P2WPKH: build, sign, broadcast via Esplora publik.
//! Serialisasi & signing memakai crate `bitcoin` (rust-bitcoin) yang sudah teruji.
use crate::crypto;
use crate::models::Network;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::{
    absolute::LockTime, transaction::Version, Address, Amount, EcdsaSighashType, OutPoint, PublicKey,
    ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use std::str::FromStr;

#[derive(Clone, Debug)]
pub struct Utxo {
    pub txid: [u8; 32], // urutan tampilan (big-endian)
    pub vout: u32,
    pub value: u64,
}

/// Address Bitcoin (mainnet/testnet) -> scriptPubKey.
pub fn address_to_script(addr: &str) -> Option<Vec<u8>> {
    let a = Address::from_str(addr).ok()?;
    Some(a.assume_checked().script_pubkey().into_bytes())
}

/// Bangun + tanda tangani transaksi P2WPKH. `utxos` harus milik address `from`.
pub fn build_tx(
    k: &[u8; 32],
    from: &str,
    to: &str,
    amount: u64,
    fee_rate: u64,
    utxos: &[Utxo],
) -> Result<String, String> {
    if amount < 546 {
        return Err("jumlah terlalu kecil (dust < 546 sat)".into());
    }
    let from_script = ScriptBuf::from_bytes(address_to_script(from).ok_or("address asal tidak valid")?);
    if from_script.len() != 22 || from_script.as_bytes()[0] != 0x00 || from_script.as_bytes()[1] != 0x14 {
        return Err("hanya mendukung sumber P2WPKH (bc1q/tb1q...)".into());
    }
    let to_script = ScriptBuf::from_bytes(address_to_script(to).ok_or("address tujuan tidak valid")?);

    // pilih UTXO
    let mut chosen: Vec<Utxo> = Vec::new();
    let mut total = 0u64;
    for u in utxos.iter().filter(|u| u.value > 0) {
        chosen.push(u.clone());
        total = total.saturating_add(u.value);
        let vsize = 10u64.saturating_add(68u64.saturating_mul(chosen.len() as u64)).saturating_add(31 * 2).saturating_add(10);
        if total >= amount.saturating_add(vsize.saturating_mul(fee_rate)) {
            break;
        }
    }
    if chosen.is_empty() {
        return Err("tidak ada UTXO di address ini (saldo 0 atau belum tersinkron)".into());
    }
    let n_in = chosen.len() as u64;
    let fee_change = (10 + 68 * n_in + 31 * 2).saturating_mul(fee_rate);
    let mut outputs: Vec<TxOut> = vec![TxOut { value: Amount::from_sat(amount), script_pubkey: to_script }];
    if total as i128 - amount as i128 - fee_change as i128 >= 546 {
        let change = total - amount - fee_change;
        outputs.push(TxOut { value: Amount::from_sat(change), script_pubkey: from_script.clone() });
    } else if total < amount.saturating_add((10 + 68 * n_in + 31).saturating_mul(fee_rate)) {
        return Err(format!("saldo kurang: punya {} sat, butuh {} sat + fee", total, amount));
    }

    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: Vec::new(),
        output: outputs,
    };
    for u in &chosen {
        let txid = Txid::from_str(&crypto::to_hex(&u.txid)).map_err(|_| "txid tidak valid")?;
        tx.input.push(TxIn {
            previous_output: OutPoint { txid, vout: u.vout },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        });
    }

    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(k).map_err(|_| "private key tidak valid")?;
    let pk = PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk));
    let sighashes: Vec<bitcoin::sighash::SegwitV0Sighash> = {
        let mut cache = bitcoin::sighash::SighashCache::new(&tx);
        (0..chosen.len())
            .map(|i| {
                cache.p2wpkh_signature_hash(i, &from_script, Amount::from_sat(chosen[i].value), EcdsaSighashType::All)
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    for (i, sighash) in sighashes.iter().enumerate() {        let msg = Message::from_digest(sighash.to_byte_array());
        let sig = bitcoin::ecdsa::Signature { signature: secp.sign_ecdsa(&msg, &sk), sighash_type: EcdsaSighashType::All };
        tx.input[i].witness = Witness::p2wpkh(&sig, &pk.inner);
    }
    Ok(serialize_hex(&tx))
}

// ---------------- jaringan (Esplora publik) ----------------

/// Jaringan efektif untuk sebuah address BTC: mainnet bila address mainnet,
/// selain itu mengikuti pilihan user (testnet4 atau signet).
pub fn effective_network(addr: &str, selected: Network) -> Network {
    let a = addr.to_lowercase();
    if a.starts_with("tb1") || a.starts_with('m') || a.starts_with('n') || a.starts_with('2') {
        match selected {
            Network::Signet => Network::Signet,
            _ => Network::Testnet,
        }
    } else {
        Network::Mainnet
    }
}

fn esplora(net: Network) -> String {
    let default = match net {
        Network::Mainnet => "https://mempool.space/api",
        Network::Testnet => "https://mempool.space/testnet4/api",
        Network::Signet => "https://mempool.space/signet/api",
    };
    crate::models::endpoint("OCW_BTC_ESPLORA", default)
}

#[allow(dead_code)]
pub fn fetch_utxos(addr: &str) -> Result<Vec<Utxo>, String> {
    fetch_utxos_net(addr, Network::Testnet)
}

pub fn fetch_utxos_net(addr: &str, selected: Network) -> Result<Vec<Utxo>, String> {
    let net = effective_network(addr, selected);
    let url = format!("{}/address/{}/utxo", esplora(net), addr);
    let body = http_get(&url)?;
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|e| format!("respons utxo tidak valid: {}", e))?;
    let arr = v.as_array().ok_or("respons utxo bukan array")?;
    let mut out = Vec::new();
    for item in arr {
        let txid = item["txid"].as_str().ok_or("txid hilang")?;
        let vout = item["vout"].as_u64().ok_or("vout hilang")? as u32;
        let value = item["value"].as_u64().ok_or("value hilang")?;
        let confirmed = item["status"]["confirmed"].as_bool().unwrap_or(false);
        if !confirmed {
            continue;
        }
        let raw = crypto::from_hex(txid).ok_or("txid tidak valid")?;
        if raw.len() != 32 {
            continue;
        }
        let mut t = [0u8; 32];
        t.copy_from_slice(&raw);
        out.push(Utxo { txid: t, vout, value });
    }
    Ok(out)
}

#[allow(dead_code)]
pub fn fee_rate() -> Result<u64, String> {
    fee_rate_net(Network::Mainnet)
}

pub fn fee_rate_net(net: Network) -> Result<u64, String> {
    let base = esplora(net);
    let body = http_get(&format!("{}/v1/fees/recommended", base))?;
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    let fastest = v["fastestFee"].as_u64().unwrap_or(2);
    Ok(fastest.clamp(1, 1000))
}

pub fn broadcast(raw_hex: &str, net: Network) -> Result<String, String> {
    let base = esplora(net);
    let resp = ureq::post(&format!("{}/tx", base))
        .set("Content-Type", "text/plain")
        .send_string(raw_hex)
        .map_err(|e| match e {
            ureq::Error::Status(code, r) => {
                let body = r.into_string().unwrap_or_default();
                format!("broadcast ditolak (HTTP {}): {}", code, body.trim())
            }
            other => format!("broadcast gagal: {}", other),
        })?;
    resp.into_string().map_err(|e| e.to_string())
}

fn http_get(url: &str) -> Result<String, String> {
    let resp = ureq::get(url).call().map_err(|e| format!("request gagal: {}", e))?;
    resp.into_string().map_err(|e| e.to_string())
}

pub fn require_network(addr: &str, selected: Network) -> Result<Network, String> {
    let net = effective_network(addr, selected);
    if selected.testnet() && net == Network::Mainnet {
        return Err("address asal adalah MAINNET - tekan Ctrl+N ke mainnet dulu".into());
    }
    if !selected.testnet() && net != Network::Mainnet {
        return Err("address asal testnet - pilih testnet/signet dulu (Ctrl+N)".into());
    }
    Ok(net)
}

/// Alur lengkap: ambil utxo + fee, bangun, tanda tangan, broadcast.
pub fn send(k: &[u8; 32], from: &str, to: &str, amount: u64, fee_rate: u64, selected: Network) -> Result<String, String> {
    let net = require_network(from, selected)?;
    let fee_rate = if fee_rate == 0 { self::fee_rate_net(net)? } else { fee_rate };
    require_network(to, selected).map_err(|e| format!("address tujuan: {}", e))?;
    let utxos = fetch_utxos_net(from, selected)?;
    if utxos.is_empty() {
        return Err("tidak ada UTXO terkonfirmasi di address ini".into());
    }
    let raw = build_tx(k, from, to, amount, fee_rate, &utxos)?;
    broadcast(&raw, net)
}

/// "0.001" BTC -> 100000 sat.
pub fn btc_to_sats(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("jumlah kosong".into());
    }
    let (int, frac) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    if frac.len() > 8 {
        return Err("maksimal 8 desimal".into());
    }
    let int: u64 = if int.is_empty() { 0 } else { int.parse().map_err(|_| "jumlah tidak valid")? };
    let mut frac_s = frac.to_string();
    while frac_s.len() < 8 {
        frac_s.push('0');
    }
    let frac: u64 = if frac_s.is_empty() { 0 } else { frac_s.parse().map_err(|_| "jumlah tidak valid")? };
    int.checked_mul(100_000_000)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| "jumlah terlalu besar".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts() {
        let s = address_to_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
        assert_eq!(s, crypto::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap());
        let l = address_to_script("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH").unwrap();
        assert_eq!(l.len(), 25);
        assert_eq!(&l[..3], &[0x76, 0xa9, 0x14]);
        assert!(address_to_script("bukan-address").is_none());
    }

    #[test]
    fn amount() {
        assert_eq!(btc_to_sats("0.001").unwrap(), 100_000);
        assert_eq!(btc_to_sats("1").unwrap(), 100_000_000);
        assert_eq!(btc_to_sats("0.00000001").unwrap(), 1);
        assert!(btc_to_sats("0.123456789").is_err());
    }

    #[test]
    fn builds_and_signs() {
        let k = {
            let mut k = [0u8; 32];
            k[31] = 1;
            k
        };
        let from = crypto::address_from_key(crate::models::Chain::BtcB32, &k, Network::Mainnet).unwrap();
        let utxo = Utxo {
            txid: {
                let mut t = [0u8; 32];
                for (i, b) in t.iter_mut().enumerate() {
                    *b = i as u8;
                }
                t
            },
            vout: 0,
            value: 100_000,
        };
        let raw = build_tx(&k, &from, &from, 50_000, 2, &[utxo]).unwrap();
        assert!(raw.starts_with("02000000000101"));
        assert!(raw.ends_with("00000000"));
        assert!(raw.contains("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
        // reject bad amount
        assert!(build_tx(&k, &from, &from, 10, 2, &[]).is_err());
    }

    #[test]
    fn require_network_blocks_cross_network() {
        use crate::models::Network;
        let addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        assert!(require_network(addr, Network::Testnet).is_err());
        assert_eq!(require_network(addr, Network::Mainnet).unwrap(), Network::Mainnet);
        let t = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
        assert!(require_network(t, Network::Mainnet).is_err());
        assert_eq!(require_network(t, Network::Testnet).unwrap(), Network::Testnet);
    }

    #[test]
    fn testnet_send_build() {
        use crate::models::{Chain, Network};
        let k = {
            let mut k = [0u8; 32];
            k[31] = 1;
            k
        };
        let from = crypto::address_from_key(Chain::BtcB32, &k, Network::Testnet).unwrap();
        assert!(from.starts_with("tb1q"), "{}", from);
        let to = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
        assert!(address_to_script(to).is_some());
        let utxo = Utxo { txid: [1u8; 32], vout: 1, value: 200_000 };
        let raw = build_tx(&k, &from, to, 100_000, 2, &[utxo]).unwrap();
        assert!(raw.starts_with("02000000000101"));
        assert!(raw.contains("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
        // WIF testnet hanya sah di jaringan testnet
        let wif = crypto::wif(crypto::wif_prefix(Chain::BtcB32, Network::Testnet), &k);
        assert!(crypto::parse_secret(Chain::BtcB32, &wif, Network::Testnet).is_ok());
        assert!(crypto::parse_secret(Chain::BtcB32, &wif, Network::Mainnet).is_err());
    }

    #[test]
    fn signet_uses_testnet_format() {
        use crate::models::{Chain, Network};
        let k = {
            let mut k = [0u8; 32];
            k[31] = 1;
            k
        };
        let t4 = crypto::address_from_key(Chain::BtcB32, &k, Network::Testnet).unwrap();
        let sg = crypto::address_from_key(Chain::BtcB32, &k, Network::Signet).unwrap();
        assert_eq!(t4, sg);
        assert!(sg.starts_with("tb1q"));
        assert_eq!(effective_network(&sg, Network::Signet), Network::Signet);
        assert_eq!(effective_network(&sg, Network::Testnet), Network::Testnet);
        assert_eq!(effective_network("bc1qxyz", Network::Signet), Network::Mainnet);
    }

    #[test]
    #[ignore]
    fn live_testnet_broadcast() {
        use crate::models::{Chain, Network};
        // UTXO address k=1 sudah habis; pakai address k=2 (sisa kiriman sebelumnya) -> k=3
        let mut k1 = [0u8; 32];
        k1[31] = 2;
        let mut k2 = [0u8; 32];
        k2[31] = 3;
        let from = crypto::address_from_key(Chain::BtcB32, &k1, Network::Testnet).unwrap();
        let to = crypto::address_from_key(Chain::BtcB32, &k2, Network::Testnet).unwrap();
        let txid = send(&k1, &from, &to, 546, 2, Network::Testnet).unwrap();
        println!("TXID={} FROM={} TO={}", txid, from, to);
    }

    #[test]
    #[ignore]
    fn live_testnet_api() {
        let addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
        let u = fetch_utxos(addr).unwrap();
        println!("testnet4 utxo: {} ({:?})", u.len(), u.iter().map(|x| x.value).collect::<Vec<_>>());
    }

    #[test]
    #[ignore]
    fn live_public_api() {
        let addr = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
        let u = fetch_utxos(addr).unwrap();
        println!("utxo count {} total {}", u.len(), u.iter().map(|x| x.value).sum::<u64>());
        println!("fee rate {} sat/vB", fee_rate().unwrap());
    }
}
