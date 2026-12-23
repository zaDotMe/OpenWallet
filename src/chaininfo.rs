//! Info wallet on-chain dari API publik: saldo, NFT, domain, riwayat.
use crate::models::{Chain, Network};
use std::time::Duration;

#[derive(Default, Clone)]
pub struct WalletInfo {
    pub balance: Option<String>,
    pub nfts: Option<u32>,
    pub domain: Option<String>,
    pub history: Vec<(String, String)>,
    pub error: Option<String>,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(8))
        .build()
}

fn get(url: &str) -> Result<String, String> {
    agent()
        .get(url)
        .set("User-Agent", "openwallet/0.1")
        .call()
        .map_err(|e| format!("HTTP: {}", e))?
        .into_string()
        .map_err(|e| e.to_string())
}

fn get_json(url: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(&get(url)?).map_err(|e| format!("JSON: {}", e))
}

fn post_json(url: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
    let resp = agent()
        .post(url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "openwallet/0.1")
        .send_string(&body.to_string())
        .map_err(|e| format!("HTTP: {}", e))?;
    serde_json::from_str(&resp.into_string().map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

pub fn fmt_units(value: u128, decimals: u32, unit: &str) -> String {
    let d = 10u128.pow(decimals);
    let whole = value / d;
    let mut frac = format!("{:0width$}", value % d, width = decimals as usize);
    while frac.ends_with('0') {
        frac.pop();
    }
    if frac.is_empty() {
        format!("{} {}", whole, unit)
    } else {
        format!("{}.{} {}", whole, frac, unit)
    }
}

pub fn fetch(chain: Chain, addr: &str, net: Network) -> WalletInfo {
    let res = match chain {
        Chain::BtcB32 | Chain::BtcLegacy | Chain::BtcTaproot => btc(addr, net),
        Chain::Eth => eth(addr, net),
        Chain::Sol => sol(addr, net),
        Chain::Ton | Chain::TonV4 => ton(addr, net),
        Chain::Trx => trx(addr, net),
        Chain::LtcB32 | Chain::LtcLegacy => altcoin(if net.testnet() { "LTCTEST" } else { "LTC" }, "LTC", addr),
        Chain::Doge => altcoin(if net.testnet() { "DOGETEST" } else { "DOGE" }, "DOGE", addr),
        Chain::Cosmos => cosmos(addr, net),
        Chain::Xrp => xrp(addr, net),
        Chain::Bch => bch(addr, net),
        Chain::Kaspa => kaspa(addr, net),
    };
    match res {
        Ok(mut i) => {
            i.error = None;
            i
        }
        Err(e) => WalletInfo { error: Some(e), ..Default::default() },
    }
}

fn kaspa(addr: &str, net: Network) -> Result<WalletInfo, String> {
    let base = crate::models::endpoint(
        "OCW_KASPA_API",
        if net.testnet() { "https://api-tn10.kaspa.org" } else { "https://api.kaspa.org" },
    );
    let v = get_json(&format!("{}/addresses/{}/balance", base, addr))?;
    let sompi = v["balance"].as_u64().unwrap_or(0) as u128;
    Ok(WalletInfo { balance: Some(fmt_units(sompi, 8, "KAS")), ..Default::default() })
}

fn bch(addr: &str, net: Network) -> Result<WalletInfo, String> {
    let base = crate::models::endpoint("OCW_BCH_API", "https://api.blockchair.com");
    let netp = if net.testnet() { "bitcoin-cash/testnet" } else { "bitcoin-cash" };
    let v = get_json(&format!("{}/{}/dashboards/address/{}", base, netp, addr))?;
    let sat = v["data"][addr]["address"]["balance"].as_u64().unwrap_or(0);
    Ok(WalletInfo { balance: Some(fmt_units(sat as u128, 8, "BCH")), ..Default::default() })
}

fn xrp(addr: &str, net: Network) -> Result<WalletInfo, String> {
    let base = crate::models::endpoint(
        "OCW_XRP_API",
        if net.testnet() { "https://s.altnet.rippletest.net:51234" } else { "https://s1.ripple.com:51234" },
    );
    let body = serde_json::json!({
        "method": "account_info",
        "params": [{ "account": addr, "ledger_index": "validated" }]
    });
    let v = post_json(&base, &body)?;
    if v["result"]["error"].as_str() == Some("actNotFound") {
        return Ok(WalletInfo { balance: Some("0 XRP".to_string()), ..Default::default() });
    }
    let drops = v["result"]["account_data"]["Balance"]
        .as_str()
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(0);
    Ok(WalletInfo { balance: Some(fmt_units(drops, 6, "XRP")), ..Default::default() })
}

fn cosmos(addr: &str, net: Network) -> Result<WalletInfo, String> {
    let base = crate::models::endpoint(
        "OCW_COSMOS_API",
        if net.testnet() { "https://cosmos-testnet-rest.publicnode.com" } else { "https://cosmos-rest.publicnode.com" },
    );
    let v = get_json(&format!("{}/cosmos/bank/v1beta1/balances/{}", base, addr))?;
    let mut parts: Vec<String> = Vec::new();
    for b in v["balances"].as_array().cloned().unwrap_or_default() {
        let denom = b["denom"].as_str().unwrap_or("?");
        let amount: u128 = b["amount"].as_str().unwrap_or("0").parse().unwrap_or(0);
        let (dec, unit) = if denom == "uatom" { (6, "ATOM") } else { (0, denom) };
        parts.push(fmt_units(amount, dec, unit));
    }
    Ok(WalletInfo {
        balance: Some(if parts.is_empty() { "0 ATOM".to_string() } else { parts.join(" · ") }),
        ..Default::default()
    })
}

fn btc(addr: &str, net: Network) -> Result<WalletInfo, String> {
    let base = crate::models::endpoint(
        "OCW_BTC_ESPLORA",
        match crate::tx::effective_network(addr, net) {
            Network::Mainnet => "https://mempool.space/api",
            Network::Testnet => "https://mempool.space/testnet4/api",
            Network::Signet => "https://mempool.space/signet/api",
        },
    );
    let a = get_json(&format!("{}/address/{}", base, addr))?;
    let funded = a["chain_stats"]["funded_txo_sum"].as_u64().unwrap_or(0) as u128;
    let spent = a["chain_stats"]["spent_txo_sum"].as_u64().unwrap_or(0) as u128;
    let mem_in = a["mempool_stats"]["funded_txo_sum"].as_u64().unwrap_or(0) as u128;
    let mem_out = a["mempool_stats"]["spent_txo_sum"].as_u64().unwrap_or(0) as u128;
    let mut info = WalletInfo::default();
    info.balance = Some(fmt_units(funded.saturating_sub(spent) + mem_in.saturating_sub(mem_out), 8, "BTC"));
    if let Ok(txs) = get_json(&format!("{}/address/{}/txs", base, addr)) {
        if let Some(arr) = txs.as_array() {
            for tx in arr.iter().take(6) {
                let txid = tx["txid"].as_str().unwrap_or("?");
                let time = tx["status"]["block_time"].as_u64().map(|t| fmt_time(t)).unwrap_or_else(|| "mempool".into());
                let mut delta: i128 = 0;
                if let Some(vout) = tx["vout"].as_array() {
                    for o in vout {
                        if o["scriptpubkey_address"].as_str() == Some(addr) {
                            delta += o["value"].as_u64().unwrap_or(0) as i128;
                        }
                    }
                }
                if let Some(vin) = tx["vin"].as_array() {
                    for v in vin {
                        if v["prevout"]["scriptpubkey_address"].as_str() == Some(addr) {
                            delta -= v["prevout"]["value"].as_u64().unwrap_or(0) as i128;
                        }
                    }
                }
                let sign = if delta >= 0 { "+" } else { "" };
                info.history.push((
                    format!("{}{} BTC", sign, fmt_units(delta.unsigned_abs(), 8, "").trim_end()),
                    format!("{}  {}", time, &txid[..10.min(txid.len())]),
                ));
            }
        }
    }
    Ok(info)
}

fn eth_rpc(net: Network, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let url = crate::models::endpoint(
        "OCW_ETH_RPC",
        match net {
            Network::Mainnet => "https://ethereum-rpc.publicnode.com",
            _ => "https://ethereum-sepolia-rpc.publicnode.com",
        },
    );
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let v = post_json(&url, &body)?;
    v.get("result").cloned().ok_or_else(|| format!("RPC error: {}", v))
}

fn eth(addr: &str, net: Network) -> Result<WalletInfo, String> {
    let bal = eth_rpc(net, "eth_getBalance", serde_json::json!([addr, "latest"]))?;
    let hexs = bal.as_str().unwrap_or("0x0").trim_start_matches("0x");
    let wei = u128::from_str_radix(if hexs.is_empty() { "0" } else { hexs }, 16).unwrap_or(0);
    let mut info = WalletInfo::default();
    info.balance = Some(fmt_units(wei, 18, "ETH"));
    // riwayat butuh indexer; coba blockscout (publik, tanpa key)
    let bs = match net {
        Network::Mainnet => "https://eth.blockscout.com/api/v2",
        _ => "https://eth-sepolia.blockscout.com/api/v2",
    };
    if let Ok(v) = get_json(&format!("{}/addresses/{}/transactions", bs, addr)) {
        if let Some(items) = v["items"].as_array() {
            for it in items.iter().take(6) {
                let hash = it["hash"].as_str().unwrap_or("?");
                let ts = it["timestamp"].as_str().unwrap_or("");
                let val = it["value"].as_str().unwrap_or("0").parse::<u128>().unwrap_or(0);
                info.history.push((
                    format!("{} ETH", fmt_units(val, 18, "").trim_end()),
                    format!("{}  {}", ts, &hash[..10.min(hash.len())]),
                ));
            }
        }
    }
    Ok(info)
}

const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

fn sol_rpc(net: Network, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let url = crate::models::endpoint(
        "OCW_SOL_RPC",
        match net {
            Network::Mainnet => "https://api.mainnet-beta.solana.com",
            _ => "https://api.devnet.solana.com",
        },
    );
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let v = post_json(&url, &body)?;
    if let Some(err) = v.get("error") {
        return Err(format!("RPC error: {}", err));
    }
    v.get("result").cloned().ok_or_else(|| "RPC tanpa result".into())
}

fn sol(addr: &str, net: Network) -> Result<WalletInfo, String> {
    let bal = sol_rpc(net, "getBalance", serde_json::json!([addr]))?;
    let lamports = bal["value"].as_u64().unwrap_or(0) as u128;
    let mut info = WalletInfo::default();
    info.balance = Some(fmt_units(lamports, 9, "SOL"));
    if let Ok(sigs) = sol_rpc(net, "getSignaturesForAddress", serde_json::json!([addr, {"limit": 6}])) {
        if let Some(arr) = sigs.as_array() {
            for s in arr {
                let sig = s["signature"].as_str().unwrap_or("?");
                let time = s["blockTime"].as_u64().map(fmt_time).unwrap_or_else(|| "pending".into());
                let status = if s["err"].is_null() { "ok" } else { "err" };
                info.history.push((status.to_string(), format!("{}  {}", time, &sig[..10.min(sig.len())])));
            }
        }
    }
    if let Ok(v) = sol_rpc(
        net,
        "getTokenAccountsByOwner",
        serde_json::json!([addr, {"programId": TOKEN_PROGRAM}, {"encoding": "jsonParsed"}]),
    ) {
        if let Some(arr) = v["value"].as_array() {
            let mut n = 0u32;
            for a in arr {
                let info_t = &a["account"]["data"]["parsed"]["info"]["tokenAmount"];
                if info_t["decimals"].as_u64() == Some(0) && info_t["amount"].as_str() == Some("1") {
                    n += 1;
                }
            }
            info.nfts = Some(n);
        }
    }
    Ok(info)
}

fn ton(addr: &str, net: Network) -> Result<WalletInfo, String> {
    let base = crate::models::endpoint(
        "OCW_TON_API",
        if net.testnet() { "https://testnet.tonapi.io/v2" } else { "https://tonapi.io/v2" },
    );
    let acc = get_json(&format!("{}/accounts/{}", base, addr))?;
    let mut info = WalletInfo::default();
    let nano = acc["balance"].as_u64().unwrap_or(0) as u128;
    info.balance = Some(fmt_units(nano, 9, "TON"));
    if let Ok(d) = get_json(&format!("{}/accounts/{}/dns/backresolve", base, addr)) {
        if let Some(dom) = d["domain"].as_str() {
            info.domain = Some(dom.to_string());
        }
    }
    if let Ok(v) = get_json(&format!("{}/accounts/{}/nfts?limit=100", base, addr)) {
        info.nfts = Some(v["nft_items"].as_array().map(|a| a.len() as u32).unwrap_or(0));
    }
    if let Ok(v) = get_json(&format!("{}/accounts/{}/events?limit=6", base, addr)) {
        if let Some(arr) = v["events"].as_array() {
            for e in arr {
                let ts = e["timestamp"].as_u64().map(fmt_time).unwrap_or_default();
                let preview = &e["actions"][0]["simple_preview"];
                let name = preview["name"].as_str().unwrap_or("event");
                info.history.push((name.to_string(), ts));
            }
        }
    }
    Ok(info)
}

fn trx(addr: &str, net: Network) -> Result<WalletInfo, String> {
    let base = crate::models::endpoint(
        "OCW_TRON_API",
        if net.testnet() { "https://nile.trongrid.io" } else { "https://api.trongrid.io" },
    );
    let acc = get_json(&format!("{}/v1/accounts/{}", base, addr))?;
    let mut info = WalletInfo::default();
    let sun = acc["data"][0]["balance"].as_u64().unwrap_or(0) as u128;
    info.balance = Some(fmt_units(sun, 6, "TRX"));
    if let Ok(v) = get_json(&format!("{}/v1/accounts/{}/transactions?limit=6", base, addr)) {
        if let Some(arr) = v["data"].as_array() {
            for tx in arr {
                let ts = tx["block_timestamp"].as_u64().map(|ms| fmt_time(ms / 1000)).unwrap_or_default();
                let txid = tx["txID"].as_str().unwrap_or("?");
                info.history.push(("transfer".into(), format!("{}  {}", ts, &txid[..10.min(txid.len())])));
            }
        }
    }
    Ok(info)
}

pub fn altcoin(netcode: &str, unit: &str, addr: &str) -> Result<WalletInfo, String> {
    let v = get_json(&format!("https://chain.so/api/v3/address/{}/{}", netcode, addr))?;
    let mut info = WalletInfo::default();
    let bal = v["data"]["balance"].as_str().and_then(|s| crate::tx_extra::parse_units(s, 8).ok()).unwrap_or(0);
    info.balance = Some(fmt_units(bal, 8, unit));
    Ok(info)
}

fn fmt_time(ts: u64) -> String {
    // tanpa crate waktu: tampilkan epoch agar netral
    format!("t={}", ts)
}

/// Saldo TON (nanoton) dari tonapi - dipakai untuk fallback derivasi mnemonic.
pub fn ton_balance(addr: &str, net: Network) -> Result<u64, String> {
    let base = crate::models::endpoint(
        "OCW_TON_API",
        if net.testnet() { "https://testnet.tonapi.io/v2" } else { "https://tonapi.io/v2" },
    );
    let acc = get_json(&format!("{}/accounts/{}", base, addr))?;
    Ok(acc["balance"].as_u64().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        assert_eq!(fmt_units(1_500_000_000_000_000_000, 18, "ETH"), "1.5 ETH");
        assert_eq!(fmt_units(0, 9, "SOL"), "0 SOL");
        assert_eq!(fmt_units(1, 8, "BTC"), "0.00000001 BTC");
        assert_eq!(fmt_units(123_456_789, 6, "TRX"), "123.456789 TRX");
    }

    #[test]
    #[ignore]
    fn live_info() {
        for (c, a, n) in [
            (Chain::BtcB32, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", Network::Mainnet),
            (Chain::Eth, "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", Network::Mainnet),
            (Chain::Sol, "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg", Network::Mainnet),
            (Chain::Ton, "0QAyeblnsQ0QjNtxzfTZYVIHngunOEpVALC0t5Ba5nthIHTS", Network::Mainnet),
        ] {
            let i = fetch(c, a, n);
            println!("{:?}: balance={:?} nfts={:?} domain={:?} history={} err={:?}", c, i.balance, i.nfts, i.domain, i.history.len(), i.error);
        }
    }
}
