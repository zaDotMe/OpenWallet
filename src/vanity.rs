//! Vanity engine: worker multiproses mencari address dengan prefix tertentu.
use crate::crypto;
use crate::models::{self, Chain, Network};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub enum Ev {
    Progress { tries: u64 },
    Found { address: String, secret: String, tried: u64, secs: f64 },
    Done,
}

/// Standar mnemonic yang dipakai saat mencari: BIP39 (12/24 kata, cepat)
/// atau TON standard (24 kata, PBKDF2 100k). `Off` berarti mode raw key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MnemonicMode {
    Off,
    Bip39,
    TonStandard,
}

pub struct Hunter {
    pub events: Receiver<Ev>,
    pub tries: AtomicU64,
    pub started: Instant,
    pub workers: usize,
    stop: Arc<AtomicBool>,
    handles: Vec<std::thread::JoinHandle<()>>,
    done: usize,
    pub running: bool,
    pub cancelled: bool,
    pub result: Option<(String, String, u64, f64)>,
    pub error: Option<String>,
    pub target: String,
    pub prefix: String,
    pub chain: Chain,
}

impl Hunter {
    pub fn start(chain: Chain, header: &str, prefix: &str, workers: usize, mnemonic: MnemonicMode, net: Network) -> Hunter {
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let target = crypto::target_with_header(chain, header, prefix, net);
        let cs = crypto::case_sensitive(chain);
        let mut handles = Vec::new();
        for w in 0..workers {
            let tx = tx.clone();
            let stop = stop.clone();
            let target = target.clone();
            let prefix = prefix.to_string();
            handles.push(std::thread::spawn(move || {
                worker(chain, w, prefix, target, cs, stop, tx, mnemonic, net);
            }));
        }
        Hunter {
            events: rx,
            tries: AtomicU64::new(0),
            started: Instant::now(),
            workers,
            stop,
            handles,
            done: 0,
            running: true,
            cancelled: false,
            result: None,
            error: None,
            target,
            prefix: prefix.to_string(),
            chain,
        }
    }

    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        loop {
            match self.events.try_recv() {
                Ok(Ev::Progress { tries }) => {
                    self.tries.fetch_add(tries, Ordering::Relaxed);
                    changed = true;
                }
                Ok(Ev::Found { address, secret, tried, secs }) => {
                    self.tries.fetch_add(tried, Ordering::Relaxed);
                    if self.result.is_none() {
                        self.result = Some((address, secret, self.tries.load(Ordering::Relaxed), secs));
                    }
                    self.stop.store(true, Ordering::SeqCst);
                    changed = true;
                }
                Ok(Ev::Done) => {
                    self.done += 1;
                    changed = true;
                }
                Err(_) => break,
            }
        }
        if self.done < self.workers && self.handles.iter().all(|h| h.is_finished()) {
            self.done = self.workers;
            if !self.cancelled && self.result.is_none() && self.error.is_none() {
                self.error = Some("pencarian berhenti tanpa hasil (coba prefix lebih pendek)".into());
            }
            changed = true;
        }
        if self.running && (self.stop.load(Ordering::SeqCst) || self.result.is_some() || self.done >= self.workers) {
            self.reap();
            self.running = false;
            changed = true;
        }
        changed
    }

    fn reap(&mut self) {
        for h in self.handles.drain(..) {
            if h.join().is_err() && self.error.is_none() && !self.cancelled {
                self.error = Some("worker panic".into());
            }
        }
    }

    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.stop.store(true, Ordering::SeqCst);
        self.reap();
        self.running = false;
    }

    pub fn elapsed(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    pub fn speed(&self) -> f64 {
        let t = self.elapsed();
        if t > 0.0 {
            self.tries.load(Ordering::Relaxed) as f64 / t
        } else {
            0.0
        }
    }
}

impl Drop for Hunter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

fn matches(addr: &str, target: &str, cs: bool) -> bool {
    if cs {
        addr.starts_with(target)
    } else {
        addr.to_lowercase().starts_with(target)
    }
}

fn negate_k(k: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let v = crypto::SECP_N[i] as i16 - k[i] as i16 - borrow;
        borrow = 0;
        let v = if v < 0 {
            borrow = 1;
            v + 256
        } else {
            v
        };
        out[i] = v as u8;
    }
    out
}

fn worker(chain: Chain, _wid: usize, _prefix: String, target: String, cs: bool, stop: Arc<AtomicBool>, tx: Sender<Ev>, mnemonic: MnemonicMode, net: Network) {
    let target = if cs { target } else { target.to_lowercase() };
    let mut tries: u64 = 0;
    let mut total: u64 = 0;
    let t0 = Instant::now();
    let mut last = t0;
    const LIMIT: u64 = 500_000_000;

    // mode mnemonic BIP39: hasilnya 24 kata yang bisa diimpor wallet
    if mnemonic == MnemonicMode::Bip39 && crypto::bip39_supported(chain) {
        loop {
            if stop.load(Ordering::Relaxed) || total >= LIMIT {
                break;
            }
            let mut ent = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ent);
            let Some(phrase) = crypto::bip39_from_entropy(&ent) else { continue };
            let Some(key) = crypto::key_from_bip39(chain, &phrase, net) else { continue };
            let addr = match chain {
                Chain::Sol => crypto::sol_address(&key),
                Chain::Ton | Chain::TonV4 => {
                    let pk = crypto::ed_pub(&key);
                    if chain == Chain::Ton { crypto::ton_address(&pk, net) } else { crypto::ton_address_v4(&pk, net) }
                }
                _ => crypto::address_from_key(chain, &key, net).unwrap_or_default(),
            };
            if addr.is_empty() {
                continue;
            }
            tries += 1;
            total += 1;
            if matches(&addr, &target, cs) {
                let _ = tx.send(Ev::Found {
                    address: addr,
                    secret: format!("bip39={}", phrase),
                    tried: tries,
                    secs: t0.elapsed().as_secs_f64(),
                });
                break;
            }
            if last.elapsed() > Duration::from_millis(300) {
                let _ = tx.send(Ev::Progress { tries });
                tries = 0;
                last = Instant::now();
            }
        }
        let _ = tx.send(Ev::Done);
        return;
    }

    match chain {
        Chain::Sol => loop {
            if stop.load(Ordering::Relaxed) || total >= LIMIT {
                break;
            }
            let mut seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
            let addr = crypto::sol_address(&seed);
            tries += 1;
            total += 1;
            if matches(&addr, &target, cs) {
                let _ = tx.send(Ev::Found {
                    address: addr,
                    secret: crypto::secret_display(chain, &seed),
                    tried: tries,
                    secs: t0.elapsed().as_secs_f64(),
                });
                break;
            }
            if last.elapsed() > Duration::from_millis(300) {
                let _ = tx.send(Ev::Progress { tries });
                tries = 0;
                last = Instant::now();
            }
        },
        Chain::Ton | Chain::TonV4 => loop {
            if stop.load(Ordering::Relaxed) || total >= LIMIT {
                break;
            }
            let (addr, secret) = if mnemonic == MnemonicMode::TonStandard {
                // mnemonic mode: hasilnya 24 kata yang bisa diimpor Tonkeeper
                let Some((phrase, key)) = crypto::ton_mnemonic_try() else { break };
                let pk = crypto::ed_pub(&key);
                let addr = if chain == Chain::Ton {
                    crypto::ton_address(&pk, net)
                } else {
                    crypto::ton_address_v4(&pk, net)
                };
                (addr, format!("mnemonic={}", phrase))
            } else {
                let mut seed = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
                let pk = crypto::ed_pub(&seed);
                let addr = if chain == Chain::Ton {
                    crypto::ton_address(&pk, net)
                } else {
                    crypto::ton_address_v4(&pk, net)
                };
                (addr, crypto::secret_display(chain, &seed))
            };
            tries += 1;
            total += 1;
            if matches(&addr, &target, cs) {
                let _ = tx.send(Ev::Found {
                    address: addr,
                    secret,
                    tried: tries,
                    secs: t0.elapsed().as_secs_f64(),
                });
                break;
            }
            if last.elapsed() > Duration::from_millis(300) {
                let _ = tx.send(Ev::Progress { tries });
                tries = 0;
                last = Instant::now();
            }
        },
        _ => {
            // secp256k1: titik awal acak, lalu P += G dengan batch inversion
            use k256::elliptic_curve::sec1::ToEncodedPoint;
            use k256::elliptic_curve::{BatchNormalize, PrimeField};
            let mut k_bytes = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut k_bytes);
            k_bytes[0] &= 0x7f;
            if k_bytes == [0u8; 32] {
                k_bytes[31] = 1;
            }
            let scalar: Option<k256::Scalar> = k256::Scalar::from_repr(k_bytes.into()).into();
            let Some(scalar) = scalar else {
                let _ = tx.send(Ev::Done);
                return;
            };
            let g = k256::ProjectivePoint::GENERATOR;
            let mut p = g * scalar;
            const BATCH: usize = 1024;
            'outer: loop {
                if stop.load(Ordering::Relaxed) || total >= LIMIT {
                    break;
                }
                let n = BATCH.min((LIMIT - total) as usize);
                let mut pts = Vec::with_capacity(n);
                for _ in 0..n {
                    p += g;
                    pts.push(p);
                }
                let affines = k256::ProjectivePoint::batch_normalize(&mut pts[..]);
                for a in affines {
                    // k untuk titik ini = k_bytes + 1
                    let mut carry = 1u16;
                    for i in (0..32).rev() {
                        if carry == 0 {
                            break;
                        }
                        let v = k_bytes[i] as u16 + carry;
                        k_bytes[i] = (v & 0xff) as u8;
                        carry = v >> 8;
                    }
                    tries += 1;
                    total += 1;
                    let ep = a.to_encoded_point(false);
                    let b = ep.as_bytes();
                    if b.len() != 65 {
                        continue;
                    }
                    let mut x = [0u8; 32];
                    let mut y = [0u8; 32];
                    x.copy_from_slice(&b[1..33]);
                    y.copy_from_slice(&b[33..65]);
                    if let Some(addr) = crypto::address_from_point(chain, &x, &y, net) {
                        if matches(&addr, &target, cs) {
                            let secret = match chain {
                                Chain::BtcTaproot => {
                                    // address memakai lift_x (y genap); jika y ganjil, kunci sebenarnya n-k
                                    let kk = if y[31] & 1 == 1 { negate_k(&k_bytes) } else { k_bytes };
                                    crypto::btc_wif(&kk, net).unwrap_or_default()
                                }
                                Chain::BtcB32 | Chain::BtcLegacy => crypto::btc_wif(&k_bytes, net).unwrap_or_default(),
                                Chain::LtcB32 | Chain::LtcLegacy | Chain::Doge => {
                                    crypto::wif(crypto::wif_prefix(chain, net), &k_bytes)
                                }
                                _ => crypto::to_hex(&k_bytes),
                            };
                            let _ = tx.send(Ev::Found {
                                address: addr,
                                secret,
                                tried: tries,
                                secs: t0.elapsed().as_secs_f64(),
                            });
                            break 'outer;
                        }
                    }
                }
                if last.elapsed() > Duration::from_millis(300) {
                    let _ = tx.send(Ev::Progress { tries });
                    tries = 0;
                    last = Instant::now();
                }
            }
        }
    }
    let _ = tx.send(Ev::Done);
}


pub fn append_found(path: &std::path::Path, chain: Chain, prefix: &str, addr: &str, secret: &str) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "chain={} prefix={} address={} secret={}", models::chain_spec(chain).key, prefix, addr, secret)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_found(chain: Chain, prefix: &str, mnemonic: bool) -> Option<(String, String)> {
        let mode = if mnemonic { MnemonicMode::Bip39 } else { MnemonicMode::Off };
        let header = crypto::base_for(chain, Network::Mainnet);
        let mut h = Hunter::start(chain, header, prefix, 2, mode, Network::Mainnet);
        let deadline = Instant::now() + Duration::from_secs(180);
        while Instant::now() < deadline {
            h.poll();
            if let Some((addr, secret, _, _)) = &h.result {
                let r = Some((addr.clone(), secret.clone()));
                h.cancel();
                return r;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        h.cancel();
        None
    }

    #[test]
    fn finds_btc_and_sol() {
        let btc = wait_found(Chain::BtcB32, "z", false).expect("btc timeout");
        assert!(btc.0.starts_with("bc1qz"), "{}", btc.0);
        assert!(btc.1.starts_with('K') || btc.1.starts_with('L'), "{}", btc.1);
        // kunci yang dilaporkan harus menurunkan address yang sama
        let k = crypto::wif_decode(&btc.1).unwrap();
        assert_eq!(crypto::address_from_key(Chain::BtcB32, &k, Network::Mainnet).unwrap(), btc.0);
        let sol = wait_found(Chain::Sol, "a", false).expect("sol timeout");
        assert!(sol.0.starts_with('a'), "{}", sol.0);
        let ks = crypto::key_from_secret(&sol.1).unwrap();
        assert_eq!(crypto::sol_address(&ks), sol.0);
        // mode mnemonic BIP39: secret berupa 24 kata yang bisa diimpor
        let eth = wait_found(Chain::Eth, "a", true).expect("eth mnemonic timeout");
        assert!(eth.1.starts_with("bip39="), "{}", eth.1);
        let phrase = eth.1.trim_start_matches("bip39=");
        assert_eq!(
            crypto::address_for_secret(Chain::Eth, &eth.1, Network::Mainnet).unwrap(),
            eth.0
        );
        assert_eq!(phrase.split_whitespace().count(), 24);
    }

    #[test]
    #[ignore]
    fn speed_probe() {
        for chain in [Chain::BtcB32, Chain::Eth, Chain::Sol, Chain::Ton] {
            let mut h = Hunter::start(chain, crypto::base_for(chain, Network::Mainnet), "zzzzzzzzzz", 2, MnemonicMode::Off, Network::Mainnet);
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(3) {
                h.poll();
                std::thread::sleep(Duration::from_millis(30));
            }
            println!("{:?} raw: {:.0}/s tries={}", chain, h.speed(), h.tries.load(Ordering::Relaxed));
            h.cancel();
        }
        for (chain, mode) in [(Chain::Eth, MnemonicMode::Bip39), (Chain::Ton, MnemonicMode::TonStandard)] {
            let mut h = Hunter::start(chain, crypto::base_for(chain, Network::Mainnet), "zzzzzzzzzz", 2, mode, Network::Mainnet);
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(5) {
                h.poll();
                std::thread::sleep(Duration::from_millis(30));
            }
            println!("{:?} mnemonic: {:.1}/s tries={}", chain, h.speed(), h.tries.load(Ordering::Relaxed));
            h.cancel();
        }
    }
}
