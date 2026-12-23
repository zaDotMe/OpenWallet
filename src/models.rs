use std::collections::HashMap;

pub type Rgb = (u8, u8, u8);

#[derive(Clone, Copy)]
pub struct Theme {
    pub bg_base: Rgb,
    pub bg_raised: Rgb,
    pub bg_high: Rgb,
    pub bg_max: Rgb,
    pub bg_sel: Rgb,
    pub text: Rgb,
    pub muted: Rgb,
    pub faint: Rgb,
    pub border: Rgb,
    pub primary: Rgb,
    pub primary_sel: Rgb,
    pub error: Rgb,
    pub warning: Rgb,
    pub success: Rgb,
    pub info: Rgb,
    pub scrollbar: Rgb,
}

pub const DARK: Theme = Theme {
    bg_base: (8, 8, 8),
    bg_raised: (20, 20, 20),
    bg_high: (32, 32, 32),
    bg_max: (48, 48, 48),
    bg_sel: (35, 52, 75),
    text: (255, 255, 255),
    muted: (128, 128, 128),
    faint: (96, 96, 96),
    border: (72, 72, 72),
    primary: (255, 255, 255),
    primary_sel: (118, 153, 254),
    error: (239, 108, 108),
    warning: (245, 167, 66),
    success: (158, 231, 122),
    info: (118, 153, 254),
    scrollbar: (96, 96, 96),
};

pub const LIGHT: Theme = Theme {
    bg_base: (255, 255, 255),
    bg_raised: (242, 242, 242),
    bg_high: (238, 238, 238),
    bg_max: (230, 230, 230),
    bg_sel: (222, 232, 255),
    text: (16, 16, 16),
    muted: (100, 100, 100),
    faint: (120, 120, 120),
    border: (160, 160, 160),
    primary: (16, 16, 16),
    primary_sel: (47, 84, 200),
    error: (179, 38, 30),
    warning: (138, 90, 0),
    success: (27, 127, 27),
    info: (47, 84, 200),
    scrollbar: (140, 140, 140),
};


#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Chain {
    BtcB32,
    BtcLegacy,
    BtcTaproot,
    Eth,
    Sol,
    Ton,
    TonV4,
    Trx,
    LtcB32,
    LtcLegacy,
    Doge,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Network {
    Mainnet,
    Testnet,
    Signet,
}

impl Network {
    pub fn testnet(self) -> bool {
        matches!(self, Network::Testnet | Network::Signet)
    }
    pub fn label(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet4",
            Network::Signet => "signet",
        }
    }
    pub fn toggle(self) -> Network {
        match self {
            Network::Mainnet => Network::Testnet,
            Network::Testnet => Network::Signet,
            Network::Signet => Network::Mainnet,
        }
    }
}

#[derive(Clone, Copy)]
pub struct ChainSpec {
    pub id: Chain,
    pub key: &'static str,
    pub title: &'static str,
    pub family: &'static str,
    pub base: &'static str,
    pub accent: Rgb,
    pub warning: Option<&'static str>,
    pub symbol: &'static str,
}

pub const CHAINS: &[ChainSpec] = &[
    ChainSpec { id: Chain::BtcB32, key: "btc", title: "Bitcoin", family: "secp256k1", base: "bc1q", accent: (247, 147, 26), warning: None, symbol: "₿" },
    ChainSpec { id: Chain::BtcLegacy, key: "btc-legacy", title: "Bitcoin Legacy", family: "secp256k1", base: "1", accent: (247, 147, 26), warning: None, symbol: "₿" },
    ChainSpec { id: Chain::BtcTaproot, key: "btc-taproot", title: "Bitcoin Taproot", family: "secp256k1", base: "bc1p", accent: (247, 147, 26), warning: None, symbol: "₿" },
    ChainSpec { id: Chain::Eth, key: "eth", title: "Ethereum / EVM", family: "secp256k1", base: "0x", accent: (118, 153, 254), warning: None, symbol: "Ξ" },
    ChainSpec { id: Chain::Sol, key: "sol", title: "Solana", family: "ed25519", base: "", accent: (153, 69, 255), warning: None, symbol: "◎" },
    ChainSpec { id: Chain::Ton, key: "ton", title: "Gram (TON)", family: "ed25519", base: "UQ", accent: (0, 152, 234), warning: None, symbol: "◇" },
    ChainSpec { id: Chain::TonV4, key: "ton-v4", title: "Gram v4r2 (TON)", family: "ed25519", base: "UQ", accent: (0, 152, 234), warning: None, symbol: "◇" },
    ChainSpec { id: Chain::Trx, key: "trx", title: "Tron", family: "secp256k1", base: "T", accent: (255, 6, 10), warning: None, symbol: "✦" },
    ChainSpec { id: Chain::LtcB32, key: "ltc", title: "Litecoin", family: "secp256k1", base: "ltc1q", accent: (191, 187, 187), warning: None, symbol: "Ł" },
    ChainSpec { id: Chain::LtcLegacy, key: "ltc-legacy", title: "Litecoin Legacy", family: "secp256k1", base: "L", accent: (191, 187, 187), warning: None, symbol: "Ł" },
    ChainSpec { id: Chain::Doge, key: "doge", title: "Dogecoin", family: "secp256k1", base: "D", accent: (196, 161, 44), warning: None, symbol: "Ð" },
];

pub fn chain_spec(c: Chain) -> &'static ChainSpec {
    CHAINS.iter().find(|s| s.id == c).unwrap_or(&CHAINS[0])
}

/// Endpoint publik default, bisa di-override lewat env var agar user bisa
/// memakai node/proxy sendiri (tidak terikat satu provider).
pub fn endpoint(env: &str, default: &str) -> String {
    std::env::var(env)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

pub fn all_chains() -> &'static [ChainSpec] {
    CHAINS
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Wallet,
    Watch,
    Vanity,
}

#[derive(Clone)]
pub struct Entry {
    pub kind: Kind,
    pub name: String,
    pub chain: Chain,
    pub address: String,
    pub secret: Option<String>,
    pub note: String,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("chain", &self.chain)
            .field("address", &self.address)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("note", &self.note)
            .finish()
    }
}

impl Entry {
    pub fn tag(&self) -> &'static str {
        match self.kind {
            Kind::Wallet => "WALLET",
            Kind::Watch => "WATCH",
            Kind::Vanity => "VANITY",
        }
    }
}

#[derive(Default)]
pub struct Vault {
    pub entries: Vec<Entry>,
}

pub fn entry_groups(entries: &[Entry]) -> Vec<(Chain, Vec<usize>)> {
    let mut groups: Vec<(Chain, Vec<usize>)> = Vec::new();
    let mut idx: HashMap<Chain, usize> = HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        match idx.get(&e.chain) {
            Some(&g) => groups[g].1.push(i),
            None => {
                idx.insert(e.chain, groups.len());
                groups.push((e.chain, vec![i]));
            }
        }
    }
    groups
}
