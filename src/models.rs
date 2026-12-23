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

/// GitHub Primer Dark: kanvas gelap, permukaan naik bertahap (makin terang)
/// supaya panel yang tidak menempel ke background tetap bisa dibedakan.
pub const DARK: Theme = Theme {
    bg_base: (13, 17, 23),      // canvas.default   #0d1117
    bg_raised: (21, 27, 35),    // canvas.subtle    #151b23
    bg_high: (33, 38, 45),      //                  #21262d
    bg_max: (48, 54, 61),       //                  #30363d
    bg_sel: (23, 38, 60),       // accent.subtle gelap
    text: (230, 237, 243),      // fg.default       #e6edf3
    muted: (145, 152, 161),     // fg.muted         #9198a1
    faint: (110, 118, 129),     // fg.subtle        #6e7681
    border: (61, 68, 77),       // border.default   #3d444d
    primary: (230, 237, 243),
    primary_sel: (88, 166, 255), // accent.fg       #58a6ff
    error: (248, 81, 73),       // danger.fg        #f85149
    warning: (210, 153, 34),    // attention.fg     #d29922
    success: (63, 185, 80),     // success.fg       #3fb950
    info: (68, 147, 248),       // accent.fg        #4493f8
    scrollbar: (72, 79, 88),    //                  #484f58
};

/// GitHub Primer Light: kanvas putih, panel turun jadi abu muda bertingkat.
pub const LIGHT: Theme = Theme {
    bg_base: (255, 255, 255),   // canvas.default   #ffffff
    bg_raised: (246, 248, 250), // canvas.subtle    #f6f8fa
    bg_high: (238, 241, 244),   //                  #eef1f4
    bg_max: (230, 234, 239),    //                  #e6eaef
    bg_sel: (221, 244, 255),    // accent.subtle    #ddf4ff
    text: (31, 35, 40),         // fg.default       #1f2328
    muted: (89, 99, 110),       // fg.muted         #59636e
    faint: (110, 119, 129),     // fg.subtle        #6e7781
    border: (208, 215, 222),    // border.default   #d0d7de
    primary: (31, 35, 40),
    primary_sel: (5, 80, 174),  // #0550ae di atas bg_sel
    error: (207, 34, 46),       // danger.fg        #cf222e
    warning: (154, 103, 0),     // attention.fg     #9a6700
    success: (26, 127, 55),     // success.fg       #1a7f37
    info: (9, 105, 218),        // accent.fg        #0969da
    scrollbar: (175, 184, 193), //                  #afb8c1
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
    Cosmos,
    Xrp,
    Bch,
    Kaspa,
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
    pub accent_light: Rgb,
    pub accent_dark: Rgb,
    pub warning: Option<&'static str>,
    pub symbol: &'static str,
}

pub const CHAINS: &[ChainSpec] = &[
    ChainSpec { id: Chain::BtcB32, key: "btc", title: "Bitcoin", family: "secp256k1", base: "bc1q", accent_light: (188, 76, 0), accent_dark: (219, 109, 40), warning: None, symbol: "₿" },
    ChainSpec { id: Chain::BtcLegacy, key: "btc-legacy", title: "Bitcoin Legacy", family: "secp256k1", base: "1", accent_light: (188, 76, 0), accent_dark: (219, 109, 40), warning: None, symbol: "₿" },
    ChainSpec { id: Chain::BtcTaproot, key: "btc-taproot", title: "Bitcoin Taproot", family: "secp256k1", base: "bc1p", accent_light: (188, 76, 0), accent_dark: (219, 109, 40), warning: None, symbol: "₿" },
    ChainSpec { id: Chain::Eth, key: "eth", title: "Ethereum / EVM", family: "secp256k1", base: "0x", accent_light: (9, 105, 218), accent_dark: (88, 166, 255), warning: None, symbol: "Ξ" },
    ChainSpec { id: Chain::Sol, key: "sol", title: "Solana", family: "ed25519", base: "", accent_light: (130, 80, 223), accent_dark: (171, 125, 248), warning: None, symbol: "◎" },
    ChainSpec { id: Chain::Ton, key: "ton", title: "Gram (TON)", family: "ed25519", base: "UQ", accent_light: (27, 124, 131), accent_dark: (57, 197, 207), warning: None, symbol: "◇" },
    ChainSpec { id: Chain::TonV4, key: "ton-v4", title: "Gram v4r2 (TON)", family: "ed25519", base: "UQ", accent_light: (27, 124, 131), accent_dark: (57, 197, 207), warning: None, symbol: "◇" },
    ChainSpec { id: Chain::Trx, key: "trx", title: "Tron", family: "secp256k1", base: "T", accent_light: (207, 34, 46), accent_dark: (248, 81, 73), warning: None, symbol: "✦" },
    ChainSpec { id: Chain::LtcB32, key: "ltc", title: "Litecoin", family: "secp256k1", base: "ltc1q", accent_light: (89, 99, 110), accent_dark: (145, 152, 161), warning: None, symbol: "Ł" },
    ChainSpec { id: Chain::LtcLegacy, key: "ltc-legacy", title: "Litecoin Legacy", family: "secp256k1", base: "L", accent_light: (89, 99, 110), accent_dark: (145, 152, 161), warning: None, symbol: "Ł" },
    ChainSpec { id: Chain::Doge, key: "doge", title: "Dogecoin", family: "secp256k1", base: "D", accent_light: (154, 103, 0), accent_dark: (210, 153, 34), warning: None, symbol: "Ð" },
    ChainSpec { id: Chain::Cosmos, key: "cosmos", title: "Cosmos", family: "secp256k1", base: "cosmos1", accent_light: (191, 57, 137), accent_dark: (247, 120, 186), warning: None, symbol: "⚛" },
    ChainSpec { id: Chain::Xrp, key: "xrp", title: "XRP Ledger", family: "secp256k1", base: "r", accent_light: (89, 99, 110), accent_dark: (145, 152, 161), warning: None, symbol: "✕" },
    ChainSpec { id: Chain::Bch, key: "bch", title: "Bitcoin Cash", family: "secp256k1", base: "bitcoincash:q", accent_light: (26, 127, 55), accent_dark: (63, 185, 80), warning: None, symbol: "B" },
    ChainSpec { id: Chain::Kaspa, key: "kaspa", title: "Kaspa", family: "secp256k1", base: "kaspa:", accent_light: (27, 124, 131), accent_dark: (57, 197, 207), warning: None, symbol: "◆" },
];

impl ChainSpec {
    /// Aksen chain menyesuaikan mode: versi gelap lebih terang, versi terang lebih pekat,
    /// supaya tetap terbaca di atas background masing-masing.
    pub fn accent(&self, dark: bool) -> Rgb {
        if dark { self.accent_dark } else { self.accent_light }
    }
}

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
