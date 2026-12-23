//! App state, key handling, dan rendering seluruh layar.
use crate::crypto;
use crate::models::{self, chain_spec, all_chains, Entry, Kind, Vault};
use crate::ui::{self, bg, fg, spinner, st, st_bold, truncate, width};
use crate::vanity::{self, Hunter};
use crate::vault;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};
use ratatui::Frame;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Home,
    Vault,
    Finder,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Chain,
    Header,
    Prefix,
    Mode,
    Scheme,
    Threads,
}

pub enum Dialog {
    None,
    Password { creating: bool, input: String, confirm: String, field: usize, error: Option<String> },
    Import { chain_i: usize, secret: String, name: String, field: usize, watch: bool, error: Option<String> },
    Generate { chain_i: usize, secret: String, address: String, error: Option<String> },
    MnemonicImport { chain_i: usize, words: Vec<String>, word_count: usize, active: usize, name: String, error: Option<String> },
    Settings { sel: usize },
    Send { idx: usize, to: String, amount: String, fee: String, field: usize, confirm: bool, error: Option<String>, result: Option<String> },
    SendNft { idx: usize, contract: String, token_id: String, to: String, gas: String, field: usize, confirm: bool, error: Option<String>, result: Option<String> },
    Help,
    ConfirmDelete { idx: usize },
    ConfirmReset { error: Option<String> },
}

#[derive(Clone, Copy)]
enum Hit {
    HomeItem(u8),
    Entry(usize),
    Chain(usize),
    ImportField(u8),
}

pub struct App {
    pub dark: bool,
    pub mode: Mode,
    pub home_i: usize,
    hits: std::cell::RefCell<Vec<(Rect, Hit)>>,
    pub vault: Vault,
    pub locked: bool,
    pub pass: String,
    pub saved: bool,
    pub sel: usize,
    pub chain_i: usize,
    pub header_i: usize,
    pub prefix: String,
    pub threads: usize,
    pub ton_mnemonic: bool,
    pub ton_bip39: bool,
    pub network: models::Network,
    pub field: Field,
    pub hunter: Option<Hunter>,
    pub tick: u64,
    pub toast: Option<(String, bool, Instant)>,
    pub dialog: Dialog,
    pub show_secret: bool,
    pub quit: bool,
    pub quit_armed: Option<Instant>,
    pub last_activity: Instant,
    pub last_found: Option<(String, String, PathBuf)>,
    pub found_saved: bool,
    pub info_cache: std::collections::HashMap<String, crate::chaininfo::WalletInfo>,
    info_rx: Option<(String, std::sync::mpsc::Receiver<crate::chaininfo::WalletInfo>)>,
    pub clip_clear: Option<(Instant, String)>,
}

impl App {
    pub fn new() -> App {
        let settings = load_settings();
        let lang = crate::i18n::Lang::from_code(settings.lang.as_deref().unwrap_or("en"));
        crate::i18n::set(lang);
        let threads = settings.threads.unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .clamp(1, 16)
        });
        let network = match settings.network.as_deref() {
            Some("testnet") => models::Network::Testnet,
            Some("signet") => models::Network::Signet,
            _ => models::Network::Mainnet,
        };
        let mut app = App {
            dark: settings.dark.unwrap_or(true),
            mode: Mode::Home,
            home_i: 0,
            hits: std::cell::RefCell::new(Vec::new()),
            vault: Vault::default(),
            locked: true,
            pass: String::new(),
            saved: false,
            sel: 0,
            chain_i: 0,
            header_i: 0,
            prefix: String::new(),
            threads,
            ton_mnemonic: settings.ton_mnemonic.unwrap_or(true),
            ton_bip39: false,
            network,
            field: Field::Prefix,
            hunter: None,
            tick: 0,
            toast: None,
            dialog: Dialog::None,
            show_secret: false,
            quit: false,
            quit_armed: None,
            last_activity: Instant::now(),
            last_found: None,
            found_saved: false,
            info_cache: std::collections::HashMap::new(),
            info_rx: None,
            clip_clear: None,
        };
        if vault::exists() {
            app.dialog = Dialog::Password {
                creating: false,
                input: String::new(),
                confirm: String::new(),
                field: 0,
                error: None,
            };
        }
        app
    }

    fn persist_settings(&self) {
        save_settings(&Settings {
            lang: Some(crate::i18n::current().code().to_string()),
            dark: Some(self.dark),
            network: Some(
                match self.network {
                    models::Network::Mainnet => "mainnet",
                    models::Network::Testnet => "testnet",
                    models::Network::Signet => "signet",
                }
                .to_string(),
            ),
            threads: Some(self.threads),
            ton_mnemonic: Some(self.ton_mnemonic),
        });
    }

    pub fn on_tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        if !self.locked && self.last_activity.elapsed() > Duration::from_secs(300) {
            self.lock_now();
            self.toast("Auto-lock: vault dikunci karena tidak ada aktivitas", false);
        }
        self.flush_hunter();
        if let Some((addr, rx)) = &self.info_rx {
            match rx.try_recv() {
                Ok(info) => {
                    self.info_cache.insert(addr.clone(), info);
                    self.info_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.info_cache.insert(
                        addr.clone(),
                        crate::chaininfo::WalletInfo { error: Some("gagal memuat info".into()), ..Default::default() },
                    );
                    self.info_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some((at, content)) = self.clip_clear.clone() {
            if at.elapsed() > Duration::from_secs(30) {
                if clipboard_text().as_deref() == Some(content.as_str()) {
                    copy("");
                }
                self.clip_clear = None;
            }
        }
    }

    fn request_quit(&mut self) {
        match self.quit_armed {
            Some(t) if t.elapsed() < Duration::from_secs(2) => self.quit = true,
            _ => {
                self.quit_armed = Some(Instant::now());
                self.toast("Tekan q lagi untuk keluar", false);
            }
        }
    }

    fn flush_hunter(&mut self) {
        let Some(h) = self.hunter.as_mut() else { return };
        h.poll();
        if let Some((addr, secret, _tries, _secs)) = h.result.clone() {
            if self.last_found.as_ref().map(|f| &f.0) != Some(&addr) {
                let path = PathBuf::from("ocw_found.txt");
                match vanity::append_found(&path, h.chain, &h.prefix, &addr, &secret) {
                    Ok(_) => {
                        self.found_saved = true;
                        self.last_found = Some((addr, secret, path));
                        self.toast("Address ditemukan dan disimpan", false);
                    }
                    Err(e) => {
                        self.found_saved = false;
                        self.last_found = Some((addr, secret, path));
                        self.toast(&format!("ditemukan tapi gagal simpan: {}", e), true);
                    }
                }
            }
        }
    }

    fn header_choices(&self) -> Vec<&'static str> {
        crypto::header_choices(all_chains()[self.chain_i].id, self.network)
    }

    fn current_header(&self) -> &'static str {
        let choices = self.header_choices();
        choices[self.header_i.min(choices.len().saturating_sub(1))]
    }

    fn mnemonic_mode(&self) -> vanity::MnemonicMode {
        use vanity::MnemonicMode;
        let chain = all_chains()[self.chain_i].id;
        if !self.ton_mnemonic {
            MnemonicMode::Off
        } else if matches!(chain, models::Chain::Ton | models::Chain::TonV4) && !self.ton_bip39 {
            MnemonicMode::TonStandard
        } else {
            MnemonicMode::Bip39
        }
    }

    pub fn lock_now(&mut self) {
        use zeroize::Zeroize;
        if let Some(mut h) = self.hunter.take() {
            h.cancel();
        }
        if let Some((_, content)) = self.clip_clear.clone() {
            if clipboard_text().as_deref() == Some(content.as_str()) {
                copy("");
            }
        }
        self.clip_clear = None;
        for e in self.vault.entries.iter_mut() {
            if let Some(s) = e.secret.as_mut() {
                s.zeroize();
            }
        }
        self.vault = Vault::default();
        self.pass.zeroize();
        self.show_secret = false;
        self.last_found = None;
        self.sel = 0;
        self.locked = true;
        self.mode = Mode::Home;
        if !matches!(self.dialog, Dialog::Password { .. }) {
            self.dialog = Dialog::None;
        }
    }

    fn toast(&mut self, msg: &str, err: bool) {
        self.toast = Some((msg.to_string(), err, Instant::now()));
    }

    pub fn entry(&self) -> Option<&Entry> {
        self.vault.entries.get(self.sel)
    }

    fn clamp_sel(&mut self) {
        if self.vault.entries.is_empty() {
            self.sel = 0;
        } else {
            self.sel = self.sel.min(self.vault.entries.len() - 1);
        }
    }

    fn request_info(&mut self, force: bool) {
        if self.locked {
            return;
        }
        let Some(e) = self.entry() else { return };
        let addr = e.address.clone();
        let chain = e.chain;
        if force {
            self.info_cache.remove(&addr);
        }
        if self.info_cache.contains_key(&addr) {
            return;
        }
        if let Some((pending, _)) = &self.info_rx {
            if pending == &addr {
                return;
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let a = addr.clone();
        let net = self.network;
        std::thread::spawn(move || {
            let info = crate::chaininfo::fetch(chain, &a, net);
            let _ = tx.send(info);
        });
        self.info_rx = Some((addr, rx));
    }

    fn save_vault(&mut self) -> bool {
        if self.pass.is_empty() {
            self.toast("password kosong: tidak bisa menyimpan", true);
            return false;
        }
        match vault::save(&self.vault, &self.pass) {
            Ok(_) => {
                self.saved = true;
                true
            }
            Err(e) => {
                self.saved = false;
                self.toast(&format!("gagal simpan: {}", e), true);
                false
            }
        }
    }

    // ---------------- key handling ----------------

    pub fn on_key(&mut self, key: KeyEvent) {
        self.last_activity = Instant::now();
        if key.code != KeyCode::Char('q') {
            self.quit_armed = None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('t') {
            self.dark = !self.dark;
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('n') {
            if !matches!(self.dialog, Dialog::None) {
                self.toast("Tutup dialog dulu untuk ganti jaringan", true);
                return;
            }
            if self.hunter.as_ref().map(|h| h.running).unwrap_or(false) {
                self.toast("Hentikan pencarian dulu untuk ganti jaringan", true);
                return;
            }
            self.network = self.network.toggle();
            self.info_cache.clear();
            self.info_rx = None;
            self.toast(&format!("jaringan: {}", self.network.label()), false);
            return;
        }
        let mut dlg = std::mem::replace(&mut self.dialog, Dialog::None);
        let handled = self.handle_dialog(&mut dlg, key);
        if !handled {
            self.dialog = dlg;
            match self.mode {
                Mode::Home => self.key_home(key),
                Mode::Vault => self.key_vault(key),
                Mode::Finder => self.key_finder(key),
            }
        } else if !matches!(self.dialog, Dialog::None) {
            // dialog tetap aktif
        }
        if !self.locked && matches!(self.mode, Mode::Vault) {
            self.request_info(false);
        }
    }

    fn handle_dialog(&mut self, dlg: &mut Dialog, key: KeyEvent) -> bool {
        let mut keep = true;
        match dlg {
            Dialog::Password { creating, input, confirm, field, error } => {
                match key.code {
                    KeyCode::F(2) if !*creating && vault::exists() => {
                        self.dialog = Dialog::ConfirmReset { error: None };
                        return true;
                    }
                    KeyCode::Esc => keep = false,
                    KeyCode::Enter => {
                        if *creating {
                            if *field == 0 {
                                *field = 1;
                            } else if input.chars().count() < 8 {
                                *error = Some("password minimal 8 karakter".into());
                            } else if input != confirm {
                                *error = Some("konfirmasi tidak cocok".into());
                            } else {
                                self.pass = input.clone();
                                self.saved = false;
                                if vault::exists() {
                                    *creating = false;
                                    *field = 0;
                                    *error = None;
                                    input.clear();
                                    confirm.clear();
                                    self.pass.clear();
                                } else if self.save_vault() {
                                    self.locked = false;
                                    self.mode = Mode::Vault;
                                    keep = false;
                                }
                            }
                        } else {
                            match vault::load(input) {
                                Ok(v) => {
                                    self.vault = v;
                                    self.pass = input.clone();
                                    self.locked = false;
                                    self.saved = true;
                                    self.mode = Mode::Vault;
                                    self.clamp_sel();
                                    keep = false;
                                }
                                Err(e) => *error = Some(e),
                            }
                        }
                    }
                    KeyCode::Backspace => {
                        *error = None;
                        if *creating && *field == 1 {
                            confirm.pop();
                        } else {
                            input.pop();
                        }
                    }
                    KeyCode::Tab => {
                        if *creating {
                            *field = (*field + 1) % 2;
                        }
                    }
                    KeyCode::Char(c) => {
                        *error = None;
                        if *creating && *field == 1 {
                            if confirm.chars().count() < 128 {
                                confirm.push(c);
                            }
                        } else if input.chars().count() < 128 {
                            input.push(c);
                        }
                    }
                    _ => {}
                }
            }
            Dialog::Import { chain_i, secret, name, field, watch, error } => match key.code {
                KeyCode::Esc => keep = false,
                KeyCode::F(3) => {
                    *watch = !*watch;
                    *error = None;
                }
                KeyCode::F(4) => {
                    self.dialog = Dialog::MnemonicImport {
                        chain_i: *chain_i,
                        words: vec![String::new(); 12],
                        word_count: 12,
                        active: 0,
                        name: String::new(),
                        error: None,
                    };
                    return true;
                }
                KeyCode::Tab => *field = (*field + 1) % 3,
                KeyCode::Left | KeyCode::Right | KeyCode::Up | KeyCode::Down if *field == 0 => {
                    let n = all_chains().len();
                    if matches!(key.code, KeyCode::Left | KeyCode::Up) {
                        *chain_i = (*chain_i + n - 1) % n;
                    } else {
                        *chain_i = (*chain_i + 1) % n;
                    }
                }
                KeyCode::Backspace => {
                    match *field {
                        1 => {
                            secret.pop();
                        }
                        2 => {
                            name.pop();
                        }
                        _ => {}
                    }
                }
                KeyCode::Enter => {
                    if *field == 0 {
                        *field = 1;
                    } else if *watch {
                        let spec = all_chains()[*chain_i];
                        let addr = secret.trim().to_string();
                        if let Err(e) = crate::tx_extra::validate_destination(spec.id, &addr, self.network) {
                            *error = Some(e);
                        } else if self.vault.entries.iter().any(|e| e.address == addr) {
                            *error = Some("address ini sudah ada di vault".into());
                        } else {
                            let nm = if name.trim().is_empty() {
                                format!("{} watch #{}", spec.title, self.vault.entries.len() + 1)
                            } else {
                                name.trim().to_string()
                            };
                            self.vault.entries.push(Entry {
                                kind: Kind::Watch,
                                name: nm,
                                chain: spec.id,
                                address: addr,
                                secret: None,
                                note: String::new(),
                            });
                            self.sel = self.vault.entries.len() - 1;
                            if self.save_vault() {
                                self.toast("Watch-only ditambahkan", false);
                                keep = false;
                            } else {
                                self.vault.entries.pop();
                                self.clamp_sel();
                                *error = Some("gagal menyimpan vault".into());
                            }
                        }
                    } else {
                    let spec = all_chains()[*chain_i];
                    match crypto::parse_secret(spec.id, secret, self.network) {
                        Ok(norm) => {
                            if let Some(addr) = crypto::address_for_secret(spec.id, &norm, self.network) {
                                if self.vault.entries.iter().any(|e| e.address == addr) {
                                    *error = Some("address ini sudah ada di vault (tidak ditambahkan)".into());
                                } else {
                                let nm = if name.trim().is_empty() {
                                    format!("{} #{}", spec.title, self.vault.entries.len() + 1)
                                } else {
                                    name.trim().to_string()
                                };
                                self.vault.entries.push(Entry {
                                    kind: Kind::Wallet,
                                    name: nm,
                                    chain: spec.id,
                                    address: addr,
                                    secret: Some(norm),
                                    note: String::new(),
                                });
                                self.sel = self.vault.entries.len() - 1;
                                if self.save_vault() {
                                    self.toast("Wallet ditambahkan", false);
                                    keep = false;
                                } else {
                                    self.vault.entries.pop();
                                    self.clamp_sel();
                                    *error = Some("gagal menyimpan vault, wallet tidak ditambahkan".into());
                                }
                                }
                            } else {
                                *error = Some("kunci tidak valid untuk chain ini".into());
                            }
                        }
                        Err(e) => *error = Some(e),
                    }
                    }
                }
                KeyCode::Char('s') if key.modifiers.contains(KeyModifiers::ALT) => {
                    self.show_secret = !self.show_secret;
                }
                KeyCode::Char(c) => {
                    match *field {
                        1 => {
                            if secret.chars().count() < 256 {
                                secret.push(c);
                            }
                        }
                        2 => {
                            if name.chars().count() < 64 {
                                name.push(c);
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            },
            Dialog::ConfirmDelete { idx } => match key.code {
                KeyCode::Char('y') => {
                    if *idx < self.vault.entries.len() {
                        let removed = self.vault.entries.remove(*idx);
                        self.clamp_sel();
                        if self.save_vault() {
                            self.toast("Wallet dihapus", false);
                        } else {
                            let pos = (*idx).min(self.vault.entries.len());
                            self.vault.entries.insert(pos, removed);
                        }
                    }
                    keep = false;
                }
                KeyCode::Char('n') | KeyCode::Esc | KeyCode::Enter => keep = false,
                _ => {}
            },
            Dialog::Generate { chain_i, secret, address, error } => match key.code {
                KeyCode::Esc => keep = false,
                KeyCode::Left | KeyCode::Right | KeyCode::Char('g') => {
                    let n = all_chains().len();
                    if key.code == KeyCode::Right {
                        *chain_i = (*chain_i + 1) % n;
                    } else if key.code == KeyCode::Left {
                        *chain_i = (*chain_i + n - 1) % n;
                    }
                    let chain = all_chains()[*chain_i];
                    match crate::crypto::gen_secret(chain.id) {
                        Some(s) => {
                            *address = crate::crypto::address_for_secret(chain.id, &s, self.network).unwrap_or_default();
                            *secret = s;
                            *error = None;
                        }
                        None => {
                            *address = String::new();
                            *secret = String::new();
                            *error = Some("gagal generate kunci".into());
                        }
                    }
                }
                KeyCode::Enter => {
                    let chain = all_chains()[*chain_i];
                    if address.is_empty() || secret.is_empty() {
                        *error = Some("address belum siap: tekan g untuk generate".into());
                    } else if self.vault.entries.iter().any(|e| &e.address == address) {
                        *error = Some("address ini sudah ada di vault".into());
                    } else {
                    let nm = format!("auto {} #{}", chain.title, self.vault.entries.len() + 1);
                    self.vault.entries.push(Entry {
                        kind: Kind::Wallet,
                        name: nm,
                        chain: chain.id,
                        address: address.clone(),
                        secret: Some(secret.clone()),
                        note: String::new(),
                    });
                    self.sel = self.vault.entries.len() - 1;
                    if self.save_vault() {
                        self.toast("Wallet otomatis ditambahkan", false);
                        keep = false;
                    } else {
                        self.vault.entries.pop();
                        self.clamp_sel();
                        *error = Some("gagal menyimpan vault".into());
                    }
                    }
                }
                _ => {}
            },
            Dialog::Send { idx, to, amount, fee, field, confirm, error, result } => match key.code {
                KeyCode::Esc => {
                    if *confirm {
                        *confirm = false;
                    } else {
                        keep = false;
                    }
                }
                KeyCode::Char('o') if result.is_some() => {
                    if let Some(txid) = result.as_deref() {
                        if let Some(e) = self.vault.entries.get(*idx) {
                            open_url(&crate::tx_extra::tx_explorer_url(e.chain, txid, self.network));
                        }
                    }
                }
                KeyCode::Char('y') if *confirm => match self.do_send(*idx, to, amount, fee) {
                    Ok(txid) => {
                        *result = Some(txid);
                        *confirm = false;
                        *error = None;
                    }
                    Err(e) => *error = Some(e),
                },
                KeyCode::Char('n') if *confirm => *confirm = false,
                KeyCode::Tab if !*confirm => *field = (*field + 1) % 3,
                KeyCode::Backspace if !*confirm => match *field {
                    0 => {
                        to.pop();
                    }
                    1 => {
                        amount.pop();
                    }
                    2 => {
                        fee.pop();
                    }
                    _ => {}
                },
                KeyCode::Enter => {
                    if result.is_some() {
                        keep = false;
                    } else if *confirm {
                        if !self.network.testnet() {
                            *error = Some("MAINNET: tekan y untuk benar-benar mengirim".into());
                        } else {
                            match self.do_send(*idx, to, amount, fee) {
                                Ok(txid) => {
                                    *result = Some(txid);
                                    *confirm = false;
                                }
                                Err(e) => *error = Some(e),
                            }
                        }
                    } else if *field < 2 {
                        *field += 1;
                    } else {
                        *confirm = true;
                        *error = None;
                    }
                }
                KeyCode::Char(c) if !*confirm => match *field {
                    0 => to.push(c),
                    1 => amount.push(c),
                    2 => fee.push(c),
                    _ => {}
                },
                _ => {}
            },
            Dialog::ConfirmReset { error } => match key.code {
                KeyCode::Char('y') => match vault::set_aside(&vault::vault_path()) {
                    Ok(dest) => {
                        let name = dest
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default();
                        self.dialog = Dialog::Password {
                            creating: true,
                            input: String::new(),
                            confirm: String::new(),
                            field: 0,
                            error: None,
                        };
                        self.locked = true;
                        self.vault = Vault::default();
                        self.pass.clear();
                        self.toast(&format!("Vault lama dipindah ke {}; buat vault baru", name), false);
                        return true;
                    }
                    Err(e) => *error = Some(e),
                },
                KeyCode::Char('n') | KeyCode::Esc => keep = false,
                _ => {}
            },
            Dialog::SendNft { idx, contract, token_id, to, gas, field, confirm, error, result } => match key.code {
                KeyCode::Esc => {
                    if *confirm {
                        *confirm = false;
                    } else {
                        keep = false;
                    }
                }
                KeyCode::Char('o') if result.is_some() => {
                    if let Some(txid) = result.as_deref() {
                        open_url(&crate::tx_extra::tx_explorer_url(models::Chain::Eth, txid, self.network));
                    }
                }
                KeyCode::Char('y') if *confirm => match self.do_send_nft(*idx, contract, token_id, to, gas) {
                    Ok(txid) => {
                        *result = Some(txid);
                        *confirm = false;
                        *error = None;
                    }
                    Err(e) => *error = Some(e),
                },
                KeyCode::Char('n') if *confirm => *confirm = false,
                KeyCode::Tab if !*confirm => *field = (*field + 1) % 4,
                KeyCode::Backspace if !*confirm => match *field {
                    0 => {
                        contract.pop();
                    }
                    1 => {
                        token_id.pop();
                    }
                    2 => {
                        to.pop();
                    }
                    3 => {
                        gas.pop();
                    }
                    _ => {}
                },
                KeyCode::Enter => {
                    if result.is_some() {
                        keep = false;
                    } else if *confirm {
                        if !self.network.testnet() {
                            *error = Some("MAINNET: tekan y untuk benar-benar mengirim".into());
                        } else {
                            match self.do_send_nft(*idx, contract, token_id, to, gas) {
                                Ok(txid) => {
                                    *result = Some(txid);
                                    *confirm = false;
                                    *error = None;
                                }
                                Err(e) => *error = Some(e),
                            }
                        }
                    } else if *field < 3 {
                        *field += 1;
                    } else {
                        *confirm = true;
                        *error = None;
                    }
                }
                KeyCode::Char(c) if !*confirm => match *field {
                    0 => contract.push(c),
                    1 => token_id.push(c),
                    2 => to.push(c),
                    3 => gas.push(c),
                    _ => {}
                },
                _ => {}
            },
            Dialog::MnemonicImport { chain_i, words, word_count, active, name, error } => {
                let cols = if *word_count == 12 { 2 } else { 3 };
                match key.code {
                    KeyCode::Esc => keep = false,
                    KeyCode::F(2) => {
                        *word_count = if *word_count == 12 { 24 } else { 12 };
                        words.resize(*word_count, String::new());
                        *active = 0;
                        *error = None;
                    }
                    KeyCode::F(3) => {
                        let n = all_chains().len();
                        *chain_i = (*chain_i + 1) % n;
                        *error = None;
                    }
                    KeyCode::Tab | KeyCode::Right => {
                        *active = (*active + 1).min(*word_count - 1);
                    }
                    KeyCode::BackTab | KeyCode::Left => {
                        *active = active.saturating_sub(1);
                    }
                    KeyCode::Up => {
                        *active = active.saturating_sub(cols);
                    }
                    KeyCode::Down => {
                        *active = (*active + cols).min(*word_count - 1);
                    }
                    KeyCode::Char(' ') => {
                        if !words[*active].is_empty() {
                            *active = (*active + 1).min(*word_count - 1);
                        }
                    }
                    KeyCode::Backspace => {
                        if words[*active].is_empty() {
                            if *active > 0 {
                                *active -= 1;
                            }
                        } else {
                            words[*active].pop();
                        }
                    }
                    KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        if words[*active].chars().count() < 24 {
                            words[*active].push(c.to_ascii_lowercase());
                        }
                    }
                    KeyCode::Enter => {
                        if let Some(pos) = words.iter().position(|w| w.is_empty()) {
                            *active = pos;
                            *error = Some("masih ada kata kosong".into());
                        } else {
                            let phrase = words.join(" ");
                            let spec = all_chains()[*chain_i];
                            // FALLBACK TON: frasa 24 kata bisa valid di 2 skema x 2 wallet.
                            // Cek saldo on-chain lalu pilih yang berisi dana.
                            if matches!(spec.id, models::Chain::Ton | models::Chain::TonV4) && words.len() == 24 {
                                let mut cands: Vec<(models::Chain, String, String, u64)> = Vec::new();
                                for sec in [format!("mnemonic={}", phrase), format!("bip39={}", phrase)] {
                                    for ch in [models::Chain::Ton, models::Chain::TonV4] {
                                        if let Some(addr) = crypto::address_for_secret(ch, &sec, self.network) {
                                            let bal = crate::chaininfo::ton_balance(&addr, self.network).unwrap_or(0);
                                            cands.push((ch, sec.clone(), addr, bal));
                                        }
                                    }
                                }
                                cands.sort_by(|a, b| b.3.cmp(&a.3));
                                if let Some((ch, sec, addr, bal)) = cands.first().cloned() {
                                    if self.vault.entries.iter().any(|e| e.address == addr) {
                                        *error = Some("address ini sudah ada di vault".into());
                                    } else {
                                        let scheme = if sec.starts_with("mnemonic=") { "TON standard" } else { "BIP39" };
                                        let nm = if name.trim().is_empty() {
                                            format!("{} mnemonic #{}", chain_spec(ch).title, self.vault.entries.len() + 1)
                                        } else {
                                            name.trim().to_string()
                                        };
                                        self.vault.entries.push(Entry {
                                            kind: Kind::Wallet,
                                            name: nm,
                                            chain: ch,
                                            address: addr,
                                            secret: Some(sec),
                                            note: String::new(),
                                        });
                                        self.sel = self.vault.entries.len() - 1;
                                        if self.save_vault() {
                                            self.toast(
                                                &format!("Dipilih {} {} (saldo {} TON)", scheme, chain_spec(ch).title, bal as f64 / 1e9),
                                                false,
                                            );
                                            keep = false;
                                        } else {
                                            self.vault.entries.pop();
                                            self.clamp_sel();
                                            *error = Some("gagal menyimpan vault".into());
                                        }
                                    }
                                }
                            } else {
                            match crypto::parse_secret(spec.id, &phrase, self.network) {
                                Ok(norm) => match crypto::address_for_secret(spec.id, &norm, self.network) {
                                    Some(addr) => {
                                        if self.vault.entries.iter().any(|e| e.address == addr) {
                                            *error = Some("address ini sudah ada di vault".into());
                                        } else {
                                            let nm = if name.trim().is_empty() {
                                                format!("{} mnemonic #{}", spec.title, self.vault.entries.len() + 1)
                                            } else {
                                                name.trim().to_string()
                                            };
                                            self.vault.entries.push(Entry {
                                                kind: Kind::Wallet,
                                                name: nm,
                                                chain: spec.id,
                                                address: addr,
                                                secret: Some(norm),
                                                note: String::new(),
                                            });
                                            self.sel = self.vault.entries.len() - 1;
                                            if self.save_vault() {
                                                self.toast("Mnemonic ditambahkan", false);
                                                keep = false;
                                            } else {
                                                self.vault.entries.pop();
                                                self.clamp_sel();
                                                *error = Some("gagal menyimpan vault".into());
                                            }
                                        }
                                    }
                                    None => *error = Some("kunci tidak valid untuk chain ini".into()),
                                },
                                Err(e) => *error = Some(e),
                            }
                            }
                        }
                    }
                    _ => {}
                }
            }
            Dialog::Settings { sel } => match key.code {
                KeyCode::Esc => {
                    self.persist_settings();
                    keep = false;
                }
                KeyCode::Up | KeyCode::Char('k') => *sel = (*sel + 7) % 8,
                KeyCode::Down | KeyCode::Char('j') => *sel = (*sel + 1) % 8,
                KeyCode::Left | KeyCode::Right | KeyCode::Enter => {
                    let forward = !matches!(key.code, KeyCode::Left);
                    match *sel {
                        0 => {
                            use crate::i18n::Lang;
                            let next = if forward {
                                crate::i18n::current().next()
                            } else {
                                match crate::i18n::current() {
                                    Lang::En => Lang::Id,
                                    Lang::Id => Lang::En,
                                }
                            };
                            crate::i18n::set(next);
                        }
                        1 => self.dark = !self.dark,
                        2 => {
                            self.network = self.network.toggle();
                            self.info_cache.clear();
                            self.info_rx = None;
                        }
                        3 => {
                            if forward {
                                self.threads = (self.threads + 1).min(32);
                            } else {
                                self.threads = self.threads.saturating_sub(1).max(1);
                            }
                         }
                        4 => self.ton_mnemonic = !self.ton_mnemonic,
                        _ => {}
                    }
                }
                _ => {}
            },
            Dialog::Help => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?')) {
                    keep = false;
                }
            }
            Dialog::None => return false,
        }
        if keep {
            self.dialog = std::mem::replace(dlg, Dialog::None);
        } else {
            self.dialog = Dialog::None;
        }
        true
    }

    pub fn on_mouse(&mut self, m: crossterm::event::MouseEvent) {
        use crossterm::event::{MouseButton, MouseEventKind};
        self.last_activity = Instant::now();
        if !matches!(self.dialog, Dialog::None) {
            return;
        }
        match m.kind {
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let up = m.kind == MouseEventKind::ScrollUp;
                match self.mode {
                    Mode::Home => {
                        let n = self.home_items().len();
                        self.home_i = if up { (self.home_i + n - 1) % n } else { (self.home_i + 1) % n };
                    }
                    Mode::Vault => {
                        if up && self.sel > 0 {
                            self.sel -= 1;
                            self.show_secret = false;
                        } else if !up && self.sel + 1 < self.vault.entries.len() {
                            self.sel += 1;
                            self.show_secret = false;
                        }
                    }
                    Mode::Finder => {
                        let n = all_chains().len();
                        self.chain_i = if up { (self.chain_i + n - 1) % n } else { (self.chain_i + 1) % n };
                    }
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let hit = self
                    .hits
                    .borrow()
                    .iter()
                    .rev()
                    .find(|(r, _)| m.column >= r.x && m.column < r.x + r.width && m.row >= r.y && m.row < r.y + r.height)
                    .map(|(_, h)| *h);
                match hit {
                    Some(Hit::HomeItem(i)) => {
                        self.home_i = i as usize;
                        self.activate_home(i as usize);
                    }
                    Some(Hit::Entry(i)) => {
                        self.sel = i;
                        self.show_secret = false;
                    }
                    Some(Hit::Chain(i)) => self.chain_i = i,
                    Some(Hit::ImportField(f)) => {
                        if let Dialog::Import { field, .. } = &mut self.dialog {
                            *field = f as usize;
                        }
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }

    pub fn on_paste(&mut self, text: &str) {
        self.last_activity = Instant::now();
        let clean: String = text
            .chars()
            .map(|c| if matches!(c, '\n' | '\r' | '\t') { ' ' } else { c })
            .filter(|c| !c.is_control())
            .collect();
        fn push_capped(s: &mut String, txt: &str, cap: usize) {
            for c in txt.chars() {
                if s.chars().count() >= cap {
                    break;
                }
                s.push(c);
            }
        }
        match &mut self.dialog {
            Dialog::Password { creating, input, confirm, field, .. } => {
                let target = if *creating && *field == 1 { confirm } else { input };
                push_capped(target, &clean, 128);
            }
            Dialog::Import { secret, name, field, .. } => match *field {
                1 => push_capped(secret, &clean, 256),
                2 => push_capped(name, &clean, 64),
                _ => {}
            },
            Dialog::MnemonicImport { words, word_count, active, .. } => {
                for w in clean.split_whitespace() {
                    if *active >= *word_count {
                        break;
                    }
                    words[*active] = w.to_ascii_lowercase();
                    *active = (*active + 1).min(*word_count - 1);
                }
            }
            Dialog::Send { to, amount, fee, field, confirm, .. } if !*confirm => match *field {
                0 => push_capped(to, &clean, 120),
                1 => push_capped(amount, &clean, 40),
                2 => push_capped(fee, &clean, 20),
                _ => {}
            },
            Dialog::SendNft { contract, token_id, to, gas, field, confirm, .. } if !*confirm => match *field {
                0 => push_capped(contract, &clean, 60),
                1 => push_capped(token_id, &clean, 40),
                2 => push_capped(to, &clean, 60),
                3 => push_capped(gas, &clean, 20),
                _ => {}
            },
            _ => {
                if self.mode == Mode::Finder && self.field == Field::Prefix {
                    push_capped(&mut self.prefix, &clean, 16);
                }
            }
        }
    }

    fn home_items(&self) -> Vec<(&'static str, String)> {
        let t = |k: &str| crate::i18n::t(k);
        vec![
            (
                "enter",
                if !vault_exists_now() {
                    t("home.create")
                } else if self.locked {
                    t("home.open")
                } else {
                    t("home.list")
                },
            ),
            ("i", t("home.import")),
            ("a", t("home.auto")),
            ("v", t("home.vanity")),
            ("?", t("home.help")),
            (",", t("home.settings")),
            ("q", t("home.quit")),
        ]
    }

    fn activate_home(&mut self, i: usize) {
        match i {
            0 => {
                if self.locked {
                    self.dialog = Dialog::Password {
                        creating: !vault::exists(),
                        input: String::new(),
                        confirm: String::new(),
                        field: 0,
                        error: None,
                    };
                } else {
                    self.mode = Mode::Vault;
                }
            }
            1 => {
                if !self.locked {
                    self.mode = Mode::Vault;
                    self.dialog = Dialog::Import {
                        chain_i: 0,
                        secret: String::new(),
                        name: String::new(),
                        field: 1,
                        watch: false,
                        error: None,
                    };
                } else {
                    self.toast("Buka vault dulu (enter)", true);
                }
            }
            2 => {
                if !self.locked {
                    self.open_generate();
                } else {
                    self.toast("Buka vault dulu (enter)", true);
                }
            }
            3 => self.mode = Mode::Finder,
            4 => self.dialog = Dialog::Help,
            5 => self.dialog = Dialog::Settings { sel: 0 },
            _ => self.request_quit(),
        }
    }

    fn open_generate(&mut self) {
        let chain = all_chains()[self.chain_i];
        match crate::crypto::gen_secret(chain.id) {
            Some(secret) => {
                let address = crypto::address_for_secret(chain.id, &secret, self.network).unwrap_or_default();
                self.dialog = Dialog::Generate { chain_i: self.chain_i, secret, address, error: None };
            }
            None => self.toast("gagal generate kunci", true),
        }
    }

    fn export_colab(&mut self) {
        let spec = all_chains()[self.chain_i];
        let prefix = if self.prefix.is_empty() { "zax".to_string() } else { self.prefix.clone() };
        let nb = colab_notebook(spec.id, &prefix, self.threads, self.network);
        let path = PathBuf::from("colab_vanity.ipynb");
        match std::fs::write(&path, nb) {
            Ok(_) => {
                let copied = copy(&path.display().to_string());
                self.toast(
                    &format!(
                        "Notebook disimpan: colab_vanity.ipynb{}",
                        if copied { " (path dicopy ke clipboard)" } else { "" }
                    ),
                    false,
                );
            }
            Err(e) => self.toast(&format!("gagal tulis notebook: {}", e), true),
        }
    }

    fn do_send(&mut self, idx: usize, to: &str, amount: &str, fee: &str) -> Result<String, String> {
        let (chain, addr, secret) = self
            .vault
            .entries
            .get(idx)
            .map(|e| (e.chain, e.address.clone(), e.secret.clone().unwrap_or_default()))
            .ok_or("wallet tidak ditemukan")?;
        let k = crypto::key_for_secret(chain, &secret, self.network).ok_or("kunci tidak bisa dipakai")?;
        crate::tx_extra::send_testnet(chain, &k, &addr, to, amount, fee, self.network)
    }

    fn do_send_nft(&mut self, idx: usize, contract: &str, token_id: &str, to: &str, gas: &str) -> Result<String, String> {
        let (chain, addr, secret) = self
            .vault
            .entries
            .get(idx)
            .map(|e| (e.chain, e.address.clone(), e.secret.clone().unwrap_or_default()))
            .ok_or("wallet tidak ditemukan")?;
        let k = crypto::key_for_secret(chain, &secret, self.network).ok_or("kunci tidak bisa dipakai")?;
        let token: u128 = token_id.trim().parse().map_err(|_| "token id harus angka")?;
        let gwei = if gas.trim().is_empty() { 0 } else { crate::tx_extra::parse_units(gas, 9)? };
        crate::tx_extra::send_eth_nft(&k, &addr, contract, to, token, gwei, self.network)
    }

    fn key_home(&mut self, key: KeyEvent) {
        let n = self.home_items().len();
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.home_i = (self.home_i + n - 1) % n,
            KeyCode::Down | KeyCode::Char('j') => self.home_i = (self.home_i + 1) % n,
            KeyCode::Enter | KeyCode::Char('n') => self.activate_home(self.home_i),
            KeyCode::Char('i') => self.activate_home(1),
            KeyCode::Char('a') => self.activate_home(2),
            KeyCode::Char('v') => self.mode = Mode::Finder,
            KeyCode::Char(',') => self.dialog = Dialog::Settings { sel: 0 },
            KeyCode::Char('?') => self.dialog = Dialog::Help,
            KeyCode::F(2) if vault::exists() && self.locked => self.dialog = Dialog::ConfirmReset { error: None },
            KeyCode::Char('q') => self.request_quit(),
            _ => {}
        }
    }

    fn key_vault(&mut self, key: KeyEvent) {
        if self.locked {
            self.mode = Mode::Home;
            return;
        }
        match key.code {
            KeyCode::Esc => self.mode = Mode::Home,
            KeyCode::Up | KeyCode::Char('k') => {
                if self.sel > 0 {
                    self.sel -= 1;
                    self.show_secret = false;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.sel + 1 < self.vault.entries.len() {
                    self.sel += 1;
                    self.show_secret = false;
                }
            }
            KeyCode::Char('n') | KeyCode::Char('i') => {
                self.dialog = Dialog::Import {
                    chain_i: 0,
                    secret: String::new(),
                    name: String::new(),
                    field: 1,
                    watch: false,
                    error: None,
                };
            }
            KeyCode::Char('a') => {
                let chain = self.entry().map(|e| e.chain).unwrap_or(all_chains()[self.chain_i].id);
                self.chain_i = all_chains().iter().position(|s| s.id == chain).unwrap_or(0);
                self.open_generate();
            }
            KeyCode::Char('v') => self.mode = Mode::Finder,
            KeyCode::Char('s') => self.show_secret = !self.show_secret,
            KeyCode::Char('?') => self.dialog = Dialog::Help,
            KeyCode::Char('d') => {
                if self.entry().is_some() {
                    self.dialog = Dialog::ConfirmDelete { idx: self.sel };
                }
            }
            KeyCode::Char('c') => {
                if let Some(e) = self.entry() {
                    let addr = e.address.clone();
                    if copy(&addr) {
                        self.clip_clear = Some((Instant::now(), addr));
                        self.toast("Address dicopy · dihapus otomatis 30 detik", false);
                    } else {
                        self.toast("Clipboard tidak tersedia", true);
                    }
                }
            }
            KeyCode::Char('y') => {
                if let Some(e) = self.entry() {
                    match e.secret.clone() {
                        Some(s) => {
                            if copy(&s) {
                                self.clip_clear = Some((Instant::now(), s));
                                self.toast("Secret dicopy · dihapus otomatis 30 detik", false);
                            } else {
                                self.toast("Clipboard tidak tersedia", true);
                            }
                        }
                        None => self.toast("Wallet ini watch-only: tidak ada secret", true),
                    }
                }
            }
            KeyCode::Char('o') => {
                if let Some(e) = self.entry() {
                    let url = explorer_url(e.chain, &e.address, self.network);
                    if open_url(&url) {
                        self.toast(&format!("Membuka {}", url), false);
                    } else {
                        self.toast("Gagal membuka browser", true);
                    }
                }
            }
            KeyCode::Char('l') => {
                self.lock_now();
                self.toast("Vault dikunci", false);
            }
            KeyCode::Char('t') => {
                if let Some(e) = self.entry() {
                    if e.secret.is_some() {
                        let (def_fee, _) = crate::tx_extra::default_fee_label(e.chain);
                        self.dialog = Dialog::Send {
                            idx: self.sel,
                            to: String::new(),
                            amount: String::new(),
                            fee: def_fee.into(),
                            field: 0,
                            confirm: false,
                            error: None,
                            result: None,
                        };
                    } else {
                        self.toast("Wallet watch-only tidak punya secret", true);
                    }
                } else {
                    self.toast("Belum ada wallet", true);
                }
            }
            KeyCode::Char('r') => self.request_info(true),
            KeyCode::Char('T') => {
                if let Some(e) = self.entry() {
                    if e.chain == models::Chain::Eth && e.secret.is_some() {
                        self.dialog = Dialog::SendNft {
                            idx: self.sel,
                            contract: String::new(),
                            token_id: String::new(),
                            to: String::new(),
                            gas: "1".into(),
                            field: 0,
                            confirm: false,
                            error: None,
                            result: None,
                        };
                    } else {
                        self.toast("Kirim NFT hanya untuk ETH/EVM dengan secret", true);
                    }
                } else {
                    self.toast("Belum ada wallet", true);
                }
            }
            KeyCode::Char('q') => self.request_quit(),
            _ => {}
        }
    }

    fn key_finder(&mut self, key: KeyEvent) {
        if let Some(h) = self.hunter.as_mut() {
            if h.running {
                match key.code {
                    KeyCode::Esc => {
                        h.cancel();
                        self.toast("Pencarian dihentikan", false);
                    }
                    KeyCode::Char('q') => self.request_quit(),
                    _ => {}
                }
                return;
            }
        }
        // hasil yang sudah ada: bisa dipanen
        if let Some((addr, secret, _)) = self.last_found.clone() {
            match key.code {
                KeyCode::Char('i') => {
                    if self.locked {
                        self.toast("Buka vault dulu untuk menyimpan", true);
                    } else if self.vault.entries.iter().any(|e| e.address == addr) {
                        self.toast("Address sudah ada di vault", true);
                    } else {
                        let chain = self
                            .hunter
                            .as_ref()
                            .map(|h| h.chain)
                            .unwrap_or_else(|| all_chains()[self.chain_i].id);
                        let nm = format!("vanity {} #{}", chain_spec(chain).title, self.vault.entries.len() + 1);
                        self.vault.entries.push(Entry {
                            kind: Kind::Vanity,
                            name: nm,
                            chain,
                            address: addr.clone(),
                            secret: Some(secret.clone()),
                            note: String::new(),
                        });
                        self.sel = self.vault.entries.len() - 1;
                        if self.save_vault() {
                            self.toast("Vanity disimpan ke vault", false);
                        } else {
                            self.vault.entries.pop();
                            self.toast("Gagal menyimpan vault", true);
                        }
                    }
                    return;
                }
                KeyCode::Char('c') => {
                    if copy(&addr) {
                        self.clip_clear = Some((Instant::now(), addr.clone()));
                        self.toast("Address dicopy · dihapus otomatis 30 detik", false);
                    } else {
                        self.toast("Clipboard tidak tersedia", true);
                    }
                    return;
                }
                KeyCode::Char('y') => {
                    if self.locked {
                        self.toast("Buka vault dulu", true);
                        return;
                    }
                    if copy(&secret) {
                        self.clip_clear = Some((Instant::now(), secret.clone()));
                        self.toast("Secret dicopy · dihapus otomatis 30 detik", false);
                    } else {
                        self.toast("Clipboard tidak tersedia", true);
                    }
                    return;
                }
                KeyCode::Char('o') => {
                    let chain = all_chains()[self.chain_i].id;
                    let url = explorer_url(chain, &addr, self.network);
                    if open_url(&url) {
                        self.toast(&format!("Membuka {}", url), false);
                    } else {
                        self.toast("Gagal membuka browser", true);
                    }
                    return;
                }
                _ => {}
            }
        }
        match key.code {
            KeyCode::Esc => self.mode = if self.locked { Mode::Home } else { Mode::Vault },
            KeyCode::Tab => {
                self.field = match self.field {
                    Field::Chain => Field::Header,
                    Field::Header => Field::Prefix,
                    Field::Prefix => Field::Mode,
                    Field::Mode => {
                        if self.ton_mnemonic
                            && matches!(all_chains()[self.chain_i].id, models::Chain::Ton | models::Chain::TonV4)
                        {
                            Field::Scheme
                        } else {
                            Field::Threads
                        }
                    }
                    Field::Scheme => Field::Threads,
                    Field::Threads => Field::Chain,
                }
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Up | KeyCode::Down => match self.field {
                Field::Chain => {
                    let n = all_chains().len();
                    if matches!(key.code, KeyCode::Left | KeyCode::Up) {
                        self.chain_i = (self.chain_i + n - 1) % n;
                    } else {
                        self.chain_i = (self.chain_i + 1) % n;
                    }
                    self.ton_mnemonic = matches!(all_chains()[self.chain_i].id, models::Chain::Ton | models::Chain::TonV4);
                    self.header_i = 0;
                }
                Field::Header => {
                    let n = self.header_choices().len();
                    if matches!(key.code, KeyCode::Left | KeyCode::Up) {
                        self.header_i = (self.header_i + n - 1) % n;
                    } else {
                        self.header_i = (self.header_i + 1) % n;
                    }
                }
                Field::Mode => self.ton_mnemonic = !self.ton_mnemonic,
                Field::Scheme => self.ton_bip39 = !self.ton_bip39,
                Field::Threads => {
                    if matches!(key.code, KeyCode::Left | KeyCode::Down) {
                        self.threads = self.threads.saturating_sub(1).max(1);
                    } else {
                        self.threads = (self.threads + 1).min(32);
                    }
                }
                Field::Prefix => {
                    if matches!(key.code, KeyCode::Up | KeyCode::Down) {
                        let n = all_chains().len();
                        self.chain_i = if key.code == KeyCode::Up {
                            (self.chain_i + n - 1) % n
                        } else {
                            (self.chain_i + 1) % n
                        };
                        self.ton_mnemonic = matches!(all_chains()[self.chain_i].id, models::Chain::Ton | models::Chain::TonV4);
                        self.header_i = 0;
                    }
                }
            },
            KeyCode::Char('g') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.ton_mnemonic = !self.ton_mnemonic;
            }
            KeyCode::Backspace => {
                if self.field == Field::Prefix {
                    self.prefix.pop();
                }
            }
            KeyCode::Char('k') if key.modifiers.contains(KeyModifiers::CONTROL) => self.export_colab(),
            KeyCode::Char(c) if self.field == Field::Prefix && c != 'q' => {
                if self.prefix.len() < 16 {
                    let chain = all_chains()[self.chain_i].id;
                    if crypto::case_sensitive(chain) {
                        self.prefix.push(c);
                    } else {
                        self.prefix.push(c.to_ascii_lowercase());
                    }
                }
            }
            KeyCode::Enter => {
                let spec = all_chains()[self.chain_i];
                if self.prefix.is_empty() {
                    self.toast("prefix kosong", true);
                    return;
                }
                if let Err(e) = crypto::validate_target(spec.id, &self.prefix) {
                    self.toast(&e, true);
                    return;
                }
                self.flush_hunter();
                self.hunter = Some(Hunter::start(
                    spec.id,
                    self.current_header(),
                    &self.prefix,
                    self.threads,
                    self.mnemonic_mode(),
                    self.network,
                ));
            }
            KeyCode::Char('q') => self.request_quit(),
            _ => {}
        }
    }

    // ---------------- rendering ----------------

    pub fn render(&self, f: &mut Frame, area: Rect) {
        self.hits.borrow_mut().clear();
        let t = ui::theme(self.dark);
        put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_base))), area);
        match self.mode {
            Mode::Home => self.render_home(f, area),
            Mode::Vault => self.render_vault(f, area),
            Mode::Finder => self.render_finder(f, area),
        }
        self.render_dialog(f, area);
        self.render_toast(f, area);
    }

    fn render_home(&self, f: &mut Frame, area: Rect) {
        let t = ui::theme(self.dark);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Fill(1),
                Constraint::Length(1),
                Constraint::Length(4),
                Constraint::Length(1),
                Constraint::Length(6),
                Constraint::Fill(1),
                Constraint::Length(1),
            ])
            .split(area);
        if area.height >= 14 && area.width >= 22 {
            let logo = ui::logo_lines(&t, area.width.saturating_sub(4) as usize);
            let lw = logo.iter().map(|l| l.width()).max().unwrap_or(0) as u16;
            let r = Rect { x: area.x + area.width.saturating_sub(lw) / 2, y: chunks[2].y, width: lw, height: chunks[2].height };
            put(f, Paragraph::new(logo), r);
        }
        let sub = Line::from(vec![
            Span::styled("wallet open-source yang kamu pegang sendiri", st(t.muted)),
        ]);
        put(f, Paragraph::new(sub).alignment(Alignment::Center), chunks[3]);
        // menu aksi
        let pad = if area.width < 44 { 1 } else { 2 };
        let menu_w = area.width.saturating_sub(pad * 2).min(75);
        let items = self.home_items();
        for (i, (k, label)) in items.iter().enumerate() {
            let y = chunks[4].y + i as u16;
            if y >= area.y + area.height.saturating_sub(1) {
                break;
            }
            let row = Rect { x: area.x + pad, y, width: menu_w, height: 1 };
            self.hits.borrow_mut().push((row, Hit::HomeItem(i as u8)));
            let line = if i == self.home_i {
                Line::from(vec![
                    Span::styled("┃", st(t.primary_sel)),
                    Span::styled(
                        format!(" {:<6}", k),
                        ratatui::style::Style::default().fg(fg(t.primary_sel)).bg(bg(t.bg_sel)).add_modifier(ratatui::style::Modifier::BOLD),
                    ),
                    Span::styled(
                        label.to_string(),
                        ratatui::style::Style::default().fg(fg(t.primary_sel)).bg(bg(t.bg_sel)),
                    ),
                ])
            } else {
                Line::from(vec![
                    Span::styled(" ", st(t.muted)),
                    Span::styled(format!("{:<6}", k), st(t.muted)),
                    Span::styled(label.to_string(), st(t.text)),
                ])
            };
            put(f, Paragraph::new(line), row);
        }
        // footer
        let mut spans = vec![Span::styled("⊙ ", st(if self.locked { t.muted } else { t.success }))];
        spans.push(Span::styled(
            if !vault_exists_now() {
                "belum ada vault"
            } else if self.locked {
                "vault terkunci"
            } else {
                "vault terbuka"
            },
            st(t.muted),
        ));
        spans.push(Span::styled("  ", st(t.muted)));
        spans.extend(ui::key_hint(&t, "enter", if self.locked { "buka" } else { "list" }));
        spans.push(Span::styled(" · ", st(t.muted)));
        spans.extend(ui::key_hint(&t, "i", "import"));
        spans.push(Span::styled(" · ", st(t.muted)));
        spans.extend(ui::key_hint(&t, "v", "vanity"));
        spans.push(Span::styled(" · ", st(t.muted)));
        spans.extend(ui::key_hint(&t, "?", "help"));
        spans.push(Span::styled(" · ", st(t.muted)));
        spans.extend(ui::key_hint(&t, "q", "quit"));
        if self.locked && vault_exists_now() {
            spans.push(Span::styled(" · ", st(t.muted)));
            spans.extend(ui::key_hint(&t, "F2", "lupa password"));
        }
        let left = Line::from(spans);
        let right = Span::styled(format!("v{}", VERSION), st(t.muted));
        let footer = Rect { x: area.x + 2, y: area.y + area.height.saturating_sub(1), width: area.width.saturating_sub(4), height: 1 };
        put(f, Paragraph::new(left), footer);
        if area.width >= 64 {
            let vtxt = format!("v{}", VERSION);
            let vw = width(&vtxt) as u16;
            let r = Rect { x: area.x + area.width.saturating_sub(2 + vw), y: footer.y, width: vw, height: 1 };
            put(f, Paragraph::new(Line::from(right)).alignment(Alignment::Right), r);
        }
    }

    fn render_vault(&self, f: &mut Frame, area: Rect) {
        let t = ui::theme(self.dark);
        let body = Rect { height: area.height.saturating_sub(1), ..area };
        if area.width < 64 {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
                .split(body);
            self.render_sidebar(f, chunks[0]);
            self.render_detail(f, chunks[1]);
        } else {
            let sidebar_w: u16 = if area.width < 100 { area.width.min(42) } else { 42 };
            let chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Length(sidebar_w), Constraint::Min(0)])
                .split(body);
            self.render_sidebar(f, chunks[0]);
            self.render_detail(f, chunks[1]);
        }
        // status bar
        let bar = Rect { y: area.y + area.height.saturating_sub(1), height: 1, ..area };
        put(f, 
            Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))),
            bar,
        );
        let pos = if self.vault.entries.is_empty() { "0/0".to_string() } else { format!("{}/{}", self.sel + 1, self.vault.entries.len()) };
        let mut spans = vec![
            Span::styled(format!(" {} ", pos), st(t.text)),
            Span::styled("↑↓ pilih", st(t.muted)),
        ];
        for (k, label) in [("c", "copy"), ("y", "secret"), ("s", "tampil"), ("o", "web"), ("t", "kirim"), ("T", "NFT"), ("r", "info"), ("d", "hapus"), ("i", "import"), ("v", "vanity"), ("l", "lock"), ("?", "help"), ("esc", "home")] {
            spans.push(Span::styled("  ", st(t.muted)));
            spans.extend(ui::key_hint(&t, k, label));
        }
        put(f, Paragraph::new(Line::from(spans)), bar);
    }

    fn render_sidebar(&self, f: &mut Frame, r: Rect) {
        let t = ui::theme(self.dark);
        put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
        let inner = Rect { x: r.x + 2, y: r.y + 1, width: r.width.saturating_sub(4), height: r.height.saturating_sub(2) };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(2), Constraint::Min(0)])
            .split(inner);
        let title = Line::from(vec![
            Span::styled("OPEN", st_bold(t.text)),
            Span::styled("WALLET", st(t.muted)),
        ]);
        put(f, Paragraph::new(title), chunks[0]);
        let mut lines: Vec<Line> = Vec::new();
        let mut sel_line = 0usize;
        let mut entry_line: Vec<usize> = vec![0; self.vault.entries.len()];
        let groups = models::entry_groups(&self.vault.entries);
        if groups.is_empty() {
            lines.push(Line::from(Span::styled(crate::i18n::t("vault.no_wallet"), st(t.muted))));
            lines.push(Line::from(Span::styled(crate::i18n::t("vault.new_hint"), st(t.faint))));
        }
        for (chain, idxs) in groups {
            let gspec = chain_spec(chain);
            lines.push(Line::from(vec![
                Span::styled(format!("{} ", gspec.symbol), ratatui::style::Style::default().fg(fg(gspec.accent(self.dark)))),
                Span::styled(gspec.title.to_string(), st(t.muted)),
            ]));
            for i in idxs {
                let e = &self.vault.entries[i];
                let selected = i == self.sel;
                let spec = chain_spec(e.chain);
                let num = format!("{}", i + 1);
                entry_line[i] = lines.len();
                let title_line = if selected {
                    Line::from(vec![
                        Span::styled("┃", st(t.primary_sel)),
                        Span::styled(num.clone(), ratatui::style::Style::default().fg(fg(t.primary_sel)).bg(bg(t.bg_sel))),
                        Span::styled(" ", ratatui::style::Style::default().bg(bg(t.bg_sel))),
                        Span::styled(truncate(&e.name, chunks[1].width as usize), ratatui::style::Style::default().fg(fg(t.primary_sel)).bg(bg(t.bg_sel)).add_modifier(ratatui::style::Modifier::BOLD)),
                    ])
                } else {
                    Line::from(vec![
                        Span::styled(" ", st(t.muted)),
                        Span::styled(num, st(spec.accent(self.dark))),
                        Span::styled(" ", st(t.muted)),
                        Span::styled(truncate(&e.name, chunks[1].width as usize), ratatui::style::Style::default().fg(fg(t.text))),
                    ])
                };
                let detail = format!("{} · {}", e.tag(), truncate(&e.address, 16));
                let detail_line = if selected {
                    Line::from(vec![
                        Span::styled("  ", ratatui::style::Style::default().bg(bg(t.bg_sel))),
                        Span::styled(detail, ratatui::style::Style::default().fg(fg(t.primary_sel)).bg(bg(t.bg_sel))),
                    ])
                } else {
                    Line::from(vec![
                        Span::styled("   ", st(t.muted)),
                        Span::styled(detail, st(t.muted)),
                    ])
                };
                lines.push(title_line);
                if selected {
                    sel_line = lines.len() - 1;
                }
                lines.push(detail_line);
            }
        }
        // scroll supaya entry terpilih selalu terlihat
        let h = chunks[1].height as usize;
        let total_lines = lines.len();
        let skip = if h > 0 && sel_line + 2 > h { sel_line + 2 - h } else { 0 };
        // hitbox klik untuk tiap entry
        for (i, &ln) in entry_line.iter().enumerate() {
            let rel = ln as isize - skip as isize;
            if rel >= 0 && (rel as usize) < h {
                let rows = 2u16.min(chunks[1].height.saturating_sub(rel as u16));
                let rr = Rect { x: r.x, y: chunks[1].y + rel as u16, width: r.width, height: rows };
                self.hits.borrow_mut().push((rr, Hit::Entry(i)));
            }
        }
        let visible: Vec<Line> = lines.into_iter().skip(skip).take(h.max(1)).collect();
        put(f, Paragraph::new(visible), chunks[1]);
        // scrollbar tipis di tepi kanan sidebar
        if total_lines > h && h > 2 {
            let thumb_h = (h * h / total_lines).max(1).min(h);
            let max_off = h.saturating_sub(thumb_h);
            let denom = total_lines.saturating_sub(h).max(1);
            let pos = (skip * max_off / denom).min(max_off);
            let mut sb: Vec<Line> = Vec::with_capacity(h);
            for row in 0..h {
                if row >= pos && row < pos + thumb_h {
                    sb.push(Line::from(Span::styled("█", st(t.scrollbar))));
                } else {
                    sb.push(Line::from(Span::styled("│", st(t.bg_max))));
                }
            }
            let sb_area = Rect { x: r.x + r.width.saturating_sub(1), y: chunks[1].y, width: 1, height: chunks[1].height };
            put(f, Paragraph::new(sb), sb_area);
        }
    }

    fn render_detail(&self, f: &mut Frame, r: Rect) {
        let t = ui::theme(self.dark);
        let inner = Rect { x: r.x + 2, y: r.y + 1, width: r.width.saturating_sub(4), height: r.height.saturating_sub(2) };
        let Some(e) = self.entry() else {
            put(f, 
                Paragraph::new(vec![
                    Line::from(Span::styled(crate::i18n::t("vault.empty"), st_bold(t.text))),
                    Line::from(""),
                    Line::from(Span::styled(crate::i18n::t("vault.empty_hint1"), st(t.muted))),
                    Line::from(Span::styled(crate::i18n::t("vault.empty_hint2"), st(t.muted))),
                ]),
                inner,
            );
            return;
        };
        let spec = chain_spec(e.chain);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(6), Constraint::Length(1), Constraint::Min(0), Constraint::Length(1)])
            .split(inner);
        let header = vec![
            Line::from(vec![
                Span::styled(e.tag(), st(t.muted)),
                Span::styled("  ", st(t.muted)),
                Span::styled(spec.title, st(spec.accent(self.dark))),
                Span::styled(format!("  ·  {}", spec.family), st(t.muted)),
            ]),
            Line::from(""),
            Line::from(vec![Span::styled("┃ ", st(t.primary_sel)), Span::styled(&e.name, st_bold(t.text))]),
            Line::from(""),
            Line::from(vec![Span::styled("address  ", st(t.muted)), Span::styled(&e.address, st(t.text))]),
            Line::from(vec![
                Span::styled("secret   ", st(t.muted)),
                Span::styled(
                    match (&e.secret, self.show_secret) {
                        (Some(s), true) => truncate(s, inner.width as usize),
                        (Some(_), false) => "••••••••••••  [s] tampilkan".to_string(),
                        (None, _) => "watch-only".to_string(),
                    },
                    if self.show_secret { st(t.warning) } else { st(t.muted) },
                ),
            ]),
        ];
        put(f, Paragraph::new(header), chunks[0]);
        put(f, ui::hline(&t, inner.width as usize), chunks[1]);
        let mut actions = vec![
            Line::from(match spec.warning {
                Some(w) => Span::styled(format!("⚠ {}", w), st(t.warning)),
                None => Span::styled(crate::i18n::t("vault.actions"), st_bold(t.text)),
            }),
            Line::from(""),
            Line::from(vec![Span::styled("c", st(t.text)), Span::styled("  copy address", st(t.muted))]),
            Line::from(vec![Span::styled("y", st(t.text)), Span::styled("  copy secret", st(t.muted))]),
            Line::from(vec![Span::styled("s", st(t.text)), Span::styled("  tampil/sembunyi secret", st(t.muted))]),
            Line::from(vec![Span::styled("o", st(t.text)), Span::styled("  buka explorer / NFT di browser", st(t.muted))]),
            Line::from(vec![Span::styled("t", st(t.text)), Span::styled("  kirim", st(t.muted)), Span::styled("  ·  T", st(t.muted)), Span::styled(" kirim NFT (EVM)", st(t.muted))]),
            Line::from(vec![Span::styled("l", st(t.text)), Span::styled("  kunci vault", st(t.muted))]),
            Line::from(vec![Span::styled("d", st(t.text)), Span::styled("  hapus wallet", st(t.muted))]),
        ];
        actions.push(Line::from(""));
        actions.push(Line::from(vec![
            Span::styled("INFO", st_bold(t.text)),
            Span::styled(format!("  {}  [r] refresh", self.network.label()), st(t.faint)),
        ]));
        match self.info_cache.get(&e.address) {
            Some(info) => {
                if let Some(b) = &info.balance {
                    actions.push(Line::from(vec![
                        Span::styled(format!("{:<9}", crate::i18n::t("vault.balance")), st(t.muted)),
                        Span::styled(b.clone(), st(t.success)),
                    ]));
                }
                if let Some(n) = info.nfts {
                    actions.push(Line::from(vec![
                        Span::styled(format!("{:<9}", crate::i18n::t("vault.nfts")), st(t.muted)),
                        Span::styled(format!("{} item", n), st(t.text)),
                    ]));
                }
                if let Some(d) = &info.domain {
                    actions.push(Line::from(vec![
                        Span::styled(format!("{:<9}", crate::i18n::t("vault.domain")), st(t.muted)),
                        Span::styled(d.clone(), st(t.info)),
                    ]));
                }
                if let Some(err) = &info.error {
                    actions.push(Line::from(Span::styled(format!("info gagal: {}", err), st(t.error))));
                }
                if !info.history.is_empty() {
                    actions.push(Line::from(Span::styled(crate::i18n::t("vault.history"), st(t.muted))));
                    for (a, b) in info.history.iter().take(6) {
                        actions.push(Line::from(vec![
                            Span::styled("  ", st(t.muted)),
                            Span::styled(a.clone(), st(t.text)),
                            Span::styled(format!("  {}", b), st(t.faint)),
                        ]));
                    }
                }
            }
            None => {
                let loading = self.info_rx.as_ref().map(|(a, _)| a == &e.address).unwrap_or(false);
                actions.push(Line::from(Span::styled(
                    if loading {
                        crate::i18n::t("vault.loading_info")
                    } else {
                        crate::i18n::t("vault.load_info_hint")
                    },
                    st(t.muted),
                )));
            }
        }
        put(f, Paragraph::new(actions), chunks[2]);
        let saved = if self.saved { "tersimpan otomatis" } else { "belum tersimpan" };
        put(f, 
            Paragraph::new(Line::from(vec![
                Span::styled("⟳ ", st(if self.saved { t.success } else { t.warning })),
                Span::styled(saved, st(t.muted)),
                Span::styled("  ·  ", st(t.muted)),
                Span::styled(vault::vault_path().display().to_string(), st(t.faint)),
            ])),
            chunks[3],
        );
    }

    fn render_finder(&self, f: &mut Frame, area: Rect) {
        let t = ui::theme(self.dark);
        let rail_w: u16 = if area.width < 70 { 0 } else if area.width < 90 { 26 } else { 30 };
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(rail_w), Constraint::Min(0)])
            .split(Rect { height: area.height.saturating_sub(1), ..area });
        if rail_w > 0 {
        // rail
        let rail = chunks[0];
        put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), rail);
        let mut lines: Vec<Line> = vec![Line::from(""), Line::from(vec![
            Span::styled("  OPEN", st_bold(t.text)),
            Span::styled("WALLET", st(t.muted)),
        ]), Line::from(vec![
            Span::styled("  vanity finder", st(t.faint)),
        ]), Line::from("")];
        for (i, spec) in all_chains().iter().enumerate() {
            let selected = i == self.chain_i;
            let label = format!("{} {}", spec.symbol, spec.title);
            let line = if selected {
                Line::from(vec![
                    Span::styled("┃", st(t.primary_sel)),
                    Span::styled(" ", ratatui::style::Style::default().bg(bg(t.bg_sel))),
                    Span::styled(
                        truncate(&label, (rail.width as usize).saturating_sub(2)),
                        ratatui::style::Style::default().fg(fg(t.primary_sel)).bg(bg(t.bg_sel)).add_modifier(ratatui::style::Modifier::BOLD),
                    ),
                ])
            } else {
                Line::from(vec![
                    Span::styled(" ", st(t.muted)),
                    Span::styled(format!("{} ", spec.symbol), ratatui::style::Style::default().fg(fg(spec.accent(self.dark)))),
                    Span::styled(truncate(&spec.title.to_string(), (rail.width as usize).saturating_sub(3)), st(t.muted)),
                ])
            };
            lines.push(line);
            self.hits.borrow_mut().push((
                Rect { x: rail.x, y: rail.y + 4 + i as u16, width: rail.width, height: 1 },
                Hit::Chain(i),
            ));
        }
        put(f, Paragraph::new(lines), rail);
        }

        // main pane
        let r = chunks[1];
        let inner = Rect { x: r.x + 2, y: r.y + 1, width: r.width.saturating_sub(4), height: r.height.saturating_sub(1) };
        let spec = all_chains()[self.chain_i];
        let cs = crypto::case_sensitive(spec.id);
        let mut lines: Vec<Line> = Vec::new();
        lines.push(Line::from(vec![Span::styled(crate::i18n::t("finder.title"), st_bold(t.text)), Span::styled(format!("  {}", crate::i18n::t("finder.subtitle")), st(t.muted))]));
        lines.push(Line::from(""));
        let field_mark = |f: Field| if self.field == f { Span::styled("▶ ", st(t.primary_sel)) } else { Span::styled("  ", st(t.muted)) };
        lines.push(Line::from(vec![
            field_mark(Field::Chain),
            Span::styled(format!("{:<8} ", crate::i18n::t("finder.chain")), st(t.muted)),
            Span::styled("◀ ", st(t.muted)),
            Span::styled(spec.title, ratatui::style::Style::default().fg(fg(spec.accent(self.dark))).add_modifier(ratatui::style::Modifier::BOLD)),
            Span::styled(" ▶", st(t.muted)),
        ]));
        let headers = self.header_choices();
        lines.push(Line::from(vec![
            field_mark(Field::Header),
            Span::styled(format!("{:<8} ", "header"), st(t.muted)),
            Span::styled(if headers.len() > 1 { "◀ " } else { "" }, st(t.muted)),
            Span::styled(self.current_header().to_string(), st_bold(t.text)),
            Span::styled(if headers.len() > 1 { " ▶" } else { "" }, st(t.muted)),
        ]));
        let cursor = if self.field == Field::Prefix { "█" } else { "" };
        lines.push(Line::from(vec![
            field_mark(Field::Prefix),
            Span::styled(format!("{:<8} ", crate::i18n::t("finder.prefix")), st(t.muted)),
            Span::styled(format!("{}{}", self.prefix, cursor), st(t.success)),
            Span::styled(format!("   {}", if cs { "case-sensitive" } else { "case-insensitive" }), st(t.faint)),
        ]));
        lines.push(Line::from(vec![
            field_mark(Field::Mode),
            Span::styled(format!("{:<8} ", "mode"), st(t.muted)),
            Span::styled("◀ ", st(t.muted)),
            Span::styled(if self.ton_mnemonic { "mnemonic" } else { "hex (raw key)" }, st_bold(t.text)),
            Span::styled(" ▶", st(t.muted)),
            Span::styled("   ctrl+g", st(t.faint)),
        ]));
        if self.ton_mnemonic && matches!(spec.id, models::Chain::Ton | models::Chain::TonV4) {
            lines.push(Line::from(vec![
                field_mark(Field::Scheme),
                Span::styled(format!("{:<8} ", "skema"), st(t.muted)),
                Span::styled("◀ ", st(t.muted)),
                Span::styled(if self.ton_bip39 { "BIP39" } else { "TON standard" }, st_bold(t.text)),
                Span::styled(" ▶", st(t.muted)),
                Span::styled(if self.ton_bip39 { "   m/44'/607'/0', cepat" } else { "   24 kata, PBKDF2 100k" }, st(t.faint)),
            ]));
        }
        lines.push(Line::from(vec![
            field_mark(Field::Threads),
            Span::styled(format!("{:<8} ", crate::i18n::t("finder.threads")), st(t.muted)),
            Span::styled("◀ ", st(t.muted)),
            Span::styled(format!("{}", self.threads), st_bold(t.text)),
            Span::styled(" ▶", st(t.muted)),
        ]));
        lines.push(Line::from(""));
        lines.push(ui::hline(&t, inner.width as usize));
        lines.push(Line::from(""));
        if let Some(h) = self.hunter.as_ref() {
            if h.running {
                lines.push(Line::from(vec![
                    Span::styled(format!("{} ", spinner(self.tick)), st(t.warning)),
                    Span::styled(format!("{} ", crate::i18n::t("finder.searching")), st(t.warning)),
                    Span::styled(&h.target, st(t.text)),
                ]));
                lines.push(Line::from(""));
                lines.push(Line::from(vec![
                    Span::styled(format!("  {:<7} ", crate::i18n::t("finder.tries")), st(t.muted)),
                    Span::styled(format!("{:>12}", fmt_num(h.tries.load(std::sync::atomic::Ordering::Relaxed))), st_bold(t.text)),
                ]));
                lines.push(Line::from(vec![
                    Span::styled(format!("  {:<7} ", crate::i18n::t("finder.speed")), st(t.muted)),
                    Span::styled(format!("{:>8} addr/s", fmt_num(h.speed() as u64)), st_bold(t.text)),
                ]));
                lines.push(Line::from(vec![
                    Span::styled(format!("  {:<7} ", crate::i18n::t("finder.eta")), st(t.muted)),
                    Span::styled(
                        format!("≈ {}", fmt_eta(expected_tries(spec.id, self.prefix.chars().count()) / h.speed().max(1.0))),
                        st(t.text),
                    ),
                ]));
                lines.push(Line::from(vec![
                    Span::styled(format!("  {:<7} ", crate::i18n::t("finder.time")), st(t.muted)),
                    Span::styled(fmt_time(h.elapsed()), st(t.text)),
                ]));
                lines.push(Line::from(""));
                lines.push(Line::from(vec![
                    Span::styled("esc", st(t.text)),
                    Span::styled(" stop", st(t.muted)),
                ]));
            } else if let Some((addr, secret, _, secs)) = h.result.as_ref() {
                lines.push(Line::from(vec![Span::styled("✔ ", st(t.success)), Span::styled(crate::i18n::t("finder.found"), st_bold(t.success))]));
                lines.push(Line::from(""));
                lines.push(Line::from(vec![Span::styled(format!("  {:<9}", crate::i18n::t("finder.address")), st(t.muted)), Span::styled(addr, st_bold(t.success))]));
                lines.push(Line::from(vec![Span::styled(format!("  {:<9}", crate::i18n::t("finder.secret")), st(t.muted)), Span::styled(truncate(secret, (inner.width as usize).saturating_sub(12)), st(t.warning))]));
                lines.push(Line::from(vec![Span::styled("  waktu    ", st(t.muted)), Span::styled(format!("{:.1}s", secs), st(t.text))]));
                lines.push(Line::from(""));
                let (save_label, save_color) = if self.found_saved {
                    ("  tersimpan di ocw_found.txt", t.success)
                } else {
                    ("  GAGAL simpan - salin secret manual!", t.error)
                };
                lines.push(Line::from(vec![
                    Span::styled(save_label, st(save_color)),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("  impor ke wallet: ", st(t.muted)),
                    Span::styled(importer_hint(spec.id), st(t.faint)),
                ]));
                lines.push(Line::from(""));
                lines.push(Line::from(vec![
                    Span::styled("i", st(t.text)), Span::styled(" simpan ke vault  ·  ", st(t.muted)),
                    Span::styled("c", st(t.text)), Span::styled(" copy  ·  ", st(t.muted)),
                    Span::styled("y", st(t.text)), Span::styled(" secret  ·  ", st(t.muted)),
                    Span::styled("o", st(t.text)), Span::styled(" web/NFT  ·  ", st(t.muted)),
                    Span::styled("esc", st(t.text)), Span::styled(" kembali  ·  ", st(t.muted)),
                    Span::styled("enter", st(t.text)), Span::styled(" cari lagi", st(t.muted)),
                ]));
            } else if let Some(err) = h.error.as_ref() {
                lines.push(Line::from(vec![Span::styled("✗ ", st(t.error)), Span::styled(err.clone(), st(t.error))]));
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled("coba prefix lebih pendek atau chain lain", st(t.muted))));
            } else {
                lines.push(Line::from(Span::styled("siap", st(t.muted))));
                lines.push(Line::from(""));
                lines.push(Line::from(vec![
                    Span::styled("enter", st(t.text)),
                    Span::styled(" cari lagi  ·  ", st(t.muted)),
                    Span::styled("esc", st(t.text)),
                    Span::styled(" kembali", st(t.muted)),
                ]));
            }
        } else {
            lines.push(Line::from(vec![
                Span::styled("enter", st(t.text)),
                Span::styled(" mulai mencari", st(t.muted)),
                Span::styled("   ·   ", st(t.muted)),
                Span::styled("tab", st(t.text)),
                Span::styled(" ganti field", st(t.muted)),
            ]));
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(format!("{} ", crate::i18n::t("finder.target")), st(t.muted)),
                Span::styled(
                    crypto::target_with_header(
                        spec.id,
                        self.current_header(),
                        if self.prefix.is_empty() { "..." } else { &self.prefix },
                        self.network,
                    ),
                    st(t.info),
                ),
            ]));
            if !self.prefix.is_empty() {
                let exp = expected_tries(spec.id, self.prefix.chars().count());
                lines.push(Line::from(vec![
                    Span::styled(format!("{} ", crate::i18n::t("finder.difficulty")), st(t.muted)),
                    Span::styled(format!("≈ 1 dari {}", fmt_num(exp as u64)), st(t.text)),
                ]));
            }
            if let Some(w) = spec.warning {
                lines.push(Line::from(""));
                lines.push(Line::from(vec![Span::styled("⚠ ", st(t.warning)), Span::styled(w, st(t.warning))]));
            }
        }
        put(f, Paragraph::new(lines).wrap(Wrap { trim: false }), inner);

        // status bar
        let bar = Rect { y: area.y + area.height.saturating_sub(1), height: 1, ..area };
        put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), bar);
        let running = self.hunter.as_ref().map(|h| h.running).unwrap_or(false);
        let hints: &[(&str, &str)] = if running {
            &[("esc", "stop"), ("q", "keluar")]
        } else if self.last_found.is_some() {
            &[("i", "simpan"), ("c", "copy"), ("y", "secret"), ("o", "web/NFT"), ("enter", "cari lagi"), ("esc", "kembali"), ("q", "keluar")]
        } else {
            &[("tab", "field"), ("← →", "ubah"), ("enter", "cari"), ("ctrl+k", "notebook GPU"), ("esc", "kembali"), ("q", "keluar")]
        };
        let mut spans = vec![Span::raw(" ")];
        for (i, (k, label)) in hints.iter().enumerate() {
            if i > 0 {
                spans.push(Span::styled("  ", st(t.muted)));
            }
            spans.extend(ui::key_hint(&t, k, label));
        }
        put(f, Paragraph::new(Line::from(spans)), bar);
    }

    fn render_dialog(&self, f: &mut Frame, area: Rect) {
        let t = ui::theme(self.dark);
        match &self.dialog {
            Dialog::None => {}
            Dialog::Password { creating, input, confirm, field, error } => {
                let w = 60u16.min(area.width.saturating_sub(2));
                let h = if *creating { 12u16 } else { 10u16 }.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let mut lines = vec![
                    Line::from(vec![
                        Span::styled(if *creating { "Buat vault baru" } else { "Buka vault" }, st_bold(t.text)),
                        Span::styled("   esc", st(t.muted)),
                    ]),
                    Line::from(""),
                ];
                let active = if *creating && *field == 1 { "confirm" } else { "password" };
                let cap = (inner.width as usize).saturating_sub(12).max(1);
                let masked = |s: &str| "•".repeat(s.chars().count().min(cap));
                let pw = if *creating && *field == 0 { format!("{}█", masked(input)) } else { masked(input) };
                lines.push(Line::from(vec![
                    Span::styled("password  ", st(t.muted)),
                    Span::styled(pw, st(if active == "password" { t.primary_sel } else { t.text })),
                ]));
                if *creating {
                    let cf = if *field == 1 { format!("{}█", masked(confirm)) } else { masked(confirm) };
                    lines.push(Line::from(vec![
                        Span::styled("confirm   ", st(t.muted)),
                        Span::styled(cf, st(if active == "confirm" { t.primary_sel } else { t.text })),
                    ]));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "secret dienkripsi Argon2id + XChaCha20-Poly1305 di disk",
                    st(t.muted),
                )));
                if *creating {
                    lines.push(Line::from(Span::styled(
                        "⚠ password tidak bisa dipulihkan: lupa = dana hilang",
                        st(t.warning),
                    )));
                }
                if let Some(e) = error {
                    lines.push(Line::from(Span::styled(e.clone(), st(t.error))));
                }
                if *creating {
                    lines.push(Line::from(Span::styled("enter  lanjut   ·   tab  ganti field", st(t.muted))));
                } else {
                    lines.push(Line::from(Span::styled("enter  buka vault   ·   F2  lupa password", st(t.muted))));
                }
                put(f, Paragraph::new(lines), inner);
            }
            Dialog::Import { chain_i, secret, name, field, watch, error } => {
                let w = 68u16.min(area.width.saturating_sub(2));
                let needed = 10u16 + error.is_some() as u16 + if all_chains()[*chain_i].warning.is_some() { 1 } else { 0 };
                let h = needed.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let spec = all_chains()[*chain_i];
                for (row, fld) in [(2u16, 0u8), (3, 1), (4, 2)] {
                    let rr = Rect { x: inner.x, y: inner.y + row, width: inner.width, height: 1 };
                    self.hits.borrow_mut().push((rr, Hit::ImportField(fld)));
                }
                let mark = |f: usize| if *field == f { Span::styled("▶ ", st(t.primary_sel)) } else { Span::styled("  ", st(t.muted)) };
                let arrows = |active: bool| if active {
                    (Span::styled("◀ ", st(t.muted)), Span::styled(" ▶", st(t.muted)))
                } else {
                    (Span::raw(""), Span::raw(""))
                };
                let (al, ar) = arrows(*field == 0);
                let secret_shown = if self.show_secret {
                    secret.clone()
                } else if secret.chars().count() > 8 {
                    let chars: Vec<char> = secret.chars().collect();
                    let head: String = chars[..4].iter().collect();
                    let tail: String = chars[chars.len() - 4..].iter().collect();
                    format!("{}…{}", head, tail)
                } else {
                    "•".repeat(secret.chars().count())
                };
                let tail_display = |s: &str, maxw: usize| -> String {
                    if ui::width(s) <= maxw {
                        s.to_string()
                    } else {
                        let rev: Vec<char> = s.chars().rev().take(maxw.saturating_sub(1)).collect();
                        format!("…{}", rev.into_iter().rev().collect::<String>())
                    }
                };
                let mut lines = vec![
                    Line::from(vec![
                        Span::styled(if *watch { "Watch-only (address saja)" } else { "Import wallet" }, st_bold(t.text)),
                        Span::styled("   esc batal", st(t.muted)),
                    ]),
                    Line::from(""),
                    Line::from(vec![
                        mark(0),
                        Span::styled("chain   ", st(t.muted)),
                        al,
                        Span::styled(spec.title, ratatui::style::Style::default().fg(fg(spec.accent(self.dark))).add_modifier(ratatui::style::Modifier::BOLD)),
                        ar,
                    ]),
                    Line::from(vec![
                        mark(1),
                        Span::styled(if *watch { "address " } else { "secret  " }, st(t.muted)),
                        Span::styled(
                            tail_display(&format!("{}{}", secret_shown, if *field == 1 { "█" } else { "" }), (inner.width as usize).saturating_sub(12)),
                            st(t.warning),
                        ),
                    ]),
                    Line::from(vec![
                        mark(2),
                        Span::styled("nama    ", st(t.muted)),
                        Span::styled(format!("{}{}", name, if *field == 2 { "█" } else { "" }), st(t.text)),
                        Span::styled("  (opsional)", st(t.faint)),
                    ]),
                    Line::from(""),
                ];
                if let Some(e) = error {
                    lines.push(Line::from(Span::styled(e.clone(), st(t.error))));
                }
                if *watch {
                    lines.push(Line::from(Span::styled("alamat publik saja - tidak bisa mengirim dana", st(t.muted))));
                } else {
                    lines.push(Line::from(Span::styled(accepted_hint(spec.id), st(t.muted))));
                }
                if let Some(w) = spec.warning {
                    lines.push(Line::from(Span::styled(w, st(t.warning))));
                }
                lines.push(Line::from(Span::styled(
                    format!("enter simpan · tab field · F3 watch-only · alt+s {}", if self.show_secret { "sembunyikan" } else { "tampilkan" }),
                    st(t.muted),
                )));
                put(f, Paragraph::new(lines), inner);
            }
            Dialog::Generate { chain_i, secret, address, error } => {
                let w = 68u16.min(area.width.saturating_sub(2));
                let h = 10u16.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let spec = all_chains()[*chain_i];
                let mut lines = vec![
                    Line::from(vec![
                        Span::styled("Wallet otomatis", st_bold(t.primary)),
                        Span::styled("   esc batal", st(t.muted)),
                    ]),
                    Line::from(""),
                    Line::from(vec![
                        Span::styled(format!("{:<8} ", crate::i18n::t("finder.chain")), st(t.muted)),
                        Span::styled("◀ ", st(t.muted)),
                        Span::styled(spec.title, ratatui::style::Style::default().fg(fg(spec.accent(self.dark))).add_modifier(ratatui::style::Modifier::BOLD)),
                        Span::styled(" ▶", st(t.muted)),
                    ]),
                    Line::from(vec![
                        Span::styled("address  ", st(t.muted)),
                        Span::styled(address.clone(), st(t.success)),
                    ]),
                    Line::from(vec![
                        Span::styled("secret   ", st(t.muted)),
                        Span::styled(truncate(secret, (inner.width as usize).saturating_sub(12)), st(t.warning)),
                    ]),
                    Line::from(""),
                ];
                if let Some(w) = spec.warning {
                    lines.push(Line::from(Span::styled(w, st(t.warning))));
                }
                if let Some(e) = error {
                    lines.push(Line::from(Span::styled(e.clone(), st(t.error))));
                }
                lines.push(Line::from(Span::styled(
                    "enter simpan · g generate ulang · ← → chain",
                    st(t.muted),
                )));
                put(f, Paragraph::new(lines), inner);
            }
            Dialog::Send { idx, to, amount, fee, field, confirm, error, result } => {
                let w = 72u16.min(area.width.saturating_sub(2));
                let h = 13u16.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let (from, chain) = self
                    .vault
                    .entries
                    .get(*idx)
                    .map(|e| (e.address.clone(), e.chain))
                    .unwrap_or_else(|| (String::new(), models::Chain::BtcB32));
                let unit = crate::tx_extra::unit_label(chain);
                let (_, fee_unit) = crate::tx_extra::default_fee_label(chain);
                let mark = |n: usize| if *field == n { Span::styled("▶ ", st(t.primary_sel)) } else { Span::styled("  ", st(t.muted)) };
                let cur = |n: usize| if *field == n { "█" } else { "" };
                let mainnet = !self.network.testnet();
                let mut lines = vec![
                    Line::from(vec![
                        Span::styled(
                            format!("Kirim {} ({})", chain_spec(chain).title, self.network.label()),
                            if mainnet { st_bold(t.error) } else { st_bold(t.primary) },
                        ),
                        Span::styled("   esc batal", st(t.muted)),
                    ]),
                    Line::from(""),
                    Line::from(vec![
                        Span::styled("dari     ", st(t.muted)),
                        Span::styled(truncate(&from, (inner.width as usize).saturating_sub(10)), st(t.text)),
                    ]),
                    Line::from(vec![
                        mark(0),
                        Span::styled("tujuan   ", st(t.muted)),
                        Span::styled(format!("{}{}", to, cur(0)), st(t.text)),
                    ]),
                    Line::from(vec![
                        mark(1),
                        Span::styled("jumlah   ", st(t.muted)),
                        Span::styled(format!("{}{}", amount, cur(1)), st(t.text)),
                        Span::styled(format!(" {}", unit), st(t.muted)),
                    ]),
                    Line::from(vec![
                        mark(2),
                        Span::styled("fee      ", st(t.muted)),
                        Span::styled(format!("{}{}", fee, cur(2)), st(t.text)),
                        Span::styled(format!(" {}", fee_unit), st(t.muted)),
                    ]),
                    Line::from(""),
                ];
                if let Some(e) = error {
                    lines.push(Line::from(Span::styled(e.clone(), st(t.error))));
                }
                if *confirm {
                    lines.push(Line::from(Span::styled("─── konfirmasi ───", st(t.warning))));
                    lines.push(Line::from(vec![
                        Span::styled("kirim ", st(t.muted)),
                        Span::styled(format!("{} {}", amount, unit), st_bold(t.text)),
                        Span::styled(" ke ", st(t.muted)),
                        Span::styled(truncate(to, (inner.width as usize).saturating_sub(20)), st(t.text)),
                    ]));
                    lines.push(Line::from(vec![
                        Span::styled("fee  ", st(t.muted)),
                        Span::styled(format!("{} {}", fee, fee_unit), st(t.text)),
                        Span::styled("   y", st(t.text)),
                        Span::styled(" kirim  ·  ", st(t.muted)),
                        Span::styled("n", st(t.text)),
                        Span::styled(" batal", st(t.muted)),
                    ]));
                } else if let Some(txid) = result {
                    lines.push(Line::from(vec![
                        Span::styled("✔ terkirim: ", st(t.success)),
                        Span::styled(truncate(txid, (inner.width as usize).saturating_sub(12)), st(t.success)),
                    ]));
                    lines.push(Line::from(Span::styled("o buka explorer", st(t.muted))));
                } else {
                    lines.push(Line::from(Span::styled(
                        "enter lanjut/kirim · tab ganti field",
                        st(t.muted),
                    )));
                    if mainnet {
                        lines.push(Line::from(Span::styled("⚠ MAINNET - jaringan asli (bukan uji coba)", st(t.error))));
                        lines.push(Line::from(Span::styled("periksa address & jumlah · konfirmasi dengan y (bukan enter)", st(t.error))));
                    } else {
                        lines.push(Line::from(Span::styled("⚠ testnet — transaksi tidak bisa dibatalkan", st(t.warning))));
                    }
                }
                put(f, Paragraph::new(lines), inner);
            }
            Dialog::SendNft { idx, contract, token_id, to, gas, field, confirm, error, result } => {
                let w = 72u16.min(area.width.saturating_sub(2));
                let h = 14u16.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let from = self.vault.entries.get(*idx).map(|e| e.address.clone()).unwrap_or_default();
                let mainnet = !self.network.testnet();
                let mark = |n: usize| if *field == n { Span::styled("▶ ", st(t.primary_sel)) } else { Span::styled("  ", st(t.muted)) };
                let cur = |n: usize| if *field == n { "█" } else { "" };
                let mut lines = vec![
                    Line::from(vec![
                        Span::styled(
                            format!("Kirim NFT ERC-721 ({})", self.network.label()),
                            if mainnet { st_bold(t.error) } else { st_bold(t.primary) },
                        ),
                        Span::styled("   esc batal", st(t.muted)),
                    ]),
                    Line::from(""),
                    Line::from(vec![
                        Span::styled("dari     ", st(t.muted)),
                        Span::styled(truncate(&from, (inner.width as usize).saturating_sub(10)), st(t.text)),
                    ]),
                    Line::from(vec![mark(0), Span::styled("kontrak  ", st(t.muted)), Span::styled(format!("{}{}", contract, cur(0)), st(t.text))]),
                    Line::from(vec![mark(1), Span::styled("token id ", st(t.muted)), Span::styled(format!("{}{}", token_id, cur(1)), st(t.text))]),
                    Line::from(vec![mark(2), Span::styled("tujuan   ", st(t.muted)), Span::styled(format!("{}{}", to, cur(2)), st(t.text))]),
                    Line::from(vec![
                        mark(3),
                        Span::styled("gas      ", st(t.muted)),
                        Span::styled(format!("{}{}", gas, cur(3)), st(t.text)),
                        Span::styled(" gwei", st(t.muted)),
                    ]),
                    Line::from(""),
                ];
                if let Some(e) = error {
                    lines.push(Line::from(Span::styled(e.clone(), st(t.error))));
                }
                if *confirm {
                    lines.push(Line::from(Span::styled("─── konfirmasi ───", st(t.warning))));
                    lines.push(Line::from(vec![
                        Span::styled("NFT #", st(t.muted)),
                        Span::styled(token_id.clone(), st_bold(t.text)),
                        Span::styled(" → ", st(t.muted)),
                        Span::styled(truncate(to, (inner.width as usize).saturating_sub(24)), st(t.text)),
                    ]));
                    lines.push(Line::from(vec![
                        Span::styled("y", st(t.text)),
                        Span::styled(" kirim  ·  ", st(t.muted)),
                        Span::styled("n", st(t.text)),
                        Span::styled(" batal", st(t.muted)),
                    ]));
                } else if let Some(txid) = result {
                    lines.push(Line::from(vec![
                        Span::styled("✔ terkirim: ", st(t.success)),
                        Span::styled(truncate(txid, (inner.width as usize).saturating_sub(12)), st(t.success)),
                    ]));
                    lines.push(Line::from(Span::styled("o buka explorer", st(t.muted))));
                } else {
                    lines.push(Line::from(Span::styled("enter lanjut/kirim · tab ganti field", st(t.muted))));
                    if mainnet {
                        lines.push(Line::from(Span::styled("⚠ MAINNET: DANA SUNGGUHAN", st(t.error))));
                    }
                }
                put(f, Paragraph::new(lines), inner);
            }
            Dialog::MnemonicImport { chain_i, words, word_count, active, name, error } => {
                let w = 76u16.min(area.width.saturating_sub(2));
                let h = 20u16.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let spec = all_chains()[*chain_i];
                let cols = if *word_count == 12 { 2 } else { 3 };
                let rows = word_count / cols;
                let mut lines = vec![
                    Line::from(vec![
                        Span::styled(format!("Import mnemonic ({} kata)", word_count), st_bold(t.primary)),
                        Span::styled("   esc batal", st(t.muted)),
                    ]),
                    Line::from(vec![
                        Span::styled("chain  ", st(t.muted)),
                        Span::styled(spec.title, ratatui::style::Style::default().fg(fg(spec.accent(self.dark)))),
                        Span::styled("   F3 ganti · F2 12/24", st(t.faint)),
                    ]),
                    Line::from(""),
                ];
                let cell_w = ((inner.width as usize).saturating_sub(2)) / cols;
                for row in 0..rows {
                    let mut spans: Vec<Span> = Vec::new();
                    for col in 0..cols {
                        let i = row * cols + col;
                        let word = words.get(i).map(|w| w.as_str()).unwrap_or("");
                        let text = format!("{:>2}. {}", i + 1, word);
                        let padded = format!("{:<width$}", text, width = cell_w.saturating_sub(1));
                        if i == *active {
                            spans.push(Span::styled(
                                format!(" {} ", padded),
                                ratatui::style::Style::default().fg(fg(t.primary_sel)).bg(bg(t.bg_sel)),
                            ));
                        } else {
                            spans.push(Span::styled(format!(" {}", padded), if word.is_empty() { st(t.faint) } else { st(t.text) }));
                        }
                    }
                    lines.push(Line::from(spans));
                }
                lines.push(Line::from(""));
                if let Some(e) = error {
                    lines.push(Line::from(Span::styled(e.clone(), st(t.error))));
                }
                lines.push(Line::from(Span::styled(
                    format!("spasi = pindah field · backspace mundur · enter simpan · nama: {}", if name.is_empty() { "otomatis" } else { name.as_str() }),
                    st(t.muted),
                )));
                put(f, Paragraph::new(lines), inner);
            }
            Dialog::Settings { sel } => {
                let w = 74u16.min(area.width.saturating_sub(2));
                let h = 17u16.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let l = |k: &str| crate::i18n::t(k);
                let items: Vec<(String, String)> = vec![
                    (l("settings.language"), crate::i18n::current().label().to_string()),
                    (l("settings.theme"), if self.dark { l("settings.theme_dark") } else { l("settings.theme_light") }),
                    (l("settings.network"), self.network.label().to_string()),
                    (l("settings.threads"), self.threads.to_string()),
                    (l("settings.ton_mode"), if self.ton_mnemonic { l("settings.ton_mnemonic") } else { l("settings.ton_raw") }),
                    (l("settings.endpoints"), "OCW_* env".to_string()),
                    (l("settings.vault_path"), vault::vault_path().display().to_string()),
                    (l("settings.version"), VERSION.to_string()),
                ];
                let mut lines = vec![
                    Line::from(vec![
                        Span::styled(l("settings.title"), st_bold(t.text)),
                        Span::styled("   esc", st(t.muted)),
                    ]),
                    Line::from(""),
                ];
                for (i, (label, val)) in items.iter().enumerate() {
                    let selected = i == *sel;
                    let style = if selected {
                        ratatui::style::Style::default().fg(fg(t.primary_sel)).bg(bg(t.bg_sel))
                    } else {
                        st(t.text)
                    };
                    lines.push(Line::from(vec![
                        Span::styled(if selected { "▶ " } else { "  " }, st(t.muted)),
                        Span::styled(format!("{:<14}", label), if selected { style } else { st(t.muted) }),
                        Span::styled(" ◀ ", st(t.muted)),
                        Span::styled(truncate(val, (inner.width as usize).saturating_sub(28)), style),
                        Span::styled(" ▶", st(t.muted)),
                    ]));
                }
                lines.push(Line::from(""));
                if *sel == 5 {
                    lines.push(Line::from(Span::styled(l("settings.endpoints_hint"), st(t.muted))));
                    for (env, def) in [
                        ("OCW_BTC_ESPLORA", "mempool.space"),
                        ("OCW_ETH_RPC", "publicnode"),
                        ("OCW_SOL_RPC", "solana"),
                        ("OCW_TON_API", "tonapi"),
                        ("OCW_TRON_API", "trongrid"),
                    ] {
                        lines.push(Line::from(vec![
                            Span::styled(format!("  {:<18}", env), st(t.text)),
                            Span::styled(def, st(t.faint)),
                        ]));
                    }
                }
                if *sel == 0 {
                    lines.push(Line::from(Span::styled(l("settings.lang_hint"), st(t.muted))));
                }
                lines.push(Line::from(Span::styled(l("settings.hint"), st(t.muted))));
                put(f, Paragraph::new(lines), inner);
            }
            Dialog::ConfirmReset { error } => {
                let w = 68u16.min(area.width.saturating_sub(2));
                let h = 9u16.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let mut lines = vec![
                    Line::from(vec![
                        Span::styled("Lupakan vault lama?", st_bold(t.text)),
                        Span::styled("   esc batal", st(t.muted)),
                    ]),
                    Line::from(""),
                    Line::from(Span::styled("Vault lama (dan .bak) dipindah ke vault.json.old-<waktu>.", st(t.muted))),
                    Line::from(Span::styled("Tanpa password lama, isinya TETAP tidak bisa dibuka.", st(t.muted))),
                    Line::from(Span::styled("App ini akan mulai dari vault baru yang kosong.", st(t.muted))),
                    Line::from(""),
                ];
                if let Some(e) = error {
                    lines.push(Line::from(Span::styled(e.clone(), st(t.error))));
                }
                lines.push(Line::from(vec![
                    Span::styled("y", st(t.text)),
                    Span::styled(" buat vault baru  ·  ", st(t.muted)),
                    Span::styled("n/esc", st(t.text)),
                    Span::styled(" batal", st(t.muted)),
                ]));
                put(f, Paragraph::new(lines), inner);
            }
            Dialog::ConfirmDelete { idx } => {
                let w = 50u16.min(area.width.saturating_sub(2));
                let h = 5u16.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let name = self.vault.entries.get(*idx).map(|e| e.name.clone()).unwrap_or_default();
                put(f, 
                    Paragraph::new(vec![
                        Line::from(Span::styled(format!("Hapus \"{}\"?", name), st_bold(t.text))),
                        Line::from(""),
                        Line::from(vec![
                            Span::styled("y", st(t.text)),
                            Span::styled(" hapus  ·  ", st(t.muted)),
                            Span::styled("n/esc", st(t.text)),
                            Span::styled(" batal", st(t.muted)),
                        ]),
                    ]),
                    inner,
                );
            }
            Dialog::Help => {
                let w = 64u16.min(area.width.saturating_sub(2));
                let h = 22u16.min(area.height.saturating_sub(2));
                let r = center(area, w, h);
                put(f, Clear, r);
                put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_raised))), r);
                let inner = Rect { x: r.x + 3, y: r.y + 1, width: r.width.saturating_sub(6), height: r.height.saturating_sub(2) };
                let rows: Vec<(&str, &str)> = vec![
                    ("enter", "buka vault / mulai / simpan"),
                    ("esc", "kembali / stop / batal"),
                    ("q", "keluar (2x) / tutup dialog"),
                    ("↑↓ j k", "pilih wallet / menu"),
                    ("tab", "ganti field"),
                    ("← →", "ubah chain / threads"),
                    ("i", "impor / simpan hasil vanity"),
                    ("a", "wallet otomatis"),
                    ("v", "vanity finder"),
                    ("c / y", "salin address / secret"),
                    ("s", "tampilkan secret"),
                    ("o / t / T", "explorer / kirim / kirim NFT"),
                    ("r", "muat info wallet"),
                    ("l / d", "kunci vault / hapus"),
                    ("ctrl+n / ctrl+g", "jaringan / mode mnemonic"),
                    ("F2 / ctrl+k", "lupa password / notebook"),
                    ("ctrl+t / ctrl+c", "tema / keluar langsung"),
                ];
                let mut lines = vec![
                    Line::from(vec![Span::styled("Keys", st_bold(t.text)), Span::styled("   esc tutup", st(t.muted))]),
                    Line::from(""),
                ];
                let max_rows = (inner.height as usize).saturating_sub(2);
                for (k, label) in rows.into_iter().take(max_rows) {
                    lines.push(Line::from(vec![
                        Span::styled(format!("{:<12}", k), st(t.text)),
                        Span::styled(label, st(t.muted)),
                    ]));
                }
                put(f, Paragraph::new(lines), inner);
            }
        }
    }

    fn render_toast(&self, f: &mut Frame, area: Rect) {
        let Some((msg, err, at)) = &self.toast else { return };
        if at.elapsed() > Duration::from_secs(5) {
            return;
        }
        let t = ui::theme(self.dark);
        let color = if *err { t.error } else { t.success };
        let w = (width(msg) as u16 + 6).min(60).min(area.width.saturating_sub(6));
        if w == 0 || area.height < 4 || area.width < 12 {
            return;
        }
        let r = Rect { x: area.x + area.width.saturating_sub(w + 2), y: area.y + 1, width: w, height: 3 };
        put(f, Clear, r);
        put(f, Block::default().style(ratatui::style::Style::default().bg(bg(t.bg_high))), r);
        let inner = Rect { x: r.x + 2, y: r.y, width: r.width.saturating_sub(4), height: 1 };
        put(f, 
            Paragraph::new(Line::from(vec![
                Span::styled(if *err { "✗ " } else { "✓ " }, st(color)),
                Span::styled(truncate(msg, (inner.width as usize).saturating_sub(2)), st(t.text)),
            ])),
            inner,
        );
    }
}

fn copy(s: &str) -> bool {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        cb.set_text(s.to_string()).is_ok()
    } else {
        false
    }
}

fn clipboard_text() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}

/// Buka URL di browser default (lintas platform).
pub fn open_url(url: &str) -> bool {
    // hindari cmd /C start (rawan injeksi & jendela console)
    #[cfg(target_os = "windows")]
    let r = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(url).spawn();
    r.is_ok()
}

/// Halaman explorer publik; untuk chain yang punya NFT langsung ke tab NFT-nya.
pub fn explorer_url(chain: models::Chain, addr: &str, net: models::Network) -> String {
    use models::Chain::*;
    let net = if matches!(chain, BtcB32 | BtcLegacy | BtcTaproot) {
        crate::tx::effective_network(addr, net)
    } else {
        net
    };
    if net.testnet() {
        return match chain {
            BtcB32 | BtcLegacy | BtcTaproot => format!("https://mempool.space/testnet4/address/{}", addr),
            Eth => format!("https://sepolia.etherscan.io/address/{}#nfttransfers", addr),
            Sol => format!("https://solscan.io/account/{}?cluster=devnet#nft", addr),
            Ton | TonV4 => format!("https://testnet.tonviewer.com/{}", addr),
            Trx => format!("https://nile.tronscan.org/#/address/{}", addr),
            LtcB32 | LtcLegacy => format!("https://blockchair.com/litecoin-testnet/address/{}", addr),
            Doge => format!("https://blockchair.com/dogecoin-testnet/address/{}", addr),
            Cosmos => format!("https://explorer.theta-testnet.polypore.xyz/accounts/{}", addr),
            Xrp => format!("https://test.bithomp.com/explorer/{}", addr),
            Bch => format!("https://blockchair.com/bitcoin-cash/testnet/address/{}", addr),
            Kaspa => format!("https://explorer-tn10.kaspa.org/addresses/{}", addr),
        };
    }
    match chain {
        BtcB32 | BtcLegacy | BtcTaproot => format!("https://mempool.space/address/{}", addr),
        Eth => format!("https://etherscan.io/address/{}#nfttransfers", addr),
        Sol => format!("https://solscan.io/account/{}#nft", addr),
        Ton | TonV4 => format!("https://tonviewer.com/{}", addr),
        Trx => format!("https://tronscan.org/#/address/{}", addr),
        LtcB32 | LtcLegacy => format!("https://litecoinspace.org/address/{}", addr),
        Doge => format!("https://dogechain.info/address/{}", addr),
        Cosmos => format!("https://atomscan.com/cosmos/accounts/{}", addr),
        Xrp => format!("https://xrpscan.com/account/{}", addr),
        Bch => format!("https://blockchair.com/bitcoin-cash/address/{}", addr),
        Kaspa => format!("https://explorer.kaspa.org/addresses/{}", addr),
    }
}

fn nb_lines(s: &str) -> Vec<String> {
    let mut v: Vec<String> = s.split('\n').map(|l| format!("{}\n", l)).collect();
    if let Some(last) = v.last_mut() {
        last.pop();
    }
    v
}

fn nb_cell(kind: &str, src: &str) -> serde_json::Value {
    use serde_json::json;
    if kind == "md" {
        json!({"cell_type": "markdown", "metadata": {}, "source": nb_lines(src)})
    } else {
        json!({"cell_type": "code", "execution_count": null, "metadata": {}, "outputs": [], "source": nb_lines(src)})
    }
}

pub fn py_chain(chain: models::Chain) -> &'static str {
    use models::Chain::*;
    match chain {
        BtcB32 => "btc_b32",
        BtcLegacy => "btc_legacy",
        BtcTaproot => "btc_taproot",
        Eth => "eth",
        Sol => "sol",
        Ton | TonV4 => "ton",
        Trx => "trx",
        LtcB32 => "ltc_b32",
        LtcLegacy => "ltc_legacy",
        Doge => "doge",
        Cosmos => "cosmos",
        Xrp => "xrp",
        Bch => "bch",
        Kaspa => "kaspa",
    }
}

/// Notebook Colab siap upload: GPU VanitySearch untuk BTC + script CPU multi-chain.
pub fn colab_notebook(chain: models::Chain, prefix: &str, threads: usize, net: models::Network) -> String {
    use serde_json::json;
    let spec = models::chain_spec(chain);
    let target = crypto::target_for(chain, prefix, net);
    let is_btc = matches!(chain, models::Chain::BtcB32 | models::Chain::BtcLegacy);
    let script = include_str!("colab_vanity.py");
    let md1 = format!(
        "# Vanity address di Colab\n\nTarget ({}): `{}`\n\n1. Buka https://colab.research.google.com -> Upload notebook ini\n2. Untuk BTC: Runtime -> Change runtime type -> **T4 GPU**\n3. Runtime -> Run all\n\nPeringatan: key yang dihasilkan di Colab harus langsung dipindah ke wallet aman. Jangan pernah tempel private key ke chat.",
        spec.title, target
    );
    let mut cells = vec![nb_cell("md", &md1)];
    if is_btc {
        let build = "!nvidia-smi\n!git clone --depth 1 https://github.com/JeanLucPons/VanitySearch.git\n%cd VanitySearch\nimport torch\nmaj, mn = torch.cuda.get_device_capability()\nCCAP = f\"{maj}.{mn}\"\nprint(\"Compute capability:\", CCAP)\n!apt-get -qq install -y libgmp-dev > /dev/null\n!make gpu=1 CCAP={CCAP} CUDA=/usr/local/cuda all -j4";
        cells.push(nb_cell("code", build));
        cells.push(nb_cell("code", &format!("%cd /content\n!./VanitySearch/VanitySearch -gpu -stop -t 2 {}", target)));
    } else if matches!(chain, models::Chain::Ton | models::Chain::TonV4) {
        cells.push(nb_cell(
            "md",
            "## GPU-assisted TON/Gram (rustovan)\n\nRustovan memakai GPU untuk PBKDF2 dan CPU untuk derivasi wallet. Di Colab pilih GPU bila tersedia; kalau tidak, tetap jalan di CPU.",
        ));
        cells.push(nb_cell(
            "code",
            "!curl -fsSL https://raw.githubusercontent.com/MinitorMHS/rustovan/main/install.sh | bash\nimport os\nos.environ[\"PATH\"] = os.path.expanduser(\"~/.local/bin\") + os.pathsep + os.environ[\"PATH\"]\n!rustovan --version\n!rustovan devices",
        ));
        let wallet = if chain == models::Chain::Ton { "v5r1" } else { "v4r2" };
        cells.push(nb_cell(
            "code",
            &format!(
                "!rustovan --backend auto --wallet {} --prefix {} --output ./ton-secrets.txt --show-secrets",
                wallet, prefix
            ),
        ));
    } else {
        cells.push(nb_cell(
            "md",
            &format!(
                "## GPU untuk {}?\n\nBelum ada tool GPU yang terverifikasi untuk chain ini (VanitySearch hanya Bitcoin; rustovan untuk TON/Gram). Untuk **{}** dipakai versi CPU multi-core di bawah - Colab tetap memberi lebih banyak core daripada laptop biasa.",
                spec.title, spec.title
            ),
        ));
    }
    cells.push(nb_cell("code", &format!("%%writefile vanity_tui.py\n{}", script)));
    let mut extra = String::new();
    if chain == models::Chain::TonV4 {
        extra = "\n# catatan: script Colab memakai wallet TON versi W5".to_string();
    }
    cells.push(nb_cell(
        "code",
        &format!(
            "# {} · prefix '{}'{}\n!python vanity_tui.py --cli {} {} --threads {}",
            spec.title, prefix, extra, py_chain(chain), prefix, threads
        ),
    ));
    let md2 = "## Hasil\n\nOutput berisi address dan secret/private key. Simpan secret, lalu import ke wallet yang sesuai.\n\n- BTC via GPU: VanitySearch (GPLv3)\n- TON/Gram: rustovan, GPU-assisted PBKDF2 (GPLv3)\n- Chain lain: CPU multi-core dari script yang sama dengan app lokal\n- Solana/EVM GPU belum tersedia di Colab (tool GPU-nya butuh OpenCL/WebGPU)";
    cells.push(nb_cell("md", md2));
    let doc = json!({
        "cells": cells,
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "name": "python3"},
            "language_info": {"name": "python"},
            "accelerator": "GPU"
        },
        "nbformat": 4,
        "nbformat_minor": 5
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| doc.to_string())
}

/// Render widget hanya di bagian Rect yang berada di dalam frame (anti-panic di layar kecil).
fn put<W: ratatui::widgets::Widget>(f: &mut Frame, w: W, r: Rect) {
    let r = r.intersection(f.area());
    if r.width > 0 && r.height > 0 {
        f.render_widget(w, r);
    }
}

impl Drop for App {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.pass.zeroize();
        for e in self.vault.entries.iter_mut() {
            if let Some(s) = e.secret.as_mut() {
                s.zeroize();
            }
        }
        match &mut self.dialog {
            Dialog::Password { input, confirm, .. } => {
                input.zeroize();
                confirm.zeroize();
            }
            Dialog::Import { secret, .. } => secret.zeroize(),
            Dialog::Generate { secret, .. } => secret.zeroize(),
            Dialog::MnemonicImport { words, .. } => words.iter_mut().for_each(|w| w.zeroize()),
            _ => {}
        }
        if let Some((_, s, _)) = self.last_found.as_mut() {
            s.zeroize();
        }
        if let Some((_, s)) = self.clip_clear.as_mut() {
            if clipboard_text().as_deref() == Some(s.as_str()) {
                copy("");
            }
            s.zeroize();
        }
    }
}

fn center(area: Rect, w: u16, h: u16) -> Rect {
    Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 4,
        width: w.min(area.width),
        height: h.min(area.height),
    }
}

pub fn fmt_num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push('.');
        }
        out.push(c);
    }
    out
}

pub fn fmt_time(secs: f64) -> String {
    let s = secs as u64;
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

fn importer_hint(chain: models::Chain) -> &'static str {
    use models::Chain::*;
    match chain {
        BtcB32 | BtcLegacy | BtcTaproot => "Sparrow / Electrum (WIF)",
        LtcB32 | LtcLegacy => "Electrum LTC (WIF)",
        Doge => "wallet Dogecoin (WIF)",
        Eth => "MetaMask / Rabby (private key hex)",
        Sol => "Phantom (private key base58)",
        Ton | TonV4 => "wallet TON yang menerima raw key (Tonkeeper: mnemonic 24 kata)",
        Trx => "TronLink (private key hex)",
        Cosmos => "Keplr / Leap (mnemonic BIP39 atau private key hex)",
        Xrp => "Xaman / XRPL wallet (family seed atau private key hex)",
        Bch => "Electron Cash / Bitcoin.com Wallet (WIF)",
        Kaspa => "Kaspa wallet resmi (mnemonic BIP39 / private key hex)",
    }
}

fn accepted_hint(chain: models::Chain) -> &'static str {
    use models::Chain::*;
    match chain {
        Sol => "terima: phantom base58 (64/32 byte) atau seed hex 32 byte",
        Ton | TonV4 => "terima: 24 kata mnemonic TON, seed hex, atau base58 32 byte",
        _ => "terima: hex 32 byte, WIF (BTC/LTC/DOGE)",
    }
}

pub fn _unused(_: &str) {}

#[allow(dead_code)]
fn _keep_imports() {
    let _ = (fg, st, st_bold, spinner, Vault::default);
}

fn vault_exists_now() -> bool {
    vault::exists()
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Settings {
    lang: Option<String>,
    dark: Option<bool>,
    network: Option<String>,
    threads: Option<usize>,
    ton_mnemonic: Option<bool>,
}

fn settings_path() -> PathBuf {
    crate::vault::vault_path().with_file_name("settings.json")
}

fn load_settings() -> Settings {
    std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_settings(s: &Settings) {
    let path = settings_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(txt) = serde_json::to_string_pretty(s) {
        let _ = std::fs::write(path, txt);
    }
}

fn alphabet_size(chain: models::Chain) -> u64 {
    use models::Chain::*;
    match chain {
        BtcB32 | BtcTaproot | LtcB32 => 32,
        Eth => 16,
        Ton | TonV4 => 64,
        _ => 58,
    }
}

fn expected_tries(chain: models::Chain, prefix_len: usize) -> f64 {
    let len = if matches!(chain, models::Chain::Ton | models::Chain::TonV4) {
        prefix_len + 1
    } else {
        prefix_len
    };
    (alphabet_size(chain) as f64).powi(len as i32)
}

fn fmt_eta(secs: f64) -> String {
    if !secs.is_finite() || secs <= 0.0 {
        return "-".into();
    }
    if secs < 90.0 {
        format!("{:.0} detik", secs)
    } else if secs < 5400.0 {
        format!("{:.0} menit", secs / 60.0)
    } else if secs < 172800.0 {
        format!("{:.1} jam", secs / 3600.0)
    } else {
        format!("{:.0} hari", secs / 86400.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn entry(name: &str, chain: models::Chain, kind: Kind, secret: Option<&str>) -> Entry {
        Entry {
            kind,
            name: name.to_string(),
            chain,
            address: format!("addr-{}", name),
            secret: secret.map(|s| s.to_string()),
            note: String::new(),
        }
    }

    #[test]
    fn renders_all_screens() {
        let mut term = Terminal::new(TestBackend::new(100, 32)).unwrap();
        let mut a = App::new();
        a.mode = Mode::Home;
        term.draw(|f| a.render(f, f.area())).unwrap();

        a.locked = false;
        a.vault.entries = vec![
            entry("main btc", models::Chain::BtcB32, Kind::Wallet, Some("Kx123")),
            entry("eth watch", models::Chain::Eth, Kind::Watch, None),
            entry("sol hot", models::Chain::Sol, Kind::Wallet, Some("seed_hex=00")),
        ];
        a.mode = Mode::Vault;
        term.draw(|f| a.render(f, f.area())).unwrap();
        a.sel = 2;
        a.show_secret = true;
        term.draw(|f| a.render(f, f.area())).unwrap();

        a.mode = Mode::Finder;
        a.chain_i = 3;
        a.prefix = "ab".into();
        term.draw(|f| a.render(f, f.area())).unwrap();

        a.dialog = Dialog::Import { chain_i: 2, secret: "deadbeef".into(), name: "x".into(), field: 1, watch: false, error: None };
        term.draw(|f| a.render(f, f.area())).unwrap();
        a.dialog = Dialog::Help;
        term.draw(|f| a.render(f, f.area())).unwrap();
        a.dialog = Dialog::ConfirmDelete { idx: 0 };
        term.draw(|f| a.render(f, f.area())).unwrap();
        a.dialog = Dialog::Generate { chain_i: 5, secret: "seed_hex=00 pub_hex=11".into(), address: "UQabc".into(), error: Some("x".into()) };
        term.draw(|f| a.render(f, f.area())).unwrap();
        a.dialog = Dialog::Send { idx: 0, to: "bc1qxyz".into(), amount: "0.001".into(), fee: "2".into(), field: 1, confirm: false, error: Some("x".into()), result: None };
        term.draw(|f| a.render(f, f.area())).unwrap();
        a.dialog = Dialog::Send { idx: 0, to: "bc1qxyz".into(), amount: "0.001".into(), fee: "2".into(), field: 3, confirm: false, error: None, result: Some("deadbeef".into()) };
        term.draw(|f| a.render(f, f.area())).unwrap();
        a.dialog = Dialog::SendNft { idx: 0, contract: "0xabc".into(), token_id: "1".into(), to: "0xdef".into(), gas: "1".into(), field: 2, confirm: true, error: None, result: None };
        term.draw(|f| a.render(f, f.area())).unwrap();
        a.dialog = Dialog::MnemonicImport { chain_i: 0, words: vec!["abandon".into(); 12], word_count: 12, active: 3, name: String::new(), error: Some("x".into()) };
        term.draw(|f| a.render(f, f.area())).unwrap();
        a.dialog = Dialog::MnemonicImport { chain_i: 4, words: vec!["word".into(); 24], word_count: 24, active: 22, name: String::new(), error: None };
        term.draw(|f| a.render(f, f.area())).unwrap();

        let mut small = Terminal::new(TestBackend::new(30, 10)).unwrap();
        a.mode = Mode::Home;
        a.dialog = Dialog::None;
        small.draw(|f| a.render(f, f.area())).unwrap();
        a.mode = Mode::Vault;
        small.draw(|f| a.render(f, f.area())).unwrap();
        a.mode = Mode::Finder;
        small.draw(|f| a.render(f, f.area())).unwrap();

        for (w, hgt) in [(1u16, 1u16), (5, 3), (10, 5), (20, 6)] {
            let mut tiny = Terminal::new(TestBackend::new(w, hgt)).unwrap();
            for mode in [Mode::Home, Mode::Vault, Mode::Finder] {
                a.mode = mode;
                tiny.draw(|f| a.render(f, f.area())).unwrap();
            }
            a.dialog = Dialog::Import { chain_i: 2, secret: "abc".into(), name: "x".into(), field: 1, watch: false, error: None };
            tiny.draw(|f| a.render(f, f.area())).unwrap();
            a.dialog = Dialog::None;
        }
    }

    #[test]
    fn keys_navigate() {
        use crossterm::event::KeyCode;
        let mut a = App::new();
        a.on_key(KeyEvent::from(KeyCode::Esc));
        assert!(matches!(a.dialog, Dialog::None));
        assert!(a.locked);

        a.mode = Mode::Home;
        a.on_key(KeyEvent::from(KeyCode::Down));
        assert_eq!(a.home_i, 1);
        a.on_key(KeyEvent::from(KeyCode::Up));
        assert_eq!(a.home_i, 0);
        a.on_key(KeyEvent::from(KeyCode::Char('v')));
        assert!(matches!(a.mode, Mode::Finder));

        a.field = Field::Prefix;
        a.on_key(KeyEvent::from(KeyCode::Char('Z')));
        a.on_key(KeyEvent::from(KeyCode::Char('x')));
        assert_eq!(a.prefix, "zx");
        a.on_key(KeyEvent::from(KeyCode::Backspace));
        assert_eq!(a.prefix, "z");

        a.field = Field::Chain;
        a.on_key(KeyEvent::from(KeyCode::Right));
        assert_eq!(a.chain_i, 1);

        a.field = Field::Threads;
        let before = a.threads;
        a.on_key(KeyEvent::from(KeyCode::Right));
        assert_eq!(a.threads, before + 1);
    }

    #[test]
    fn vanity_header_and_mode_fields() {
        use crossterm::event::KeyCode;
        let mut a = App::new();
        a.on_key(KeyEvent::from(KeyCode::Esc));
        a.mode = Mode::Finder;
        a.field = Field::Chain;
        for _ in 0..all_chains().len() {
            if matches!(all_chains()[a.chain_i].id, models::Chain::Ton | models::Chain::TonV4) {
                break;
            }
            a.on_key(KeyEvent::from(KeyCode::Right));
        }
        assert_eq!(a.current_header(), "UQ");
        a.field = Field::Header;
        a.on_key(KeyEvent::from(KeyCode::Right));
        assert_eq!(a.current_header(), "EQ");
        a.on_key(KeyEvent::from(KeyCode::Left));
        assert_eq!(a.current_header(), "UQ");

        a.field = Field::Mode;
        a.ton_mnemonic = true;
        a.on_key(KeyEvent::from(KeyCode::Right));
        assert!(!a.ton_mnemonic);
        a.on_key(KeyEvent::from(KeyCode::Right));
        assert!(a.ton_mnemonic);

        a.field = Field::Scheme;
        a.ton_bip39 = false;
        a.on_key(KeyEvent::from(KeyCode::Right));
        assert!(a.ton_bip39);
        assert_eq!(a.mnemonic_mode(), vanity::MnemonicMode::Bip39);
        a.ton_bip39 = false;
        assert_eq!(a.mnemonic_mode(), vanity::MnemonicMode::TonStandard);
        a.ton_mnemonic = false;
        assert_eq!(a.mnemonic_mode(), vanity::MnemonicMode::Off);
    }

    #[test]
    fn colab_notebook_is_valid_json() {
        let nb = colab_notebook(models::Chain::BtcB32, "zax", 2, models::Network::Mainnet);
        let v: serde_json::Value = serde_json::from_str(&nb).expect("notebook JSON valid");
        assert_eq!(v["nbformat"], 4);
        assert_eq!(v["metadata"]["accelerator"], "GPU");
        let all: String = v["cells"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["source"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect::<String>())
            .collect();
        assert!(all.contains("VanitySearch"));
        assert!(all.contains("bc1qzax"));
        assert!(all.contains("vanity_tui.py"));
        // chain non-BTC tetap dapat script CPU
        let nb2 = colab_notebook(models::Chain::Sol, "Ab", 2, models::Network::Mainnet);
        let v2: serde_json::Value = serde_json::from_str(&nb2).unwrap();
        let all2: String = v2["cells"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["source"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect::<String>())
            .collect();
        assert!(!all2.contains("make gpu=1"));
        assert!(all2.contains("--cli sol Ab"));
    }

    #[test]
    fn send_dialog_all_chains() {
        use crossterm::event::KeyCode;
        let mut a = App::new();
        a.dialog = Dialog::None;
        a.locked = false;
        a.vault.entries.push(entry("btc", models::Chain::BtcB32, Kind::Wallet, Some("0101")));
        a.mode = Mode::Vault;
        a.sel = 0;
        // di mainnet tetap bisa dibuka (ada peringatan merah + konfirmasi y)
        a.network = models::Network::Mainnet;
        a.on_key(KeyEvent::from(KeyCode::Char('t')));
        assert!(matches!(a.dialog, Dialog::Send { .. }));
        // di testnet juga
        a.network = models::Network::Testnet;
        a.on_key(KeyEvent::from(KeyCode::Char('t')));
        assert!(matches!(a.dialog, Dialog::Send { .. }));
        a.dialog = Dialog::None;
        a.vault.entries.clear();
        a.vault.entries.push(entry("eth", models::Chain::Eth, Kind::Wallet, Some("0101")));
        a.on_key(KeyEvent::from(KeyCode::Char('t')));
        assert!(matches!(a.dialog, Dialog::Send { .. }));
        // watch-only ditolak
        a.dialog = Dialog::None;
        a.vault.entries.clear();
        a.vault.entries.push(entry("watch", models::Chain::Sol, Kind::Watch, None));
        a.on_key(KeyEvent::from(KeyCode::Char('t')));
        assert!(matches!(a.dialog, Dialog::None));
    }

    #[test]
    fn vanity_save_requires_unlock() {
        use crossterm::event::KeyCode;
        let mut a = App::new();
        a.dialog = Dialog::None;
        a.locked = true;
        a.mode = Mode::Finder;
        a.last_found = Some(("bc1qtest".into(), "secret".into(), std::path::PathBuf::from("x")));
        a.on_key(KeyEvent::from(KeyCode::Char('i')));
        assert!(a.vault.entries.is_empty(), "terkunci tidak boleh menyimpan");
        assert!(a.last_found.is_some(), "hasil tetap ada");
    }

    #[test]
    fn mainnet_send_requires_y() {
        use crossterm::event::KeyCode;
        let mut a = App::new();
        a.network = models::Network::Mainnet;
        a.dialog = Dialog::Send {
            idx: 0,
            to: "x".into(),
            amount: "1".into(),
            fee: "1".into(),
            field: 3,
            confirm: true,
            error: None,
            result: None,
        };
        a.on_key(KeyEvent::from(KeyCode::Enter));
        match &a.dialog {
            Dialog::Send { error, result, .. } => {
                assert!(result.is_none());
                assert!(error.as_deref().unwrap_or("").contains("MAINNET"));
            }
            _ => panic!("dialog harus tetap terbuka"),
        }
    }

    #[test]
    fn mnemonic_fields_navigate() {
        use crossterm::event::KeyCode;
        let mut a = App::new();
        a.dialog = Dialog::None;
        a.locked = false;
        a.mode = Mode::Vault;
        a.on_key(KeyEvent::from(KeyCode::Char('i')));
        a.on_key(KeyEvent::from(KeyCode::F(4)));
        assert!(matches!(a.dialog, Dialog::MnemonicImport { .. }));
        for c in "abandon".chars() {
            a.on_key(KeyEvent::from(KeyCode::Char(c)));
        }
        a.on_key(KeyEvent::from(KeyCode::Char(' ')));
        match &a.dialog {
            Dialog::MnemonicImport { active, words, .. } => {
                assert_eq!(*active, 1);
                assert_eq!(words[0], "abandon");
            }
            _ => panic!("harus tetap di dialog mnemonic"),
        }
        // backspace di field kosong -> mundur otomatis
        a.on_key(KeyEvent::from(KeyCode::Backspace));
        match &a.dialog {
            Dialog::MnemonicImport { active, .. } => assert_eq!(*active, 0),
            _ => panic!(),
        }
        // paste banyak kata -> mengisi field berurutan
        a.on_paste("abandon ability able about above absent");
        match &a.dialog {
            Dialog::MnemonicImport { words, active, .. } => {
                assert_eq!(words[1], "ability");
                assert_eq!(*active, 6);
            }
            _ => panic!(),
        }
        // F2 ganti 12/24
        a.on_key(KeyEvent::from(KeyCode::F(2)));
        match &a.dialog {
            Dialog::MnemonicImport { word_count, words, .. } => {
                assert_eq!(*word_count, 24);
                assert_eq!(words.len(), 24);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn mouse_clicks_home_menu() {
        use crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;
        let mut term = Terminal::new(TestBackend::new(100, 32)).unwrap();
        let mut a = App::new();
        a.dialog = Dialog::None;
        a.mode = Mode::Home;
        term.draw(|f| a.render(f, f.area())).unwrap();
        let rect = a
            .hits
            .borrow()
            .iter()
            .find(|(_, h)| matches!(h, Hit::HomeItem(3)))
            .map(|(r, _)| *r)
            .expect("menu item 3 punya hitbox");
        a.on_mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: rect.x + 1,
            row: rect.y,
            modifiers: KeyModifiers::empty(),
        });
        assert!(matches!(a.mode, Mode::Finder));
    }
}
