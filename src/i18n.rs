//! i18n sederhana: string dari locales/*.json, default English.
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    En,
    Id,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Id => "id",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Id => "Bahasa Indonesia",
        }
    }
    pub fn from_code(s: &str) -> Lang {
        match s.trim().to_lowercase().as_str() {
            "id" | "in" => Lang::Id,
            _ => Lang::En,
        }
    }
    pub fn next(self) -> Lang {
        match self {
            Lang::En => Lang::Id,
            Lang::Id => Lang::En,
        }
    }
}

static CUR: AtomicU8 = AtomicU8::new(0); // 0 = En, 1 = Id

pub fn current() -> Lang {
    match CUR.load(Ordering::Relaxed) {
        1 => Lang::Id,
        _ => Lang::En,
    }
}

pub fn set(l: Lang) {
    CUR.store(match l { Lang::En => 0, Lang::Id => 1 }, Ordering::Relaxed);
}

const EN: &str = include_str!("../locales/en.json");
const ID: &str = include_str!("../locales/id.json");

fn load(raw: &str) -> HashMap<String, String> {
    serde_json::from_str(raw).unwrap_or_default()
}

fn map(l: Lang) -> &'static HashMap<String, String> {
    static EN_M: OnceLock<HashMap<String, String>> = OnceLock::new();
    static ID_M: OnceLock<HashMap<String, String>> = OnceLock::new();
    match l {
        Lang::En => EN_M.get_or_init(|| load(EN)),
        Lang::Id => ID_M.get_or_init(|| load(ID)),
    }
}

/// Terjemahkan key; fallback ke English lalu ke key itu sendiri.
pub fn t(key: &str) -> String {
    if let Some(v) = map(current()).get(key) {
        return v.clone();
    }
    if let Some(v) = map(Lang::En).get(key) {
        return v.clone();
    }
    key.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales_load_and_match() {
        let en = load(EN);
        let id = load(ID);
        assert!(en.len() > 30);
        for k in en.keys() {
            assert!(id.contains_key(k), "locale id kurang key: {}", k);
        }
        set(Lang::En);
        assert_eq!(t("home.quit"), "Quit");
        set(Lang::Id);
        assert_eq!(t("home.quit"), "Keluar");
        set(Lang::En);
    }
}
