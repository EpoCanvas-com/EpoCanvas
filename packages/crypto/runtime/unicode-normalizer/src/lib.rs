use unicode_normalization::{UnicodeNormalization, UNICODE_VERSION};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn normalize_nfc_15_1(input: &str) -> String {
    input.nfc().collect()
}

#[wasm_bindgen]
pub fn unicode_version() -> String {
    format!("{}.{}.{}", UNICODE_VERSION.0, UNICODE_VERSION.1, UNICODE_VERSION.2)
}
