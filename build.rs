use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let schnorr = key_name("SCHNORR_KEY_NAME");
    let vetkd = key_name("VETKD_KEY_NAME");
    let source = format!(
        "pub const SCHNORR_KEY_NAME: &str = \"{schnorr}\";\n\
         pub const VETKD_KEY_NAME: &str = \"{vetkd}\";\n"
    );
    fs::write(out_dir.join("key_names.rs"), source).expect("write key_names.rs");
}

fn key_name(var: &str) -> String {
    println!("cargo:rerun-if-env-changed={var}");
    let name = env::var(var).unwrap_or_else(|_| "key_1".to_string());
    let allowed = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if !allowed {
        panic!("{var} must be 1 to 32 ASCII alphanumeric or underscore bytes");
    }
    name
}
