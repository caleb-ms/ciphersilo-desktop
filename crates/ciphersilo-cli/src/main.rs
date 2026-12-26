use ciphersilo_core::constants::{CIPHER_SUITE_ID, VAULT_FORMAT_VERSION};

fn main() {
    println!(
        "ciphersilo-cli v{} (format v{}, cipher suite: {})",
        env!("CARGO_PKG_VERSION"),
        VAULT_FORMAT_VERSION,
        CIPHER_SUITE_ID,
    );
}
