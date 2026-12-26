fn main() {
    println!("cargo:rerun-if-env-changed=VAULT_SYNC_GOOGLE_CLIENT_ID");
    println!("cargo:rerun-if-env-changed=VAULT_SYNC_GOOGLE_CLIENT_SECRET");
    tauri_build::build()
}
