use arkhos_sdk::{ArkhosClient, ArkhosError, ListFilesOptions, UploadOptions};
use std::io::{Cursor, Read};

#[test]
fn live_e2e_against_arkhos_server() {
    let base_url = match std::env::var("ARKHOS_SERVER_URL") {
        Ok(val) if !val.is_empty() => val,
        _ => return, // Skip if live server URL is not provided
    };
    let api_key = match std::env::var("ARKHOS_API_KEY") {
        Ok(val) if !val.is_empty() => val,
        _ => return,
    };

    println!("=== [LIVE E2E] Rust SDK (arkhos-sdk crate) against Arkhos Server ===");
    let client = ArkhosClient::with_api_key(&base_url, &api_key).expect("create client");

    let payload_v1 = "Rust SDK Live AES-256-GCM Envelope Encrypted Payload v1";
    let payload_v2 = "Rust SDK Live AES-256-GCM Envelope Encrypted Payload v2 (Latest)";

    // 1. Upload v1
    let opts1 = UploadOptions::new("polyglot/rust/ledger.txt")
        .with_metadata("sdk", "rust")
        .with_metadata("env", "live-e2e");
    let up1 = client
        .upload_stream(&opts1, Cursor::new(payload_v1.as_bytes()))
        .expect("upload v1");
    assert_eq!(up1.version, 1);
    println!(
        "  [PASS] 1. upload_stream (v1) -> ID={}, status={}, size={}B",
        up1.id, up1.status, up1.size_plaintext_bytes
    );

    // 2. Upload v2
    let up2 = client
        .upload_stream(&opts1, Cursor::new(payload_v2.as_bytes()))
        .expect("upload v2");
    assert_eq!(up2.version, 2);
    println!(
        "  [PASS] 2. upload_stream (v2 immutable version) -> ID={}, version=v{}",
        up2.id, up2.version
    );

    // 3. Upload WORM-protected document
    let worm_opts = UploadOptions::new("polyglot/rust/worm-vault.txt")
        .with_metadata("sdk", "rust")
        .with_retain_days(30);
    let worm_doc = client
        .upload_stream(&worm_opts, Cursor::new(b"Rust WORM Protected Vault Record"))
        .expect("upload worm");
    println!("  [PASS] 3. upload_stream (30-day WORM lock) -> ID={}", worm_doc.id);

    // 4. get_file_metadata
    let fetched = client.get_file_metadata(&up2.id).expect("get metadata");
    assert_eq!(fetched.id, up2.id);
    println!(
        "  [PASS] 4. get_file_metadata -> ID={}, logical_path={}",
        fetched.id, fetched.logical_path
    );

    // 5. list_files
    let mut list_opts = ListFilesOptions::default();
    list_opts.prefix = "polyglot/rust/".into();
    list_opts.include_versions = true;
    list_opts.metadata_filter.insert("sdk".into(), "rust".into());
    let listed = client.list_files(&list_opts).expect("list files");
    assert!(listed.items.len() >= 3);
    println!(
        "  [PASS] 5. list_files (prefix + JSONB metadata + versions) -> found {} versions",
        listed.items.len()
    );

    // 6. download_stream
    let mut dl = client.download_stream(&up2.id).expect("download v2");
    let mut dl_text = String::new();
    dl.reader.read_to_string(&mut dl_text).unwrap();
    assert_eq!(dl_text, payload_v2);
    println!(
        "  [PASS] 6. download_stream (HTTP {}) -> decrypted matches v2 payload byte-for-byte",
        dl.status_code
    );

    // 7. download_range_stream (HTTP 206)
    let mut range_dl = client
        .download_range_stream(&up2.id, 0, 7)
        .expect("download range");
    let mut slice = String::new();
    range_dl.reader.read_to_string(&mut slice).unwrap();
    assert_eq!(range_dl.status_code, 206);
    assert_eq!(slice, "Rust SDK");
    println!(
        "  [PASS] 7. download_range_stream (HTTP {}) -> slice=\"{}\"",
        range_dl.status_code, slice
    );

    // 8. presign_download
    let share = client
        .presign_download(&up2.id, 300, "inline")
        .expect("presign download");
    assert!(share.download_url.contains("token="));
    println!("  [PASS] 8. presign_download -> stateless HMAC token URL generated");

    // 9. WORM 423 Locked rejection + Crypto-Shredding
    let worm_err = client.delete_file(&worm_doc.id, true).unwrap_err();
    match worm_err {
        ArkhosError::Api { status_code, .. } => assert_eq!(status_code, 423),
        other => panic!("expected 423 Api error, got {:?}", other),
    }

    let shredded = client.delete_file(&up2.id, true).expect("shred v2");
    assert_eq!(shredded.status, "SHREDDED");
    println!(
        "  [PASS] 9. WORM lock enforced (HTTP 423) & delete_file(shred=true) -> status={}",
        shredded.status
    );

    // 10. get_audit_logs
    let audit = client.get_audit_logs(50, true).expect("audit logs");
    assert!(audit.integrity_valid);
    println!(
        "  [PASS] 10. get_audit_logs(verify=true) -> integrity_valid={}, entries={}",
        audit.integrity_valid, audit.total_entries
    );
}
