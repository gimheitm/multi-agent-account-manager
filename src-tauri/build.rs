const APP_COMMANDS: &[&str] = &[
  "get_manager_state",
  "select_provider",
  "add_account",
  "rename_account",
  "get_custom_avatar_video",
  "test_account_proxy",
  "save_proxy_pool",
  "delete_proxy_pool",
  "test_proxy_pool",
  "check_accounts_proxy_health",
  "proxy_assignment_action",
  "preview_existing_proxy_migration",
  "migrate_existing_proxies_to_pool",
  "set_desktop_drawer_open",
  "set_desktop_left_pane_width",
  "set_split_view",
  "window_control",
  "copy_account_cookie",
  "open_account_external_browser",
  "open_hidden_external_browser",
  "close_hidden_external_browser",
  "remote_view_control",
  "import_account_cookies",
  "reopen_hark_browser_login",
  "cancel_hark_browser_waiting",
  "set_account_lightweight_chat",
  "send_direct_message",
  "resolve_direct_approval",
  "clear_direct_chat",
  "cancel_direct_message",
  "retry_direct_message",
  "export_chat_markdown",
  "set_protocol_capture_enabled",
  "export_protocol_capture",
  "set_muse_page_state_log_enabled",
  "get_muse_page_state_log_recent",
  "clear_muse_page_state_log",
  "remove_account",
  "reorder_accounts",
  "reload_account",
  "clear_account_data",
  "reveal_downloaded_file",
  "switch_account",
  "prewarm_account",
  "focus_manager_webview",
  "set_modal_active",
  "open_official_site",
  "resolve_uuid_conflict",
  "dismiss_notice",
  "trigger_quota_sync",
  "update_app_settings",
  "select_group_chat",
  "create_group_chat",
  "update_group_chat",
  "delete_group_chat",
  "send_group_message",
  "get_group_attachment_thumbnail",
  "retry_group_message",
  "stop_group_relay",
  "sync_group_message_reply",
  "clear_group_messages",
  "start_group_new_topic",
  "update_group_knowledge",
  "append_group_shared_context",
  "upsert_external_agent",
  "delete_external_agent",
  "update_group_workflow",
  "reset_group_thread_binding",
  "get_site_adapters",
  "save_site_adapter_overrides",
  "reset_site_adapter_overrides",
  "check_for_updates",
  "download_and_install_update",
  "open_external_url",
  "export_sync_bundle",
  "import_sync_bundle",
  "start_lan_sync_share",
  "start_relay_sync_share",
  "stop_lan_sync_share",
  "pull_lan_sync_share",
  "scan_sync_qr_code",
  "test_webdav_sync",
  "push_webdav_sync",
  "pull_webdav_sync",
  "update_webdav_auto_sync",
  "get_browser_bridge_status",
  "update_browser_bridge_config",
  "open_browser_extension_dir",
];

fn valid_commit(raw: &str) -> Option<String> {
  let clean = raw.trim().to_ascii_lowercase();
  if clean.len() == 40 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
    Some(clean)
  } else {
    None
  }
}

/// UTC timestamp without pulling a date crate into the build script.
fn build_time_utc() -> String {
  let secs = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  let days = secs.div_euclid(86_400);
  let rem = secs.rem_euclid(86_400);
  // Howard Hinnant's civil_from_days.
  let z = days + 719_468;
  let era = z.div_euclid(146_097);
  let doe = z.rem_euclid(146_097);
  let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
  let y = yoe + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = if mp < 10 { mp + 3 } else { mp - 9 };
  let y = if m <= 2 { y + 1 } else { y };
  format!(
    "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
    rem / 3600,
    (rem % 3600) / 60,
    rem % 60
  )
}

fn main() {
  // The hybrid ships every build as the same version, so the updater compares
  // the commit this binary was built from against latest.json. GITHUB_SHA is
  // set by Actions; local builds stay "dev" and never offer a commit update.
  println!("cargo:rerun-if-env-changed=GITHUB_SHA");
  println!("cargo:rerun-if-env-changed=MAAM_BUILD_COMMIT");
  let commit = std::env::var("MAAM_BUILD_COMMIT")
    .ok()
    .and_then(|v| valid_commit(&v))
    .or_else(|| {
      std::env::var("GITHUB_SHA")
        .ok()
        .and_then(|v| valid_commit(&v))
    })
    .unwrap_or_else(|| "dev".to_string());
  println!("cargo:rustc-env=MAAM_BUILD_COMMIT={commit}");
  println!("cargo:rustc-env=MAAM_BUILD_TIME={}", build_time_utc());
  let attributes = tauri_build::Attributes::new()
    .app_manifest(tauri_build::AppManifest::new().commands(APP_COMMANDS));
  tauri_build::try_build(attributes).expect("failed to run tauri-build");
}
