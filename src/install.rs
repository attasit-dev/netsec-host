//! `netsec-host.exe --install [ids]` / `--uninstall`: per-user registration for Chrome and Edge (HKCU, no admin).
//! Replaces the old install.ps1, so neither installing nor running the host needs PowerShell.

use serde_json::{Value, json};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

pub const NAME: &str = "com.netsec.host";
/// Chrome Web Store / Edge Add-ons IDs of NetSec Inspector: fill in after publishing, then rebuild.
pub const KNOWN_STORE_IDS: &[&str] = &[];
#[cfg_attr(not(windows), allow(dead_code))]
const KEYS: [&str; 2] = ["Software\\Google\\Chrome\\NativeMessagingHosts\\com.netsec.host", "Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.netsec.host"];

fn is_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| (b'a'..=b'p').contains(&c))
}

fn local_appdata() -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| std::env::temp_dir())
}

/// Finds NetSec Inspector in every Chrome / Edge profile of this user, so nobody has to paste an ID.
/// Security: any extension can copy the name, so an ID is trusted only if it is a known Store ID
/// or loaded unpacked (developer mode, location 4 or 8), which another Store extension cannot fake.
pub fn find_extension_ids(base: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for root in [base.join("Google\\Chrome\\User Data"), base.join("Microsoft\\Edge\\User Data"), base.join("Google/Chrome/User Data"), base.join("Microsoft/Edge/User Data")] {
        let Ok(profiles) = std::fs::read_dir(&root) else { continue };
        for p in profiles.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
            for f in ["Preferences", "Secure Preferences"] {
                let Some(prefs) = std::fs::read(p.join(f)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { continue };
                let Some(exts) = prefs.pointer("/extensions/settings").and_then(Value::as_object) else { continue };
                for (id, e) in exts.iter().filter(|(id, _)| is_id(id)) {
                    let trusted = KNOWN_STORE_IDS.contains(&id.as_str()) || matches!(e.get("location").and_then(Value::as_u64), Some(4 | 8));
                    let name = e.pointer("/manifest/name").and_then(Value::as_str).map(String::from).or_else(|| {
                        let path = PathBuf::from(e.get("path")?.as_str()?);
                        let dir = if path.is_absolute() { path } else { p.join("Extensions").join(path) };
                        let m: Value = serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).ok()?).ok()?;
                        m.get("name")?.as_str().map(String::from)
                    });
                    if trusted && name.is_some_and(|n| n.starts_with("NetSec Inspector")) {
                        found.push(id.clone());
                    }
                }
            }
            // Store installs also sit on disk as <profile>\Extensions\<id>: known IDs only
            found.extend(KNOWN_STORE_IDS.iter().filter(|id| p.join("Extensions").join(id).is_dir()).map(|s| s.to_string()));
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Writes the host manifest, merging origins already allowed by an earlier install.
pub fn write_manifest(dir: &Path, exe: &Path, ids: &[String]) -> std::io::Result<PathBuf> {
    let file = dir.join(format!("{NAME}.json"));
    let mut origins: Vec<String> = ids.iter().map(|i| format!("chrome-extension://{i}/")).collect();
    if let Some(old) = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
        origins.extend(old["allowed_origins"].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from));
    }
    origins.sort();
    origins.dedup();
    let m = json!({ "name": NAME, "description": "NetSec Inspector local helper", "path": exe, "type": "stdio", "allowed_origins": origins });
    std::fs::write(&file, serde_json::to_vec_pretty(&m)?)?;
    Ok(file)
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

#[cfg(windows)]
fn set_registry(manifest: &Path) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegSetValueExW};
    let val = wide(&manifest.to_string_lossy());
    for k in KEYS {
        // SAFETY: Win32 registry calls with valid NUL-terminated UTF-16 buffers; the key is closed after use.
        unsafe {
            let mut h: HKEY = std::ptr::null_mut();
            let rc = RegCreateKeyExW(HKEY_CURRENT_USER, wide(k).as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_WRITE, std::ptr::null(), &mut h, std::ptr::null_mut());
            if rc != 0 {
                return Err(format!("registry {k}: error {rc}"));
            }
            let rc = RegSetValueExW(h, std::ptr::null(), 0, REG_SZ, val.as_ptr() as *const u8, (val.len() * 2) as u32);
            RegCloseKey(h);
            if rc != 0 {
                return Err(format!("registry {k}: error {rc}"));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn delete_registry() {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};
    for k in KEYS {
        // SAFETY: deletes only our own HKCU key; a missing key is not an error for us.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(k).as_ptr()) };
    }
}

// shortcut: non-Windows builds only write the manifest (tests); Chrome on Linux/macOS reads manifests from fixed folders instead.
#[cfg(not(windows))]
fn set_registry(_: &Path) -> Result<(), String> {
    Ok(())
}
#[cfg(not(windows))]
fn delete_registry() {}

/// Exit codes: 0 installed, 2 no extension found / no valid ID, 1 other error (the NSIS installer shows these).
pub fn install(arg_ids: &str) -> i32 {
    println!("NetSec Host installer (current user only, no admin needed)");
    println!("Terms: use only on systems you own or are authorized to test. The host runs only when the NetSec Inspector extension asks it to.");
    let mut ids: Vec<String> = arg_ids.split([',', ' ', ';']).map(str::trim).filter(|s| is_id(s)).map(String::from).collect();
    if ids.is_empty() {
        ids = find_extension_ids(&local_appdata());
        if !ids.is_empty() {
            println!("Found NetSec Inspector: {}", ids.join(", "));
        } else if std::io::stdin().is_terminal() {
            println!("NetSec Inspector not found. Paste the Extension ID shown on chrome://extensions (several IDs: separate with commas):");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            ids = line.split([',', ' ', ';']).map(str::trim).filter(|s| is_id(s)).map(String::from).collect();
        }
    }
    if ids.is_empty() {
        println!("NetSec Inspector not found and no valid Extension ID (32 letters a-p) given. Install the extension first. Nothing installed.");
        return 2;
    }
    let run = || -> Result<PathBuf, String> {
        let dir = local_appdata().join("NetSecHost");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe = dir.join("netsec-host.exe");
        if std::fs::canonicalize(&me).ok() != std::fs::canonicalize(&exe).ok() {
            std::fs::copy(&me, &exe).map_err(|e| format!("copy to {}: {e}", exe.display()))?;
        }
        let manifest = write_manifest(&dir, &exe, &ids).map_err(|e| e.to_string())?;
        set_registry(&manifest)?;
        Ok(dir)
    };
    match run() {
        Ok(dir) => {
            println!("Installed to {} for: {}", dir.display(), ids.join(", "));
            println!("Reopen the extension popup to use it. To remove: Settings > Apps > NetSec Host, or uninstall.bat");
            0
        }
        Err(e) => {
            println!("Install failed: {e}");
            1
        }
    }
}

pub fn uninstall() -> i32 {
    delete_registry();
    let _ = std::fs::remove_file(local_appdata().join("NetSecHost").join(format!("{NAME}.json")));
    println!("NetSec Host removed from Chrome / Edge. You can delete the NetSecHost folder.");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_trusts_only_unpacked() {
        let base = std::env::temp_dir().join(format!("nh-test-{}", std::process::id()));
        let prof = base.join("Google/Chrome/User Data/Default");
        std::fs::create_dir_all(prof.join("Extensions/cccccccccccccccccccccccccccccccc/1.0")).unwrap();
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        let prefs = json!({ "extensions": { "settings": {
            a.clone(): { "location": 4, "manifest": { "name": "NetSec Inspector" } },
            b.clone(): { "location": 1, "manifest": { "name": "NetSec Inspector" } },
            "dddddddddddddddddddddddddddddddd": { "location": 4, "manifest": { "name": "Other" } } } } });
        std::fs::write(prof.join("Preferences"), prefs.to_string()).unwrap();
        std::fs::write(prof.join("Extensions/cccccccccccccccccccccccccccccccc/1.0/manifest.json"), r#"{"name":"NetSec Inspector"}"#).unwrap();
        assert_eq!(find_extension_ids(&base), vec![a.clone()]); // b (Store, unknown) and c (disk only) are not trusted
        let exe = base.join("netsec-host.exe");
        write_manifest(&base, &exe, &[a.clone()]).unwrap();
        let m: Value = serde_json::from_slice(&std::fs::read(write_manifest(&base, &exe, &[b.clone()]).unwrap()).unwrap()).unwrap();
        assert_eq!(m["allowed_origins"].as_array().unwrap().len(), 2); // merged with the earlier install
        std::fs::remove_dir_all(base).ok();
    }
}
