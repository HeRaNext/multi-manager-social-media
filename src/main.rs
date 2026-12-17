//! Multi Manager Social Media — desktop master panel (Rust sample).
//! Local web UI served by Rust on 127.0.0.1, opens in default browser.
//! Each account = separate Chromium profile + own proxy + grid window.
//! Master post broadcasts via Chrome DevTools Protocol (CDP).
use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Key, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use calamine::{open_workbook_from_rs, Data, Reader, Xlsx};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const UI: &str = include_str!("ui.html");

#[derive(Clone, Serialize, Deserialize)]
struct Account {
    id: String,
    platform: String,
    name: String,
    login_id: String,
    password_enc: String, // base64(nonce || ciphertext), never logged
    proxy: String,
    #[serde(default = "default_device")]
    device: String,
    enabled: bool,
    status: String,
    #[serde(default)]
    port: u16,
}

fn default_device() -> String { "pixel-8".into() }

#[derive(Clone, Copy)]
struct Device { id: &'static str, label: &'static str, w: u32, h: u32, dsf: f64, ua: &'static str, platform: &'static str, model: &'static str }
const DEVICES: &[Device] = &[
 Device{id:"pixel-8",label:"Pixel 8",w:412,h:915,dsf:2.625,platform:"Android",model:"Pixel 8",ua:"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36"},
 Device{id:"pixel-7",label:"Pixel 7",w:412,h:915,dsf:2.625,platform:"Android",model:"Pixel 7",ua:"Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36"},
 Device{id:"galaxy-s24",label:"Galaxy S24",w:360,h:780,dsf:3.0,platform:"Android",model:"SM-S921B",ua:"Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36"},
 Device{id:"galaxy-a54",label:"Galaxy A54",w:384,h:854,dsf:2.8125,platform:"Android",model:"SM-A546B",ua:"Mozilla/5.0 (Linux; Android 14; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36"},
 Device{id:"iphone-15",label:"iPhone 15",w:393,h:852,dsf:3.0,platform:"iPhone",model:"iPhone",ua:"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"},
 Device{id:"iphone-14",label:"iPhone 14",w:390,h:844,dsf:3.0,platform:"iPhone",model:"iPhone",ua:"Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1"},
 Device{id:"iphone-se",label:"iPhone SE",w:375,h:667,dsf:2.0,platform:"iPhone",model:"iPhone",ua:"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"},
];
fn device(id:&str)->Device{DEVICES.iter().find(|d|d.id==id).copied().unwrap_or(DEVICES[0])}

#[derive(Default)]
struct State {
    accounts: Vec<Account>,
    children: HashMap<String, Child>,
}

fn data_dir() -> PathBuf {
    let d = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.join("data")))
        .unwrap_or_else(|| PathBuf::from("data"));
    let _ = std::fs::create_dir_all(d.join("profiles"));
    d
}

fn key() -> [u8; 32] {
    let p = data_dir().join("key.bin");
    if let Ok(b) = std::fs::read(&p) {
        if b.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&b);
            return k;
        }
    }
    let mut k = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut k);
    let _ = std::fs::write(&p, k);
    k
}

fn encrypt(plain: &str) -> String {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key()));
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), plain.as_bytes()).unwrap_or_default();
    let mut out = nonce.to_vec();
    out.extend(ct);
    B64.encode(out)
}

fn decrypt(enc: &str) -> String {
    let raw = B64.decode(enc).unwrap_or_default();
    if raw.len() < 13 {
        return String::new();
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key()));
    cipher
        .decrypt(Nonce::from_slice(&raw[..12]), &raw[12..])
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn save(st: &State) {
    if let Ok(j) = serde_json::to_string_pretty(&st.accounts) {
        let _ = std::fs::write(data_dir().join("accounts.json"), j);
    }
}
fn load() -> Vec<Account> {
    std::fs::read_to_string(data_dir().join("accounts.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

// ---------- import ----------
fn rows_from_csv(bytes: &[u8]) -> Vec<Vec<String>> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(bytes);
    rdr.records()
        .filter_map(|r| r.ok())
        .map(|r| r.iter().map(|s| s.trim().to_string()).collect())
        .collect()
}
fn rows_from_xlsx(bytes: &[u8]) -> Vec<Vec<String>> {
    let mut wb: Xlsx<_> = match open_workbook_from_rs(Cursor::new(bytes.to_vec())) {
        Ok(w) => w,
        Err(_) => return vec![],
    };
    let name = match wb.sheet_names().first().cloned() {
        Some(n) => n,
        None => return vec![],
    };
    match wb.worksheet_range(&name) {
        Ok(range) => range
            .rows()
            .map(|r| {
                r.iter()
                    .map(|c| match c {
                        Data::String(s) => s.trim().to_string(),
                        Data::Float(f) => {
                            if f.fract() == 0.0 { format!("{}", *f as i64) } else { f.to_string() }
                        }
                        Data::Int(i) => i.to_string(),
                        Data::Bool(b) => b.to_string(),
                        _ => String::new(),
                    })
                    .collect()
            })
            .collect(),
        Err(_) => vec![],
    }
}

fn import_rows(rows: Vec<Vec<String>>, st: &mut State) -> usize {
    let mut added = 0;
    for (i, r) in rows.into_iter().enumerate() {
        if r.len() < 4 || r[0].eq_ignore_ascii_case("platform") {
            continue;
        }
        let (platform, name, login_id, password) =
            (r[0].clone(), r[1].clone(), r[2].clone(), r[3].clone());
        if platform.is_empty() || login_id.is_empty() {
            continue;
        }
        let proxy = r.get(4).cloned().unwrap_or_default();
        let device_id = r.get(5).cloned().unwrap_or_default().to_lowercase().replace(' ',"-");
        let device_id = if DEVICES.iter().any(|d| d.id == device_id) { device_id } else { default_device() };
        let id = format!("acc-{}-{}", st.accounts.len() + i + 1, login_id.chars().filter(|c| c.is_alphanumeric()).take(12).collect::<String>());
        if st.accounts.iter().any(|a| a.platform == platform && a.login_id == login_id) {
            continue;
        }
        st.accounts.push(Account {
            id,
            platform: platform.to_lowercase(),
            name,
            login_id,
            password_enc: encrypt(&password),
            proxy,
            device: device_id,
            enabled: true,
            status: "imported".into(),
            port: 0,
        });
        added += 1;
    }
    save(st);
    added
}

// ---------- browser ----------
fn chrome_exe() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("CHROME_PATH") {
        if Path::new(&p).exists() {
            return Some(PathBuf::from(p));
        }
    }
    let mut cands: Vec<PathBuf> = vec![];
    if cfg!(windows) {
        for base in ["C:\\Program Files", "C:\\Program Files (x86)"] {
            cands.push(PathBuf::from(format!("{base}\\Google\\Chrome\\Application\\chrome.exe")));
            cands.push(PathBuf::from(format!("{base}\\Microsoft\\Edge\\Application\\msedge.exe")));
            cands.push(PathBuf::from(format!("{base}\\BraveSoftware\\Brave-Browser\\Application\\brave.exe")));
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            cands.push(PathBuf::from(format!("{local}\\Google\\Chrome\\Application\\chrome.exe")));
        }
    } else if cfg!(target_os = "macos") {
        cands.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into());
        cands.push("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge".into());
        cands.push("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser".into());
        cands.push("/Applications/Chromium.app/Contents/MacOS/Chromium".into());
    } else {
        for n in ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"] {
            if let Ok(p) = which(n) {
                return Some(p);
            }
        }
    }
    cands.into_iter().find(|p| p.exists())
}
fn which(name: &str) -> Result<PathBuf, ()> {
    let out = Command::new("which").arg(name).output().map_err(|_| ())?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { Err(()) } else { Ok(PathBuf::from(s)) }
}

fn platform_url(platform: &str) -> &'static str {
    match platform {
        "youtube" => "https://m.youtube.com",
        "instagram" => "https://www.instagram.com",
        "twitter" | "x" => "https://mobile.x.com",
        "tiktok" => "https://www.tiktok.com",
        _ => "https://m.facebook.com",
    }
}

/// Strip credentials from proxy for Chromium flag; auth proxies need an
/// extension / CDP Fetch.authRequired handler (noted in README).
fn proxy_flag(proxy: &str) -> Option<(String, bool)> {
    let p = proxy.trim();
    if p.is_empty() {
        return None;
    }
    let has_auth = p.contains('@');
    let clean = if has_auth {
        let (scheme, rest) = p.split_once("://").unwrap_or(("http", p));
        let host = rest.rsplit('@').next().unwrap_or(rest);
        format!("{scheme}://{host}")
    } else if p.contains("://") {
        p.to_string()
    } else {
        format!("http://{p}")
    };
    Some((clean, has_auth))
}

fn open_browsers(st: &mut State) -> serde_json::Value {
    let exe = match chrome_exe() {
        Some(e) => e,
        None => return serde_json::json!({"ok":false,"error":"Chrome/Edge/Brave not found. Install Chrome or set CHROME_PATH."}),
    };
    let enabled: Vec<usize> = st.accounts.iter().enumerate().filter(|(_, a)| a.enabled).map(|(i, _)| i).collect();
    let cols = ((enabled.len() as f64).sqrt().ceil() as i32).clamp(1, 4);
    let mut opened = 0;
    for (slot, idx) in enabled.into_iter().enumerate() {
        let port = 9300 + idx as u16;
        let acc = &mut st.accounts[idx];
        acc.port = port;
        let profile = data_dir().join("profiles").join(&acc.id);
        let dev = device(&acc.device);
        let mut cmd = Command::new(&exe);
        cmd.arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!("--remote-debugging-port={port}"))
            .arg(format!("--window-position={},{}", (slot as i32 % cols) * 430, (slot as i32 / cols) * 940))
            .arg(format!("--window-size={},{}", dev.w, dev.h))
            .arg(format!("--user-agent={}", dev.ua))
            .arg("--touch-events=enabled")
            .arg("--no-first-run")
            .arg("--disable-features=Translate");
        let mut note = String::new();
        if let Some((flag, auth)) = proxy_flag(&acc.proxy) {
            cmd.arg(format!("--proxy-server={flag}"));
            if auth {
                note = " (proxy auth: see README)".into();
            }
        }
        let url = platform_url(&acc.platform).to_string();
        cmd.arg("about:blank");
        match cmd.spawn() {
            Ok(child) => {
                acc.status = format!("mobile browser open: {} {}x{}{note}", dev.label, dev.w, dev.h);
                let (p2, d2) = (port, dev);
                std::thread::spawn(move || { let _ = apply_mobile(p2, d2, &url); });
                st.children.insert(acc.id.clone(), child);
                opened += 1;
            }
            Err(e) => acc.status = format!("launch failed: {e}"),
        }
    }
    save(st);
    serde_json::json!({"ok":true,"opened":opened})
}

// ---------- CDP ----------
fn cdp_send(port: u16, cmds: &[(u64, &str, serde_json::Value)]) -> Result<Vec<serde_json::Value>, String> {
    let mut ws_url = String::new();
    for _ in 0..30 {
        if let Ok(resp) = ureq::get(&format!("http://127.0.0.1:{port}/json/list")).timeout(Duration::from_secs(2)).call() {
            if let Ok(list) = resp.into_json::<serde_json::Value>() {
                if let Some(u) = list.as_array().and_then(|a| a.iter().find(|t| t["type"]=="page")).and_then(|t| t["webSocketDebuggerUrl"].as_str()) { ws_url = u.to_string(); break; }
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    if ws_url.is_empty() { return Err("cdp endpoint not ready".into()); }
    let (mut sock, _) = tungstenite::connect(&ws_url).map_err(|e| e.to_string())?;
    for (id, method, params) in cmds {
        let msg = serde_json::json!({"id":id,"method":method,"params":params});
        sock.send(tungstenite::Message::Text(msg.to_string().into())).map_err(|e| e.to_string())?;
    }
    let mut out = vec![];
    for _ in 0..60 {
        match sock.read() {
            Ok(tungstenite::Message::Text(t)) => { let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_default(); if v.get("id").is_some() { out.push(v); if out.len() >= cmds.len() { break; } } }
            Ok(_) => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(out)
}

/// Make the window a real mobile device for the site: viewport, touch,
/// mobile UA + client hints, then navigate to the mobile URL.
fn apply_mobile(port: u16, dev: Device, url: &str) -> Result<(), String> {
    let android = dev.platform == "Android";
    let metadata = if android { serde_json::json!({"brands":[{"brand":"Google Chrome","version":"131"},{"brand":"Chromium","version":"131"},{"brand":"Not_A Brand","version":"24"}],"fullVersionList":[{"brand":"Google Chrome","version":"131.0.6778.135"}],"platform":"Android","platformVersion":"14.0.0","architecture":"","model":dev.model,"mobile":true}) } else { serde_json::json!({"brands":[{"brand":"Safari","version":"17"}],"platform":"iOS","platformVersion":"17.5","architecture":"","model":dev.model,"mobile":true}) };
    cdp_send(port, &[
        (1, "Page.enable", serde_json::json!({})),
        (2, "Emulation.setDeviceMetricsOverride", serde_json::json!({"width":dev.w,"height":dev.h,"deviceScaleFactor":dev.dsf,"mobile":true,"screenWidth":dev.w,"screenHeight":dev.h})),
        (3, "Emulation.setUserAgentOverride", serde_json::json!({"userAgent":dev.ua,"acceptLanguage":"en-US,en;q=0.9","platform":dev.platform,"userAgentMetadata":metadata})),
        (4, "Emulation.setTouchEmulationEnabled", serde_json::json!({"enabled":true,"maxTouchPoints":5})),
        (5, "Emulation.setEmitTouchEventsForMouse", serde_json::json!({"enabled":true,"configuration":"mobile"})),
        (6, "Page.navigate", serde_json::json!({"url":url})),
    ])?;
    Ok(())
}

fn cdp_eval(port: u16, script: &str) -> Result<String, String> {
    let list: serde_json::Value = ureq::get(&format!("http://127.0.0.1:{port}/json/list"))
        .timeout(Duration::from_secs(5))
        .call()
        .map_err(|e| e.to_string())?
        .into_json()
        .map_err(|e| e.to_string())?;
    let ws_url = list
        .as_array()
        .and_then(|a| a.iter().find(|t| t["type"] == "page"))
        .and_then(|t| t["webSocketDebuggerUrl"].as_str().map(|s| s.to_string()))
        .ok_or("no page target")?;
    let (mut sock, _) = tungstenite::connect(&ws_url).map_err(|e| e.to_string())?;
    let msg = serde_json::json!({"id":1,"method":"Runtime.evaluate",
        "params":{"expression":script,"returnByValue":true,"awaitPromise":true}});
    sock.send(tungstenite::Message::Text(msg.to_string().into()))
        .map_err(|e| e.to_string())?;
    for _ in 0..20 {
        match sock.read() {
            Ok(tungstenite::Message::Text(t)) => {
                let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_default();
                if v["id"] == 1 {
                    return Ok(v["result"]["result"]["value"].as_str().unwrap_or("").to_string());
                }
            }
            Ok(_) => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("cdp timeout".into())
}

fn js_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

fn account_script(acc: &Account, post: &str) -> String {
    let login = js_str(&acc.login_id);
    let pass = js_str(&decrypt(&acc.password_enc));
    let text = js_str(post);
    format!(
        r#"(async () => {{
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const body = document.body ? document.body.innerText.toLowerCase() : '';
  if (/captcha|two-factor|2-step|verification code|checkpoint|confirm your identity/.test(body))
    return 'needs-manual: captcha/2FA/checkpoint detected, solve in window';
  const setVal = (el, v) => {{ if (!el) return false;
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v);
    el.dispatchEvent(new Event('input', {{bubbles:true}}));
    el.dispatchEvent(new Event('change', {{bubbles:true}})); return true; }};
  const email = document.querySelector('input[type=email], input[name=email], input[name=username], input#email, input[autocomplete=username]');
  const pw = document.querySelector('input[type=password]');
  if (email && pw) {{
    setVal(email, {login}); setVal(pw, {pass});
    await sleep(600);
    const btn = document.querySelector('button[type=submit], button[name=login], input[type=submit], #loginbutton');
    if (btn) btn.click();
    return 'login submitted, press Post All again after page loads';
  }}
  const box = document.querySelector('[contenteditable=true][role=textbox], div[aria-label*="mind" i], div[aria-label*="Create a post" i], textarea[placeholder*="post" i], textarea');
  if (!box) return 'no post box found (login state or layout changed)';
  box.focus(); document.execCommand('insertText', false, {text});
  await sleep(800);
  const postBtn = [...document.querySelectorAll('button, div[role=button]')]
    .find(b => /^(post|publish|tweet)$/i.test((b.innerText||'').trim()));
  if (postBtn) {{ postBtn.click(); return 'post clicked'; }}
  return 'text inserted, Post button not found - click manually';
}})()"#
    )
}

fn post_all(st: &mut State, text: &str) -> serde_json::Value {
    let mut results = vec![];
    for acc in st.accounts.iter_mut().filter(|a| a.enabled) {
        if acc.port == 0 {
            acc.status = "browser not open".into();
        } else {
            match cdp_eval(acc.port, &account_script(acc, text)) {
                Ok(r) => acc.status = r,
                Err(e) => acc.status = format!("cdp error: {e}"),
            }
        }
        results.push(serde_json::json!({"id":acc.id,"status":acc.status}));
    }
    save(st);
    serde_json::json!({"ok":true,"results":results})
}

fn proxy_test(proxy: &str) -> String {
    let p = proxy.trim();
    if p.is_empty() {
        return "no proxy (direct IP)".into();
    }
    let hostport = p.split("://").last().unwrap_or(p).rsplit('@').next().unwrap_or(p);
    match hostport.to_socket_addrs() {
        Ok(mut addrs) => match addrs.next() {
            Some(addr) => match TcpStream::connect_timeout(&addr, Duration::from_secs(6)) {
                Ok(_) => format!("proxy reachable: {hostport}"),
                Err(e) => format!("proxy unreachable: {e}"),
            },
            None => "proxy host not resolved".into(),
        },
        Err(e) => format!("proxy parse error: {e}"),
    }
}

// ---------- HTTP ----------
fn public_accounts(st: &State) -> serde_json::Value {
    serde_json::json!(st.accounts.iter().map(|a| serde_json::json!({
        "id":a.id,"platform":a.platform,"name":a.name,"login_id":a.login_id,
        "proxy":a.proxy,"device":a.device,"enabled":a.enabled,"status":a.status,"port":a.port
    })).collect::<Vec<_>>())
}

fn handle(st: Arc<Mutex<State>>, method: &str, path: &str, body: &str) -> (String, String) {
    let json = |v: serde_json::Value| ("application/json".to_string(), v.to_string());
    let req: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let mut st = st.lock().unwrap();
    match (method, path) {
        ("GET", "/") => ("text/html; charset=utf-8".into(), UI.to_string()),
        ("GET", "/api/accounts") => json(serde_json::json!({"accounts": public_accounts(&st)})),
        ("POST", "/api/import") => {
            let name = req["filename"].as_str().unwrap_or("");
            let bytes = B64.decode(req["base64"].as_str().unwrap_or("")).unwrap_or_default();
            let rows = if name.to_lowercase().ends_with(".xlsx") || name.to_lowercase().ends_with(".xls") {
                rows_from_xlsx(&bytes)
            } else {
                rows_from_csv(&bytes)
            };
            let added = import_rows(rows, &mut st);
            json(serde_json::json!({"ok":true,"added":added,"accounts":public_accounts(&st)}))
        }
        ("POST", "/api/toggle") => {
            let (id, on) = (req["id"].as_str().unwrap_or(""), req["enabled"].as_bool().unwrap_or(false));
            for a in st.accounts.iter_mut() {
                if a.id == id {
                    a.enabled = on;
                    a.status = if on { "on".into() } else { "off".into() };
                }
            }
            save(&st);
            json(serde_json::json!({"ok":true,"accounts":public_accounts(&st)}))
        }
        ("POST", "/api/proxy") => {
            let (id, proxy) = (req["id"].as_str().unwrap_or(""), req["proxy"].as_str().unwrap_or(""));
            for a in st.accounts.iter_mut() {
                if a.id == id {
                    a.proxy = proxy.to_string();
                    a.status = "proxy saved, reopen browser to apply".into();
                }
            }
            save(&st);
            json(serde_json::json!({"ok":true,"accounts":public_accounts(&st)}))
        }
        ("POST", "/api/proxy-test") => {
            let id = req["id"].as_str().unwrap_or("");
            let mut out = "account not found".to_string();
            for a in st.accounts.iter_mut() {
                if a.id == id {
                    out = proxy_test(&a.proxy.clone());
                    a.status = out.clone();
                }
            }
            save(&st);
            json(serde_json::json!({"ok":true,"result":out,"accounts":public_accounts(&st)}))
        }
        ("POST", "/api/device") => {
            let (id, dev) = (req["id"].as_str().unwrap_or(""), req["device"].as_str().unwrap_or(""));
            if DEVICES.iter().any(|d| d.id == dev) {
                for a in st.accounts.iter_mut() { if a.id == id { a.device = dev.into(); a.status = format!("device: {}, reopen browser to apply", device(dev).label); } }
                save(&st);
            }
            json(serde_json::json!({"ok":true,"accounts":public_accounts(&st)}))
        }
        ("POST", "/api/device-all") => {
            let dev = req["device"].as_str().unwrap_or("");
            if DEVICES.iter().any(|d| d.id == dev) {
                for a in st.accounts.iter_mut() { a.device = dev.into(); }
                save(&st);
            }
            json(serde_json::json!({"ok":true,"accounts":public_accounts(&st)}))
        }
        ("POST", "/api/open") => {
            let r = open_browsers(&mut st);
            json(serde_json::json!({"result":r,"accounts":public_accounts(&st)}))
        }
        ("POST", "/api/post") => {
            let text = req["text"].as_str().unwrap_or("").to_string();
            let r = post_all(&mut st, &text);
            json(serde_json::json!({"result":r,"accounts":public_accounts(&st)}))
        }
        _ => ("text/plain".into(), "not found".into()),
    }
}

fn main() {
    let st = Arc::new(Mutex::new(State { accounts: load(), children: HashMap::new() }));
    let listener = TcpListener::bind("127.0.0.1:8765").expect("bind 127.0.0.1:8765");
    let url = "http://127.0.0.1:8765";
    println!("Multi Manager Social Media panel: {url}");
    // open default browser (best effort)
    #[cfg(windows)]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();

    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let st = Arc::clone(&st);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            let mut data = Vec::new();
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        data.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&data);
                        if let Some(pos) = text.find("\r\n\r\n") {
                            let head = &text[..pos];
                            let len: usize = head
                                .lines()
                                .find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
                                .unwrap_or(0);
                            if data.len() >= pos + 4 + len {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let text = String::from_utf8_lossy(&data).into_owned();
            let mut parts = text.splitn(2, "\r\n\r\n");
            let head = parts.next().unwrap_or("");
            let body = parts.next().unwrap_or("");
            let mut line = head.lines().next().unwrap_or("").split_whitespace();
            let method = line.next().unwrap_or("GET");
            let path = line.next().unwrap_or("/").split('?').next().unwrap_or("/");
            let (ctype, resp) = handle(st, method, path, body);
            let out = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                resp.len()
            );
            let _ = s.write_all(out.as_bytes());
        });
    }
}
