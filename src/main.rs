//! Multi Manager Social Media — desktop master panel (Rust sample).
//! Local web UI served by Rust on 127.0.0.1, opens in default browser.
//! Each account = separate Chromium profile + own proxy + grid window.
//! Master post broadcasts via Chrome DevTools Protocol (CDP).
use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Key, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use calamine::{open_workbook_from_rs, Data, Reader, Xlsx};
use rand::RngCore;
use rusqlite::{params, Connection};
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
    #[serde(default)] port: u16,
    #[serde(default)] group: String,
    #[serde(default)] tags: String,
    #[serde(default)] country: String,
    #[serde(default)] timezone: String,
    #[serde(default)] language: String,
    #[serde(default)] seed: String,
    #[serde(default)] created: String,
    #[serde(default)] last_opened: String,
    #[serde(default)] opens: u32, #[serde(default)] warmup_stage: u32, #[serde(default)] warmup_last: String,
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

#[derive(Clone,Serialize,Deserialize,Default)]
struct Schedule { id:String, text:String, at:String, done:bool }
#[derive(Default)]
struct State {
    accounts: Vec<Account>,
    children: HashMap<String, Child>,
    log: Vec<String>,
    schedules: Vec<Schedule>,
}
fn now_str()->String{ let t=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d|d.as_secs()).unwrap_or(0); format!("{t}") }
fn log(st:&mut State,msg:&str){ db_event("", "log", msg); st.log.push(format!("[{}] {}",now_str(),msg)); if st.log.len()>500{st.log.drain(0..100);} let _=std::fs::write(data_dir().join("activity.log"),st.log.join("\n")); }
fn hash_seed(seed:&str)->u64{ let mut h=1469598103934665603u64; for b in seed.bytes(){h^=b as u64;h=h.wrapping_mul(1099511628211);} h }
fn pick<'a>(h:u64,arr:&'a[&'a str])->&'a str{arr[(h as usize)%arr.len()]}
struct Fp{canvas:i64,audio:i64,webgl_vendor:&'static str,webgl_renderer:&'static str,cores:u32,memory:u32,battery:f64,fonts:Vec<&'static str>,tz:String,lang:String,lat:f64,lon:f64}
fn fingerprint(acc:&Account)->Fp{
 let seed=if acc.seed.is_empty(){&acc.id}else{&acc.seed}; let h=hash_seed(seed); let dev=device(&acc.device); let ios=dev.platform=="iPhone";
 let (tz,lang,lat,lon)=match acc.country.to_uppercase().as_str(){
  "BD"=>("Asia/Dhaka","bn-BD",23.8103,90.4125),"IN"=>("Asia/Kolkata","en-IN",28.6139,77.2090),
  "PK"=>("Asia/Karachi","ur-PK",24.8608,67.0011),"GB"|"UK"=>("Europe/London","en-GB",51.5074,-0.1278),
  "AE"=>("Asia/Dubai","ar-AE",25.2048,55.2708),"SA"=>("Asia/Riyadh","ar-SA",24.7136,46.6753),
  "MY"=>("Asia/Kuala_Lumpur","ms-MY",3.139,101.6869),"ID"=>("Asia/Jakarta","id-ID",-6.2088,106.8456),
  "PH"=>("Asia/Manila","en-PH",14.5995,120.9842),"KE"=>("Africa/Nairobi","en-KE",-1.2921,36.8219),
  _=>("America/New_York","en-US",40.7128,-74.0060)};
 Fp{canvas:(h%997) as i64,audio:((h>>8)%997) as i64,
  webgl_vendor:if ios{"Apple Inc."}else{"Google Inc. (Qualcomm)"},
  webgl_renderer:if ios{pick(h,&["Apple GPU","Apple A16 GPU","Apple A17 Pro GPU"])}else{pick(h,&["ANGLE (Qualcomm, Adreno (TM) 730, OpenGL ES 3.2)","ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)","ANGLE (ARM, Mali-G710, OpenGL ES 3.2)"])},
  cores:pick(h,&["4","6","8","8"]).parse().unwrap(),memory:pick(h>>4,&["4","6","8","8"]).parse().unwrap(),
  battery:0.35+((h>>12)%60) as f64/100.0,
  fonts:if ios{vec!["-apple-system","Helvetica Neue","Arial","Times New Roman","Courier New","Georgia"]}else{vec!["Roboto","Noto Sans","Arial","Helvetica","Times New Roman","Courier New","Droid Sans"]},
  tz:if acc.timezone.is_empty(){tz.into()}else{acc.timezone.clone()},
  lang:if acc.language.is_empty(){lang.into()}else{acc.language.clone()},lat,lon}
}
fn fingerprint_script(acc:&Account)->String{
 let fp=fingerprint(acc); let dev=device(&acc.device);
 format!(r#"(()=>{{const S={};const rnd=n=>{{let x=S+n; x^=x<<13;x^=x>>17;x^=x<<5;return ((x>>>0)%1000)/1000}};
 const def=(o,k,v)=>{{try{{Object.defineProperty(o,k,{{get:()=>v,configurable:true}})}}catch(e){{}}}};
 def(navigator,'hardwareConcurrency',{});def(navigator,'deviceMemory',{});def(navigator,'language',{});def(navigator,'languages',[{},'en']);
 def(navigator,'platform',{});def(navigator,'maxTouchPoints',5);def(navigator,'vendor',{});
 def(screen,'width',{});def(screen,'height',{});def(screen,'availWidth',{});def(screen,'availHeight',{});
 try{{const o=HTMLCanvasElement.prototype.toDataURL;HTMLCanvasElement.prototype.toDataURL=function(...a){{const c=this.getContext('2d');if(c){{const d=c.getImageData(0,0,Math.min(8,this.width),Math.min(8,this.height));for(let i=0;i<d.data.length;i+=4)d.data[i]=(d.data[i]+Math.floor(rnd(i)*2))%256;c.putImageData(d,0,0)}}return o.apply(this,a)}}}}catch(e){{}}
 try{{const gp=WebGLRenderingContext.prototype.getParameter;WebGLRenderingContext.prototype.getParameter=function(p){{if(p===37445)return {};if(p===37446)return {};return gp.call(this,p)}};
 const gp2=WebGL2RenderingContext.prototype.getParameter;WebGL2RenderingContext.prototype.getParameter=function(p){{if(p===37445)return {};if(p===37446)return {};return gp2.call(this,p)}}}}catch(e){{}}
 try{{const AC=window.AudioContext||window.webkitAudioContext;if(AC){{const oc=AC.prototype.createOscillator;AC.prototype.createOscillator=function(){{const o=oc.call(this);const f=o.frequency.value;o.frequency.value=f+ (rnd(7)-.5)*0.001;return o}}}}}}catch(e){{}}
 try{{const fonts={};const chk=document.fonts.check.bind(document.fonts);document.fonts.check=(f,t)=>{{const name=(f||'').split(' ').pop().replace(/["']/g,'');return fonts.includes(name)||chk(f,t)}}}}catch(e){{}}
 try{{navigator.getBattery=()=>Promise.resolve({{level:{},charging:false,chargingTime:Infinity,dischargingTime:7200,addEventListener:()=>{{}}}})}}catch(e){{}}
 try{{if(navigator.mediaDevices)navigator.mediaDevices.enumerateDevices=()=>Promise.resolve([{{kind:'audioinput',label:'',deviceId:'default',groupId:'g1'}},{{kind:'videoinput',label:'',deviceId:'cam1',groupId:'g1'}},{{kind:'audiooutput',label:'',deviceId:'default',groupId:'g1'}}])}}catch(e){{}}
 try{{const o=RTCPeerConnection;window.RTCPeerConnection=function(c){{if(c)c.iceServers=[];return new o(c)}};window.RTCPeerConnection.prototype=o.prototype}}catch(e){{}}
}})()"#,fp.canvas*7919+fp.audio,fp.cores,fp.memory,js_str(&fp.lang),js_str(&fp.lang),js_str(dev.platform),js_str(if dev.platform=="iPhone"{"Apple Computer, Inc."}else{"Google Inc."}),dev.w,dev.h,dev.w,dev.h,js_str(fp.webgl_vendor),js_str(fp.webgl_renderer),js_str(fp.webgl_vendor),js_str(fp.webgl_renderer),serde_json::to_string(&fp.fonts).unwrap(),fp.battery)
}


fn data_dir() -> PathBuf {
    if let Ok(d)=std::env::var("MMS_DATA_DIR"){ let d=PathBuf::from(d); let _=std::fs::create_dir_all(d.join("profiles")); return d; }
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


// ---------- SQLite local database (single source of truth) ----------
fn db() -> Connection {
    let conn = Connection::open(data_dir().join("multi-manager.db")).expect("open sqlite db");
    let _ = conn.execute_batch(
      "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
       CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,platform TEXT,name TEXT,login_id TEXT,password_enc TEXT,proxy TEXT,device TEXT,enabled INTEGER,status TEXT,port INTEGER,grp TEXT,tags TEXT,country TEXT,timezone TEXT,language TEXT,seed TEXT,created TEXT,last_opened TEXT,opens INTEGER,warmup_stage INTEGER,warmup_last TEXT,updated_at TEXT);
       CREATE TABLE IF NOT EXISTS profile_state(account_id TEXT PRIMARY KEY,profile_dir TEXT,device TEXT,proxy TEXT,seed TEXT,fingerprint TEXT,last_opened TEXT,opens INTEGER,warmup_stage INTEGER,updated_at TEXT);
       CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY AUTOINCREMENT,account_id TEXT,url TEXT,title TEXT,source TEXT,visited_at TEXT);
       CREATE TABLE IF NOT EXISTS cookies_meta(id INTEGER PRIMARY KEY AUTOINCREMENT,account_id TEXT,cookie_count INTEGER,domains TEXT,checked_at TEXT);
       CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY AUTOINCREMENT,account_id TEXT,port INTEGER,device TEXT,proxy TEXT,started_at TEXT,ended_at TEXT);
       CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY AUTOINCREMENT,account_id TEXT,kind TEXT,detail TEXT,at TEXT);
       CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY AUTOINCREMENT,account_id TEXT,text TEXT,result TEXT,at TEXT);
       CREATE TABLE IF NOT EXISTS schedules(id TEXT PRIMARY KEY,text TEXT,at TEXT,done INTEGER);");
    conn
}
fn db_event(account_id:&str,kind:&str,detail:&str){ let c=db(); let _=c.execute("INSERT INTO activity(account_id,kind,detail,at) VALUES(?1,?2,?3,?4)",params![account_id,kind,detail,now_str()]); }
fn db_history(account_id:&str,url:&str,source:&str){ let c=db(); let _=c.execute("INSERT INTO history(account_id,url,title,source,visited_at) VALUES(?1,?2,'',?3,?4)",params![account_id,url,source,now_str()]); db_event(account_id,"visit",&format!("{source}: {url}")); }
fn db_session(acc:&Account){ let c=db(); let _=c.execute("INSERT INTO sessions(account_id,port,device,proxy,started_at,ended_at) VALUES(?1,?2,?3,?4,?5,'')",params![acc.id,acc.port,acc.device,acc.proxy,now_str()]); }
fn db_post(account_id:&str,text:&str,result:&str){ let c=db(); let _=c.execute("INSERT INTO posts(account_id,text,result,at) VALUES(?1,?2,?3,?4)",params![account_id,text,result,now_str()]); db_event(account_id,"post",result); }
fn db_cookies_meta(account_id:&str,count:usize,domains:&str){ let c=db(); let _=c.execute("INSERT INTO cookies_meta(account_id,cookie_count,domains,checked_at) VALUES(?1,?2,?3,?4)",params![account_id,count as i64,domains,now_str()]); }
fn db_stats()->serde_json::Value{ let c=db(); let q=|t:&str|->i64{c.query_row(&format!("SELECT COUNT(*) FROM {t}"),[],|r|r.get(0)).unwrap_or(0)};
 let mut hist=vec![]; if let Ok(mut stmt)=c.prepare("SELECT account_id,url,source,visited_at FROM history ORDER BY id DESC LIMIT 20"){ if let Ok(rows)=stmt.query_map([],|r|Ok(serde_json::json!({"account_id":r.get::<_,String>(0)?,"url":r.get::<_,String>(1)?,"source":r.get::<_,String>(2)?,"visited_at":r.get::<_,String>(3)?}))){ for r in rows.flatten(){hist.push(r);} } }
 serde_json::json!({"db_file":data_dir().join("multi-manager.db").to_string_lossy(),"accounts":q("accounts"),"profile_state":q("profile_state"),"history":q("history"),"cookies_meta":q("cookies_meta"),"sessions":q("sessions"),"activity":q("activity"),"posts":q("posts"),"schedules":q("schedules"),"recent_history":hist}) }
fn refresh_cookies_meta(acc:&Account)->String{
 if acc.port==0{return "browser not open".into()}
 match cdp_send(acc.port,&[(1,"Network.enable",serde_json::json!({})),(2,"Network.getAllCookies",serde_json::json!({}))]){
  Ok(v)=>{let cookies=v.iter().find(|x|x["id"]==2).and_then(|x|x["result"]["cookies"].as_array().cloned()).unwrap_or_default();
   let mut domains:Vec<String>=cookies.iter().filter_map(|c|c["domain"].as_str().map(|s|s.to_string())).collect(); domains.sort(); domains.dedup();
   db_cookies_meta(&acc.id,cookies.len(),&domains.join(",")); format!("{} cookies, {} domains saved to DB",cookies.len(),domains.len())}
  Err(e)=>format!("cookies check failed: {e}")}}

fn save(st: &State) {
    { let c=db(); for a in &st.accounts {
        let _=c.execute("INSERT INTO accounts(id,platform,name,login_id,password_enc,proxy,device,enabled,status,port,grp,tags,country,timezone,language,seed,created,last_opened,opens,warmup_stage,warmup_last,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22) ON CONFLICT(id) DO UPDATE SET platform=excluded.platform,name=excluded.name,login_id=excluded.login_id,password_enc=excluded.password_enc,proxy=excluded.proxy,device=excluded.device,enabled=excluded.enabled,status=excluded.status,port=excluded.port,grp=excluded.grp,tags=excluded.tags,country=excluded.country,timezone=excluded.timezone,language=excluded.language,seed=excluded.seed,last_opened=excluded.last_opened,opens=excluded.opens,warmup_stage=excluded.warmup_stage,warmup_last=excluded.warmup_last,updated_at=excluded.updated_at",
        params![a.id,a.platform,a.name,a.login_id,a.password_enc,a.proxy,a.device,a.enabled as i64,a.status,a.port,a.group,a.tags,a.country,a.timezone,a.language,a.seed,a.created,a.last_opened,a.opens,a.warmup_stage,a.warmup_last,now_str()]);
        let fp=fingerprint(a);
        let _=c.execute("INSERT INTO profile_state(account_id,profile_dir,device,proxy,seed,fingerprint,last_opened,opens,warmup_stage,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(account_id) DO UPDATE SET profile_dir=excluded.profile_dir,device=excluded.device,proxy=excluded.proxy,seed=excluded.seed,fingerprint=excluded.fingerprint,last_opened=excluded.last_opened,opens=excluded.opens,warmup_stage=excluded.warmup_stage,updated_at=excluded.updated_at",
        params![a.id,data_dir().join("profiles").join(&a.id).to_string_lossy().to_string(),a.device,a.proxy,a.seed,format!("canvas#{} {} cores{} mem{}GB tz={} lang={}",fp.canvas,fp.webgl_renderer,fp.cores,fp.memory,fp.tz,fp.lang),a.last_opened,a.opens,a.warmup_stage,now_str()]);
    } }
    if let Ok(j) = serde_json::to_string_pretty(&st.accounts) {
        let _ = std::fs::write(data_dir().join("accounts.json"), j);
    }
}
fn load() -> Vec<Account> {
    let c=db();
    let mut out=vec![];
    if let Ok(mut stmt)=c.prepare("SELECT id,platform,name,login_id,password_enc,proxy,device,enabled,status,port,grp,tags,country,timezone,language,seed,created,last_opened,opens,warmup_stage,warmup_last FROM accounts ORDER BY rowid"){
        if let Ok(rows)=stmt.query_map([],|r|Ok(Account{id:r.get(0)?,platform:r.get(1)?,name:r.get(2)?,login_id:r.get(3)?,password_enc:r.get(4)?,proxy:r.get(5)?,device:r.get(6)?,enabled:r.get::<_,i64>(7)?!=0,status:r.get(8)?,port:r.get(9)?,group:r.get(10)?,tags:r.get(11)?,country:r.get(12)?,timezone:r.get(13)?,language:r.get(14)?,seed:r.get(15)?,created:r.get(16)?,last_opened:r.get(17)?,opens:r.get(18)?,warmup_stage:r.get(19)?,warmup_last:r.get(20)?})){
            for a in rows.flatten(){out.push(a);}
        }
    }
    if !out.is_empty(){return out;}
    // migrate legacy accounts.json into SQLite once
    let legacy:Vec<Account>=std::fs::read_to_string(data_dir().join("accounts.json")).ok().and_then(|s|serde_json::from_str(&s).ok()).unwrap_or_default();
    if !legacy.is_empty(){ let tmp=State{accounts:legacy.clone(),..Default::default()}; save(&tmp); db_event("","migrate",&format!("{} accounts migrated to SQLite",legacy.len())); }
    legacy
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
        let group=r.get(6).cloned().unwrap_or_default(); let tags=r.get(7).cloned().unwrap_or_default();
        let country=r.get(8).cloned().unwrap_or_default(); let timezone=r.get(9).cloned().unwrap_or_default(); let language=r.get(10).cloned().unwrap_or_default();
        st.accounts.push(Account {
            id,
            platform: platform.to_lowercase(),
            name,
            login_id: login_id.clone(),
            password_enc: encrypt(&password),
            proxy,
            device: device_id,
            enabled: true, status: "imported".into(), port: 0,
            group, tags, country, timezone, language,
            seed: format!("{}-{}-{}",platform.clone(),login_id.clone(),now_str()), created: now_str(), last_opened: String::new(), opens: 0, warmup_stage: 0, warmup_last: String::new(),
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
            .args(if std::env::var("MMS_IGNORE_CERT").is_ok(){vec!["--ignore-certificate-errors"]}else{vec![]})
            .args(if std::env::var("MMS_HEADLESS").is_ok(){vec!["--headless=new","--no-sandbox","--disable-gpu","--disable-dev-shm-usage"]}else{vec![]})
            .arg("--disable-features=Translate");
        let mut note = String::new();
        // No per-account proxy: honour system/env proxy (with auth via forwarder)
        let effective_proxy = if acc.proxy.trim().is_empty() {
            std::env::var("https_proxy").or_else(|_|std::env::var("HTTPS_PROXY")).unwrap_or_default()
        } else { acc.proxy.clone() };
        if let Some((flag, auth)) = proxy_flag(&effective_proxy) {
            if auth { match start_proxy_forwarder(&effective_proxy) { Ok(local)=>{cmd.arg(format!("--proxy-server=http://127.0.0.1:{local}")); note=" (proxy auth via local forwarder)".into();} Err(e)=>{cmd.arg(format!("--proxy-server={flag}")); note=format!(" (proxy auth forwarder failed: {e})");} } }
            else { cmd.arg(format!("--proxy-server={flag}")); }
        }
        acc.opens+=1; acc.last_opened=now_str();
        // Persistent identity: profile dir is permanent per account; never cleared.
        let _=std::fs::create_dir_all(&profile);
        seed_profile_files(&profile,acc);
        let warm=profile.join("WARMUP.txt"); if !warm.exists(){let _=std::fs::write(&warm,format!("platform={} device={} seed={} created={}\nBookmarks/history/cookies/session live in this profile and are reused every launch.",acc.platform,acc.device,acc.seed,acc.created));}
        let url = platform_url(&acc.platform).to_string();
        cmd.arg("about:blank");
        match cmd.spawn() {
            Ok(child) => {
                acc.status = format!("mobile browser open: {} {}x{}{note}", dev.label, dev.w, dev.h);
                let (p2, d2, acc2) = (port, dev, acc.clone());
                std::thread::spawn(move || { let _ = apply_profile(p2, d2, &url, &acc2); });
                db_session(acc); db_history(&acc.id,platform_url(&acc.platform),"open"); st.children.insert(acc.id.clone(), child);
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
fn apply_profile(port: u16, dev: Device, url: &str, acc: &Account) -> Result<(), String> {
    let fp=fingerprint(acc);
    let android = dev.platform == "Android";
    let metadata = if android { serde_json::json!({"brands":[{"brand":"Google Chrome","version":"131"},{"brand":"Chromium","version":"131"},{"brand":"Not_A Brand","version":"24"}],"fullVersionList":[{"brand":"Google Chrome","version":"131.0.6778.135"}],"platform":"Android","platformVersion":"14.0.0","architecture":"","model":dev.model,"mobile":true}) } else { serde_json::json!({"brands":[{"brand":"Safari","version":"17"}],"platform":"iOS","platformVersion":"17.5","architecture":"","model":dev.model,"mobile":true}) };
    cdp_send(port, &[
        (1, "Page.enable", serde_json::json!({})),
        (2, "Emulation.setDeviceMetricsOverride", serde_json::json!({"width":dev.w,"height":dev.h,"deviceScaleFactor":dev.dsf,"mobile":true,"screenWidth":dev.w,"screenHeight":dev.h})),
        (3, "Emulation.setUserAgentOverride", serde_json::json!({"userAgent":dev.ua,"acceptLanguage":"en-US,en;q=0.9","platform":dev.platform,"userAgentMetadata":metadata})),
        (4, "Emulation.setTouchEmulationEnabled", serde_json::json!({"enabled":true,"maxTouchPoints":5})),
        (5, "Emulation.setEmitTouchEventsForMouse", serde_json::json!({"enabled":true,"configuration":"mobile"})),
        (6, "Emulation.setTimezoneOverride", serde_json::json!({"timezoneId":fp.tz})),
        (7, "Emulation.setLocaleOverride", serde_json::json!({"locale":fp.lang})),
        (8, "Emulation.setGeolocationOverride", serde_json::json!({"latitude":fp.lat,"longitude":fp.lon,"accuracy":50})),
        (9, "Browser.grantPermissions", serde_json::json!({"permissions":["geolocation"]})),
        (10, "Page.addScriptToEvaluateOnNewDocument", serde_json::json!({"source":fingerprint_script(acc)})),
        (11, "Network.enable", serde_json::json!({})),
        (12, "Page.navigate", serde_json::json!({"url":url})),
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
  const sleep = ms => new Promise(r => setTimeout(r, ms)); const humanType=async(el,v)=>{{el.focus();for(const ch of v){{document.execCommand('insertText',false,ch);await sleep(45+Math.random()*130)}}el.dispatchEvent(new Event('input',{{bubbles:true}}))}}; await sleep(400+Math.random()*900);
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
    await humanType(email,{login}); await humanType(pw,{pass});
    await sleep(600);
    const btn = document.querySelector('button[type=submit], button[name=login], input[type=submit], #loginbutton');
    if (btn) btn.click();
    return 'login submitted, press Post All again after page loads';
  }}
  const box = document.querySelector('[contenteditable=true][role=textbox], div[aria-label*="mind" i], div[aria-label*="Create a post" i], textarea[placeholder*="post" i], textarea');
  if (!box) return 'no post box found (login state or layout changed)';
  box.focus(); for(const ch of {text}){{document.execCommand('insertText',false,ch); await sleep(35+Math.random()*110); if(ch===' ')await sleep(80+Math.random()*220);}}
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
        db_post(&acc.id.clone(),text,&acc.status.clone()); results.push(serde_json::json!({"id":acc.id,"status":acc.status}));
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



fn seed_profile_files(profile:&Path,acc:&Account){
 let def=profile.join("Default"); let _=std::fs::create_dir_all(def.join("Downloads")); let _=std::fs::create_dir_all(profile.join("Downloads"));
 let bm=def.join("Bookmarks");
 if !bm.exists(){
  let sites=[("Facebook","https://m.facebook.com"),("YouTube","https://m.youtube.com"),("Instagram","https://www.instagram.com"),("Google","https://www.google.com"),("Wikipedia","https://en.wikipedia.org")];
  let children:Vec<_>=sites.iter().enumerate().map(|(i,(n,u))|serde_json::json!({"date_added":"13350000000000000","id":format!("{}",i+5),"name":n,"type":"url","url":u})).collect();
  let v=serde_json::json!({"checksum":"","roots":{"bookmark_bar":{"children":children,"date_added":"13350000000000000","date_modified":"0","id":"1","name":"Bookmarks bar","type":"folder"},"other":{"children":[],"date_added":"13350000000000000","date_modified":"0","id":"2","name":"Other bookmarks","type":"folder"},"synced":{"children":[],"date_added":"13350000000000000","date_modified":"0","id":"3","name":"Mobile bookmarks","type":"folder"}},"version":1});
  let _=std::fs::write(bm,v.to_string());
 }
 let pref=def.join("Preferences");
 if !pref.exists(){
  let v=serde_json::json!({"session":{"restore_on_startup":1},"download":{"default_directory":profile.join("Downloads").to_string_lossy(),"prompt_for_download":false},"bookmark_bar":{"show_on_all_tabs":true},"intl":{"accept_languages":fingerprint(acc).lang},"profile":{"exit_type":"Normal"}});
  let _=std::fs::write(pref,v.to_string());
 }
}
fn warmup_sites(acc:&Account)->Vec<&'static str>{
 let h=hash_seed(&acc.seed);
 let mut v=vec![platform_url(&acc.platform),"https://www.google.com","https://m.youtube.com","https://en.wikipedia.org","https://www.bbc.com/news","https://weather.com"];
 if h%2==0{v.push("https://www.instagram.com");} if h%3==0{v.push("https://www.amazon.com");} if h%5==0{v.push("https://maps.google.com");}
 v
}
fn human_browse_script()->&'static str{r#"(async()=>{const sleep=ms=>new Promise(r=>setTimeout(r,ms));
 for(let i=0;i<3;i++){window.scrollBy({top:280+Math.random()*520,behavior:'smooth'});await sleep(700+Math.random()*1200);
  if(Math.random()<.3){window.scrollBy({top:-180-Math.random()*240,behavior:'smooth'});await sleep(900+Math.random()*1500)}}
 window.scrollTo({top:0,behavior:'smooth'});return 'human browse done'})()"#}
fn warmup_account(acc:&Account)->String{
 if acc.port==0{return "browser not open".into()}
 let stage=acc.warmup_stage; let sites=warmup_sites(acc);
 let count=match stage{0=>3,1=>5,_=>sites.len()};
 let mut done=0;
 for url in sites.iter().take(count){
   if cdp_send(acc.port,&[(1,"Page.navigate",serde_json::json!({"url":url}))]).is_ok(){
     std::thread::sleep(Duration::from_secs(3));
     let _=cdp_eval(acc.port,human_browse_script()); db_history(&acc.id,url,"warmup"); done+=1;
     std::thread::sleep(Duration::from_millis(800));
   }
 }
 let _=cdp_send(acc.port,&[(1,"Page.navigate",serde_json::json!({"url":platform_url(&acc.platform)}))]);
 let ck=refresh_cookies_meta(acc); db_history(&acc.id,platform_url(&acc.platform),"warmup-return"); format!("warm-up stage {} done: {} real sites visited, history/cookies saved in profile + DB ({ck})",stage+1,done)
}
fn parse_proxy(proxy:&str)->Option<(String,String,String,String)>{
 let (scheme,rest)=proxy.trim().split_once("://").unwrap_or(("http",proxy.trim()));
 let (auth,host)=match rest.rsplit_once('@'){Some((a,h))=>(a.to_string(),h.to_string()),None=>(String::new(),rest.to_string())};
 let (user,pass)=auth.split_once(':').map(|(u,p)|(u.to_string(),p.to_string())).unwrap_or_default();
 Some((scheme.to_lowercase(),host,user,pass))
}
fn start_proxy_forwarder(proxy:&str)->Result<u16,String>{
 let (scheme,host,user,pass)=parse_proxy(proxy).ok_or("bad proxy")?;
 let listener=TcpListener::bind("127.0.0.1:0").map_err(|e|e.to_string())?; let port=listener.local_addr().map_err(|e|e.to_string())?.port();
 std::thread::spawn(move||{ for stream in listener.incoming(){ let Ok(mut client)=stream else{continue};
  let (scheme,host,user,pass)=(scheme.clone(),host.clone(),user.clone(),pass.clone());
  std::thread::spawn(move||{
   let mut buf=[0u8;8192]; let n=client.read(&mut buf).unwrap_or(0); if n==0{return}
   let req=String::from_utf8_lossy(&buf[..n]).into_owned();
   let mut upstream=match TcpStream::connect(&host){Ok(u)=>u,Err(_)=>return};
   if scheme.starts_with("socks"){
     let _=upstream.write_all(&[5,1,2]); let mut r=[0u8;2]; let _=upstream.read_exact(&mut r);
     let mut a=vec![1,user.len() as u8]; a.extend(user.bytes()); a.push(pass.len() as u8); a.extend(pass.bytes()); let _=upstream.write_all(&a);
     let mut r2=[0u8;2]; let _=upstream.read_exact(&mut r2);
     // parse CONNECT target from request line
     let target=req.split_whitespace().nth(1).unwrap_or("").to_string();
     let (th,tp)=target.rsplit_once(':').unwrap_or((&target,"443"));
     let mut c=vec![5,1,0,3,th.len() as u8]; c.extend(th.bytes()); let pnum:u16=tp.parse().unwrap_or(443); c.extend(pnum.to_be_bytes()); let _=upstream.write_all(&c);
     let mut resp=[0u8;10]; let _=upstream.read(&mut resp);
     let _=client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
   } else {
     let auth=B64.encode(format!("{user}:{pass}"));
     let mut lines:Vec<String>=req.lines().filter(|l|!l.is_empty()).map(|l|l.to_string()).collect();
     lines.insert(1,format!("Proxy-Authorization: Basic {auth}"));
     let _=upstream.write_all((lines.join("\r\n")+"\r\n\r\n").as_bytes());
     if req.starts_with("CONNECT"){ let mut resp=Vec::new(); let mut r=[0u8;4096];
       loop{ let rn=upstream.read(&mut r).unwrap_or(0); if rn==0{break} resp.extend_from_slice(&r[..rn]);
         if resp.windows(4).any(|w|w==b"\r\n\r\n")||resp.len()>16384{break} }
       let _=client.write_all(&resp); }
   }
   let mut up2=upstream.try_clone().unwrap(); let mut cl2=client.try_clone().unwrap();
   std::thread::spawn(move||{let _=std::io::copy(&mut cl2,&mut up2);});
   let _=std::io::copy(&mut upstream,&mut client);
  });}});
 Ok(port)
}
fn cookies_export(port:u16)->String{
 match cdp_send(port,&[(1,"Network.enable",serde_json::json!({})),(2,"Network.getAllCookies",serde_json::json!({}))]){
  Ok(v)=>{let c=v.iter().find(|x|x["id"]==2).map(|x|x["result"]["cookies"].clone()).unwrap_or_default(); encrypt(&c.to_string())}
  Err(e)=>format!("error: {e}")}}
fn cookies_import(port:u16,enc:&str)->String{
 let raw=decrypt(enc); let cookies:serde_json::Value=serde_json::from_str(&raw).unwrap_or_default();
 match cdp_send(port,&[(1,"Network.enable",serde_json::json!({})),(2,"Network.setCookies",serde_json::json!({"cookies":cookies}))]){Ok(_)=>"cookies imported".into(),Err(e)=>e}}


fn warmup_all(st:&mut State)->String{
 let mut threads=vec![];
 for a in st.accounts.iter().filter(|a|a.enabled){ let acc=a.clone(); threads.push(std::thread::spawn(move||{let r=warmup_account(&acc); (acc.id.clone(),r)})); }
 let mut res=vec![];
 for t in threads{ if let Ok((id,r))=t.join(){ for a in st.accounts.iter_mut(){ if a.id==id{a.warmup_stage+=1;a.warmup_last=now_str();a.status=r.clone();} } res.push(r);} }
 save(st); res.join(" | ")
}
fn open_url_all(st:&mut State,url:&str)->String{
 let url=url.trim(); if !(url.starts_with("https://")||url.starts_with("http://")){return "invalid URL: must start https://".into()}
 let mut threads=vec![]; let mut n=0;
 for acc in st.accounts.iter_mut().filter(|a|a.enabled){
   if acc.port==0{acc.status="browser not open".into(); continue}
   let (port,id,url2)=(acc.port,acc.id.clone(),url.to_string());
   acc.status=format!("opening {url}");
   threads.push(std::thread::spawn(move||{ let r=cdp_send(port,&[(1,"Page.navigate",serde_json::json!({"url":url2}))]); (id,r) }));
   n+=1;
 }
 let mut ok=0; for t in threads{ if let Ok((id,r))=t.join(){ match r{Ok(_)=>{ok+=1; db_history(&id,url,"post-url");} Err(e)=>db_event(&id,"open-url-error",&e)} } }
 for acc in st.accounts.iter_mut().filter(|a|a.enabled&&a.port>0){acc.status=format!("opened {url}");}
 save(st); format!("opened in {ok}/{n} ON browsers: {url}")
}
fn close_all(st:&mut State)->String{ let mut n=0; for (id,mut child) in st.children.drain(){ let _=child.kill(); db_event(&id,"close","browser closed from panel"); n+=1; }
 for a in st.accounts.iter_mut(){a.port=0; a.status="closed".into();} save(st); format!("closed {n} browsers") }
fn ai_command(st:&mut State,cmd:&str)->String{
 let c=cmd.trim(); let low=c.to_lowercase();
 db_event("","ai-command",c);
 // extract URL
 let url=c.split_whitespace().find(|w|w.starts_with("https://")||w.starts_with("http://")).unwrap_or("");
 let result=if low.contains("like")||low.contains("comment")||low.contains("view")&&low.contains("increase"){
   "not supported: automated like/comment/view engagement is not implemented".to_string()
 } else if !url.is_empty() && (low.contains("open")||low.contains("url")||low.contains("link")||low.contains("post")){
   open_url_all(st,url)
 } else if low.contains("warm") {
   warmup_all(st)
 } else if low.contains("close")||low.contains("stop all") {
   close_all(st)
 } else if low.contains("status")||low.contains("check") {
   let on=st.accounts.iter().filter(|a|a.enabled).count(); let open=st.accounts.iter().filter(|a|a.port>0).count();
   format!("{} accounts, {} ON, {} browsers open, DB: {}",st.accounts.len(),on,open,db_stats())
 } else if low.contains("post") {
   let text=c.splitn(2,':').nth(1).map(|t|t.trim()).filter(|t|!t.is_empty()).unwrap_or("");
   if text.is_empty(){"write command like: post: your text here".into()}else{let r=post_all(st,text); format!("post broadcast: {r}")}
 } else if low.contains("open") {
   let r=open_browsers(st); format!("open browsers: {r}")
 } else {
   "commands: 'open all' · 'open https://... in all' · 'warm-up' · 'post: your text' · 'check status' · 'close all'".into()
 };
 db_event("","ai-result",&result); log(st,&format!("AI command: {c} -> {result}")); result
}

// ---------- HTTP ----------
fn public_accounts(st: &State) -> serde_json::Value {
    serde_json::json!(st.accounts.iter().map(|a| serde_json::json!({
        "id":a.id,"platform":a.platform,"name":a.name,"login_id":a.login_id,
        "proxy":a.proxy,"device":a.device,"enabled":a.enabled,"status":a.status,"port":a.port,"group":a.group,"tags":a.tags,"country":a.country,"timezone":fingerprint(a).tz,"language":fingerprint(a).lang,"opens":a.opens,"warmup_stage":a.warmup_stage,"last_opened":a.last_opened,"fingerprint":format!("canvas#{} {} cores{} mem{}GB",fingerprint(a).canvas,fingerprint(a).webgl_renderer,fingerprint(a).cores,fingerprint(a).memory)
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
            let added = import_rows(rows, &mut st); log(&mut st,&format!("imported {added} accounts"));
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
        ("POST", "/api/warmup") => { let r=warmup_all(&mut st);
            log(&mut st,"warm-up run"); json(serde_json::json!({"ok":true,"result":r,"accounts":public_accounts(&st),"stats":db_stats()})) }
        ("POST", "/api/bulk") => { let on=req["enabled"].as_bool().unwrap_or(true); let grp=req["group"].as_str().unwrap_or("");
            for a in st.accounts.iter_mut(){ if grp.is_empty()||a.group==grp {a.enabled=on;} } save(&st); log(&mut st,&format!("bulk {}",if on{"ON"}else{"OFF"}));
            json(serde_json::json!({"ok":true,"accounts":public_accounts(&st)})) }
        ("POST", "/api/meta") => { let id=req["id"].as_str().unwrap_or("");
            for a in st.accounts.iter_mut(){ if a.id==id { a.group=req["group"].as_str().unwrap_or(&a.group.clone()).into(); a.tags=req["tags"].as_str().unwrap_or(&a.tags.clone()).into(); a.country=req["country"].as_str().unwrap_or(&a.country.clone()).into(); } }
            save(&st); json(serde_json::json!({"ok":true,"accounts":public_accounts(&st)})) }
        ("POST", "/api/cookies-export") => { let id=req["id"].as_str().unwrap_or(""); let port=st.accounts.iter().find(|a|a.id==id).map(|a|a.port).unwrap_or(0);
            json(serde_json::json!({"ok":true,"data":if port>0{cookies_export(port)}else{"browser not open".into()}})) }
        ("POST", "/api/cookies-import") => { let id=req["id"].as_str().unwrap_or(""); let port=st.accounts.iter().find(|a|a.id==id).map(|a|a.port).unwrap_or(0);
            json(serde_json::json!({"ok":true,"result":if port>0{cookies_import(port,req["data"].as_str().unwrap_or(""))}else{"browser not open".into()}})) }
        ("POST", "/api/schedule") => { let sc=Schedule{id:format!("sch-{}",now_str()),text:req["text"].as_str().unwrap_or("").into(),at:req["at"].as_str().unwrap_or("").into(),done:false};
            {let c=db(); let _=c.execute("INSERT OR REPLACE INTO schedules(id,text,at,done) VALUES(?1,?2,?3,0)",params![sc.id,sc.text,sc.at]);} st.schedules.push(sc); let _=std::fs::write(data_dir().join("schedules.json"),serde_json::to_string(&st.schedules).unwrap_or_default()); log(&mut st,"post scheduled");
            json(serde_json::json!({"ok":true,"schedules":st.schedules})) }
        ("GET", "/api/log") => json(serde_json::json!({"log":st.log,"schedules":st.schedules})),
        ("POST", "/api/backup") => { let data=encrypt(&serde_json::to_string(&st.accounts).unwrap_or_default()); log(&mut st,"encrypted backup exported");
            json(serde_json::json!({"ok":true,"data":data})) }
        ("POST", "/api/restore") => { let raw=decrypt(req["data"].as_str().unwrap_or(""));
            if let Ok(accs)=serde_json::from_str::<Vec<Account>>(&raw){ st.accounts=accs; save(&st); log(&mut st,"backup restored"); }
            json(serde_json::json!({"ok":true,"accounts":public_accounts(&st)})) }
        ("POST", "/api/open-url") => { let url=req["url"].as_str().unwrap_or("").to_string(); let r=open_url_all(&mut st,&url); log(&mut st,&r);
            json(serde_json::json!({"ok":true,"result":r,"accounts":public_accounts(&st),"stats":db_stats()})) }
        ("POST", "/api/ai-command") => { let cmd=req["command"].as_str().unwrap_or("").to_string(); let r=ai_command(&mut st,&cmd);
            json(serde_json::json!({"ok":true,"result":r,"accounts":public_accounts(&st),"stats":db_stats()})) }
        ("POST", "/api/close-all") => { let r=close_all(&mut st); json(serde_json::json!({"ok":true,"result":r,"accounts":public_accounts(&st)})) }
        ("GET", "/api/db-stats") => json(db_stats()),
        ("POST", "/api/history") => { let id=req["id"].as_str().unwrap_or(""); let c=db(); let mut hist=vec![];
            if let Ok(mut stmt)=c.prepare("SELECT url,source,visited_at FROM history WHERE account_id=?1 ORDER BY id DESC LIMIT 100"){ if let Ok(rows)=stmt.query_map(params![id],|r|Ok(serde_json::json!({"url":r.get::<_,String>(0)?,"source":r.get::<_,String>(1)?,"visited_at":r.get::<_,String>(2)?}))){ for r in rows.flatten(){hist.push(r);} } }
            json(serde_json::json!({"ok":true,"history":hist,"stats":db_stats()})) }
        ("POST", "/api/cookies-refresh") => { let mut res=vec![]; for a in st.accounts.iter().filter(|a|a.enabled){ res.push(format!("{}: {}",a.name,refresh_cookies_meta(a))); } save(&st);
            json(serde_json::json!({"ok":true,"result":res.join(" | "),"stats":db_stats(),"accounts":public_accounts(&st)})) }
        ("POST", "/api/screenshot") => { let id=req["id"].as_str().unwrap_or(""); let port=st.accounts.iter().find(|a|a.id==id).map(|a|a.port).unwrap_or(0);
            if port==0 { json(serde_json::json!({"ok":false,"error":"browser not open"})) } else {
              match cdp_send(port,&[(1,"Page.enable",serde_json::json!({})),(2,"Page.captureScreenshot",serde_json::json!({"format":"png","captureBeyondViewport":false}))]){
                Ok(v)=>{let data=v.iter().find(|x|x["id"]==2).and_then(|x|x["result"]["data"].as_str()).unwrap_or("").to_string(); db_event(id,"screenshot","panel screenshot captured"); json(serde_json::json!({"ok":true,"png_base64":data}))}
                Err(e)=>json(serde_json::json!({"ok":false,"error":e})) } } }
        _ => ("text/plain".into(), "not found".into()),
    }
}

fn main() {
    let schedules:Vec<Schedule>=std::fs::read_to_string(data_dir().join("schedules.json")).ok().and_then(|s|serde_json::from_str(&s).ok()).unwrap_or_default();
    let logv:Vec<String>=std::fs::read_to_string(data_dir().join("activity.log")).map(|s|s.lines().map(|l|l.to_string()).collect()).unwrap_or_default();
    let st = Arc::new(Mutex::new(State { accounts: load(), children: HashMap::new(), log: logv, schedules }));
    { let st2=Arc::clone(&st); std::thread::spawn(move|| loop { std::thread::sleep(Duration::from_secs(20));
        let due:Vec<Schedule>={let mut g=st2.lock().unwrap(); let now=now_str(); let mut d=vec![];
          for sc in g.schedules.iter_mut(){ if !sc.done && !sc.at.is_empty() && sc.at<=now {sc.done=true; d.push(sc.clone());} }
          if !d.is_empty(){let _=std::fs::write(data_dir().join("schedules.json"),serde_json::to_string(&g.schedules).unwrap_or_default());} d};
        for sc in due { let mut g=st2.lock().unwrap(); post_all(&mut g,&sc.text); log(&mut g,"scheduled post sent"); } }); }
    let port:u16=std::env::var("MMS_PORT").ok().and_then(|v|v.parse().ok()).unwrap_or(8765);
    let listener = TcpListener::bind(("127.0.0.1",port)).expect("bind panel");
    let url_owned=format!("http://127.0.0.1:{port}"); let url=&url_owned;
    println!("Multi Manager Social Media panel: {url}"); println!("Local database: {}",data_dir().join("multi-manager.db").display()); let _=db_stats();
    if std::env::var("MMS_NO_OPEN").is_err(){
    // open default browser (best effort)
    #[cfg(windows)]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
    }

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
