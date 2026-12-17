# Multi Manager Social Media

Desktop master panel in **Rust**. One panel controls many social accounts:
upload Excel → accounts appear with **ON/OFF toggle** → open browsers
(small grid windows, each account its own Chromium profile + own
proxy/IP) → write one master post → **Post All** broadcasts to every
ON account. Status shows per account.

## Run (Windows priority)

1. Download the Windows build from GitHub Actions artifacts
   (`multi-manager-windows`), or build locally (below).
2. Install Google Chrome (Edge/Brave also detected).
3. Run `multi-manager-social-media.exe`. The panel opens in your
   browser at `http://127.0.0.1:8765`. Keep the console window open.
4. Fill `templates/accounts-template.xlsx`:
   `platform, name, id, password, proxy`
   (platform: facebook / youtube / instagram / twitter / tiktok)
5. Import it, toggle accounts ON/OFF, click **Open Browsers**,
   write the post, click **Post All**.
   - First Post All press fills login where needed; after the page
     loads, press Post All again to post.
   - Captcha / 2FA / checkpoint: the account pauses with a status
     message. Solve it in that account's window, then press again.

## Proxy / IP per account

- Excel `proxy` column, editable later in the account list, with a
  **Test** button (checks the proxy host:port is reachable).
- Formats: `socks5://1.2.3.4:1080`, `http://1.2.3.4:8080`,
  `http://user:pass@1.2.3.4:8080`.
- Each browser launches with Chromium `--proxy-server` for its own
  account only. Note: Chromium flags cannot carry proxy username/
  password; authenticated proxies need a small auth extension or a
  local proxy forwarder — the panel strips credentials, keeps
  host:port, and flags this in the account status. IP-whitelisted
  proxies and no-auth proxies work directly.

## Security

- Passwords are encrypted at rest (AES-256-GCM, local `data/key.bin`)
  after import and are never logged or sent anywhere except typed
  into that account's own login form.
- `data/` (accounts, key, browser profiles) stays on your PC and is
  git-ignored. Do not share it.

## Build from source

```bash
cargo build --release
# binary: target/release/multi-manager-social-media(.exe)
```

Cross-platform: `.github/workflows/build.yml` builds Windows, macOS
and Linux on every push; download binaries from the Actions tab
artifacts. Set `CHROME_PATH` if Chrome is installed in a custom place.

## Limits (sample)

- Facebook/YouTube/Instagram layouts change; post/login selectors are
  best-effort and status tells you exactly where it stopped.
- YouTube "post" = community post box when available for the channel.
- Automation can trigger platform restrictions. Use your own
  accounts, human pace, one proxy/IP per account.

## Mobile device browsers

Every account window opens as a **mobile phone**, not desktop:
mobile window size, mobile user-agent, touch emulation and device
metrics via CDP (`Emulation.setDeviceMetricsOverride`,
`setUserAgentOverride` with client hints, `setTouchEmulationEnabled`),
and mobile URLs (`m.facebook.com`, `m.youtube.com`, `mobile.x.com`).
Sites see a mobile device and serve the mobile web version.

Device selector per account in the list, plus an "All accounts
device" selector: Pixel 8 / Pixel 7 (412×915), Galaxy S24 (360×780),
Galaxy A54 (384×854), iPhone 15 (393×852), iPhone 14 (390×844),
iPhone SE (375×667). Excel may carry an optional 6th `device`
column (e.g. `pixel-8`). Change device, then reopen the browser.

## Expert persistent identity (AdsPower/Dolphin-style)
- One account = one permanent profile folder (`data/profiles/<id>`): cookies, session, history, localStorage, bookmarks, downloads, cache are NEVER cleared. First login session is saved and reused every launch.
- Same seeded fingerprint every launch (never randomized on restart): canvas noise, WebGL vendor/renderer, audio, fonts, hardwareConcurrency, deviceMemory, screen, touch, battery, media devices, WebRTC ICE stripped, user-agent + client hints.
- Timezone/language/geolocation follow account country (Excel country column, e.g. BD/IN/GB/AE) to match proxy country.
- Proxy auth (http/socks5 user:pass) works via built-in local forwarder; browser only sees 127.0.0.1.
- Warm-up: seeded bookmarks + session-restore + downloads folder on first open; "Warm-up Browsing" visits platform + related real sites with human scroll/pause patterns, gradually more sites per stage, building real history/cookies in the same profile. Run warm-up sessions over days before heavy posting (gradual ramp, like Dolphin Cookie Robot / AdsPower RPA warming).
- Groups/tags/search, bulk ON/OFF, cookie export/import (encrypted), scheduled posts, activity log, encrypted backup/restore.
- Excel columns: platform,name,id,password,proxy,device,group,tags,country,timezone,language

## Download (click and run)

Latest release: https://github.com/HeRaNext/multi-manager-social-media/releases/latest

- Windows: `multi-manager-windows.exe`
- macOS: `multi-manager-macos` (chmod +x, then run)
- Linux: `multi-manager-linux` (chmod +x, then run)

Install Google Chrome first. Run the file; the master panel opens at
http://127.0.0.1:8765. Everything is local on your PC.

## Local database (SQLite)

All data lives in `data/multi-manager.db` next to the program:
accounts, per-account profile state, browsing history, cookies metadata,
browser sessions, activity log, posts and schedules. Every browser
open, warm-up visit, Post URL open and master post is continuously
saved and updated there. Each account also has a permanent Chromium
profile folder `data/profiles/<account-id>/` — cookies, login session,
history and localStorage stay exactly like reopening your normal PC
browser already logged in. Profiles are never cleared.

## Post URL + AI Command

- **Post URL**: paste a link, click **Open in All** — it opens in every
  ON account browser at the same time and is saved to DB history.
- **AI Command**: type `open all`, `open https://... in all`, `warm-up`,
  `post: your text`, `check status`, or `close all`. Actions run across
  the browsers and are logged. Automated like/comment/view engagement
  is intentionally not implemented.
