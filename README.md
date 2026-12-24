# Couch Commander — PS Vita edition

The network half of Couch Commander (Android) ported to PS Vita homebrew.
The Vita has no IR blaster, so this controls **Smart TVs and smart lights
over Wi-Fi** — same design, couch-buddy icon, colors, device model and
protocol logic as the Android app. Native 960×544 layout.

Title ID: `CCMD00001` · Version 01.75 · Config: `ux0:data/couchcommander/config.txt`

## Install

1. Vita must be running HENkaku / h-encore / Ensō with **unsafe homebrew
   enabled** (HENkaku Settings → Enable unsafe homebrew). If you use
   VitaDeploy, you're already set.
2. Copy `CouchCommander-Vita.vpk` to the Vita (USB / FTP / VitaShell).
3. In **VitaShell**, browse to the .vpk and press Cross to install.
4. Launch **Couch Commander** from the LiveArea. Vita and TVs/lights must
   be on the **same Wi-Fi network**.

Works on Vita 1000 (OLED) and 2000 (LCD) / PSTV. Default theme is OLED
true black; switch to **LCD dark** in Settings on a 2000, or Light.

## What works in v1

**Google Home tab (v01.65, humidifiers v01.71, Midea control v01.74, 40002 session recovery v01.75)** — Home pill (four-color house + name) opens a local Cast + Matter tab like Android v7.29/v7.30: mDNS Cast/Matter discovery + :8008 eureka sweep, CastV2 TLS :8009 control (status/what's on, play/pause, volume/mute, stop), Matter view-only, honest no-sign-in note (Vita has no Play services; Google Home APIs need console project/OAuth/SDK/hub). Session-only results, scan on first open. v01.71: the scan also broadcasts Midea LAN discovery (UDP 6445/20086, replies 6440/7083/15000) and lists humidifiers (type FD) and dehumidifiers (type A1) under their own Humidifiers & dehumidifiers section with name/model/protocol/IP, plus Matter/HomeKit/Tuya mDNS adverts that name themselves humidifier/dehumidifier. v01.75: Midea 40002 "user token not exist" recovery -- SmartHome is single-session, so if the phone app re-logins after Couch Commander's login and kills its session before the device list / token fetch, sign-in now transparently re-logins fresh and retries (3 total attempts, short backoff, list + token fetch immediately after each login); a final 40002 says the session was replaced and to leave the SmartHome app closed/alone while linking, instead of blaming the email/password, and the regional masUrl query is preserved with alias set/replaced correctly. v01.74: FD/A1 cards are controllable. Tap Sign in (card or the MSmartHome header button) and enter the MSmartHome/SmartHome email + password on the system keyboard -- the account must OWN the appliance in the SmartHome app, a Google Home link alone is not enough (cloud error 3201 says so). The password is used once for the login hashes and never stored or logged; the app fetches the per-device token/key from the SmartHome cloud (regional reroute, signed requests over the Vita HTTPS stack), proves them with a local auth + status query, and saves email + token/key in config.txt (Sign out on the card removes them). Control then stays on the LAN: encrypted TCP 6444 for V3 modules, plain for V2 -- Power, Status, Hum -/+, Fan cycle, state always from the appliance reply (power, current/target humidity, fan, temperature, tank warning). Query-first sets preserve mode/screen/fan/target except the one thing tapped. Matter/HomeKit/Tuya humidifier hints remain view-only. If the Vita TLS stack cannot reach the SmartHome cloud, the card/status says so with the error code and boot.log has the stage.

**Update check + in-app install (v01.75 Midea 40002 single-session recovery: transparent fresh re-login + retry x3 when SmartHome replaces the session at device list/token fetch, honest stage-labeled message, masUrl query preserved; v01.74 Midea MSmartHome sign-in + local LAN humidifier/dehumidifier control in Google Home tab; v01.73 Google Home scroll fix: list-aware D-pad/left-stick navigation reaches every device incl. off-screen ones (geometric focus over visible buttons only stranded focus on the last visible card), touch swipe on the card list with tap deferred to release, right-stick paging, scrollbar + range count; v01.72 Google Home hard-crash fix: LAN-supplied names/models/status sanitized before PGF rendering, bounded socket drains, scan buffers off stack, stage logging; v01.71 smart humidifiers/dehumidifiers in Google Home tab: Midea LAN broadcast discovery FD/A1 + Matter/HomeKit/Tuya mDNS hints, sectioned cards, honest token/key view-only guidance, no fake controls; v01.70 Report an issue: Settings > Report an issue (GitHub) shows a QR code of a prefilled GitHub issue (version + device/power diagnostics auto-attached, problem devices first) - scan with a phone, type what happened, tap Submit on GitHub; no token is embedded in the app because a baked-in GitHub token could be extracted and abused, so the phone tap is the upload; Square saves the full untruncated report to ux0:data/couchcommander/report.txt, short issues URL shown as fallback; v01.69 Roku wake fix: Power toggle fallback from round 2 on confirmed Ready/dark (Android v7.8 parity, Vita never sent it), rediscovery never adopts the other Roku (same IP/MAC only, only when saved IP silent), MAC learned for the active wifi/ethernet interface, WoL unicast to TV IP, wake-failure diag persists with last HTTP; v01.68 TV pad polish: focus-stuck-on-Rew fix -- dominant-axis sticks (diagonal push no longer eaten at edge buttons), held D-pad repeat, VOL/CH rocker Left/Right fixed to matching half, pad navigation wraps at every row edge, pad opens focused on OK not Power, thicker glowing focus ring, respaced pad layout + shorter footer; v01.67 home freeze fix: Fire/Android power probe moved off UI thread to a worker (synchronous sig-only ADB probe froze home tens of seconds per 30s sweep with Lucas TV off), Google Home scan deferred until tab draws, net IP cached, bounded boot-log lock; v01.66 updater never closes to LiveArea: verified helper launch both directions -- main stays in-app, confirms helper/main process via sceAppMgrGetIdByName, retries launch 8x/~16s, exits only once the other side is running, retryable in-app error instead of LiveArea drop; includes v01.65 Google Home tab, marker removed; v01.64 update test, Settings-subtitle marker only, home badge plain Vita edition, clean v01.63->v01.64 make-sure test of the proven-pattern updater (hardware-confirmed v01.62->v01.63); v01.63 updater proven-pattern rewrite: DestroyOtherApp + sync PromotePkgWithRif + staged ux0:data/cc_pkg + URI relaunch, in-place fallback only, marker removed, install once via VitaShell then v01.64 clean test; v01.62 update test, Settings-subtitle marker only, home badge plain Vita edition, clean v01.61->v01.62 test of the updater redesign (bubble handoff, in-place first + non-fatal promote sync, verbose stage log); v01.61 updater redesign: LoadExec helper removed -- running app cannot write own dir 0x8001000d nor promote over running title 0x80101114, v01.59->v01.60 rename+promote failed after ~25s wait hang; now PSVitaAlive-exact bubble handoff (main-thread LaunchAppByUri 0xFFFFF + ExitProcess now), bubble in-place first + non-fatal promote sync, delete/rename escalations gone, verbose on-screen stage log held 3s/6s, wait capped 5+destroy+5s, marker removed; install v01.61 once via VitaShell, v01.61->next clean test; v01.60 update test, Settings-subtitle marker only, home badge plain Vita edition, clean v01.59->v01.60 test of the helper-promote fix; v01.59 helper promote fix: LoadExec helper occupied the CCMD00001 slot so promote/rename+promote failed 0x80101114 and in-place aborted overwriting the running updater.self; now in-place first skipping/staging updater.self.ccnew for boot swap, else helper bubble launched + main process exits and bubble waits for CCMD00001 to close (GetIdByName poll + DestroyAppByName) before promoting; install v01.59 once via VitaShell if updating to it fails, v01.59->next clean test; v01.58 download speed + resume: net pool 4MB, SO_RCVBUF 512KB pre-connect, 32KB TLS reads, 128KB buffered writes, Range-resume retries x5, marker removed; v01.57 update test, Settings-subtitle marker only, home badge plain Vita edition; v01.56 helper opens first try: helper SELF bundled as app0:updater.self and LoadExecd from app0 (ux0:app other-title LoadExec closed the app on hardware v01.54->55), pending-without-result auto-resume on reopen, marker removed; v01.55 update test; v01.54 handoff LoadExec: main LoadExecs helper eboot in-place, no SceShell game-switch dialog, helper in-place install fallback + LoadExec back, helper gd/parental-1/APP_VER-01.00 like PSVitaAlive; v01.53 update test, Settings-subtitle marker only, home badge plain Vita edition; v01.52 handoff main-thread: helper launch mirrors PSVitaAlive -- main thread LaunchAppByUri 0xFFFFF + ExitProcess, no settle delay, stale helper bubble deleted before fresh plain-PromotePkg install, marker removed; v01.51 update test marker; v01.50 settings crash fix: update-prompt Circle/Later no longer exits to LiveArea -- dismiss press is swallowed until all buttons/touch release, focus never restores onto Exit app, and Exit app itself is now two-step confirm so scrolling to the bottom of Settings + a stray Cross cannot quit; update-test marker removed; v01.49 update test marker; v01.48 handoff again + Roku state: helper CATEGORY=gdc non-game + URI launch/immediate exit, Roku PowerOn-only On with screensaver=On and Ready/DisplayOff/blank=Off, update-test marker removed; v01.47 update test marker; v01.46 handoff + Fire No-reply fix: settle + retry launch-by-name 0x70000 for just-promoted helper, no close dialog; v01.45 Vita edition branding; v01.44 search cancel + discovery false-positive fix; v01.43 updater cleanup: CC Updater bubble deleted on next normal launch (20s delay, never on post-update reopen boot); v01.42 power colors: fixed green On/red Off/amber No reply/grey Checking power button (was accent, blue when accent blue), white D-pad focus ring, silent sig-only ADB home probe (error only when opening Fire/Android pad); v01.41 reopen fix: no promoter/ScePaf cleanup thread on post-update boot, auto-check skipped on result-or-pending, helper bubble promoted over next install; v01.40 fully automatic handoff: launch-by-name 0x60000 + immediate exit, no Close prompt/LiveArea gate at either reopen, post-update boot skips that launch's auto-check; hardware v01.38->v01.39 helper install succeeded; v01.38 promoter fix 3; v01.36 helper-app self-update; extract fix v01.32)** — hardware v01.36 -> v01.37 still showed promote 0x80101114, so the helper now waits 5s for the main app to exit and escalates: PromotePkg (VitaShell op) -> PromotePkgWithRif -> DeletePkg old title + fresh promote -> rename old app dir to reversible backup + promote (restore on failure); patch/addcont dirs cleared, distinct helper stage labels in the result status, launch-by-name fallback. Install v01.38 once via VitaShell, then v01.39 test exercises in-app install. — GitHub fetch over mbedTLS capped at TLS 1.2 (3.6's default TLS 1.3/PSA path dies on Vita; that masked failure surfaced as Sony SSL 0x80431075), embedded roots (14, incl. Sectigo E46/USERTrust ECC for GitHub ECDSA chain), sceHttp fallback, latest+previous notes, 40s auto-check, Download > Install now: the promoter refuses install over the running title (0x80101114 on hardware v01.34->v01.35, same limit as VitaShell installing itself), so a bundled helper bubble CCMDUPD01 (CC Updater, updater.vpk inside the VPK) is extracted to ux0:ptmp/helper, promoted with generated head.bin, launched, and Couch Commander exits; the helper promotes update.vpk over CCMD00001, relaunches the app, and the next boot shows the result and the helper bubble is deleted on the following normal launch (PSVitaAlive/NFSU2 exit-install-reopen pattern; log ux0:data/couchcommander/updater.log). UNSAFE self (v01.32 sandboxed extract ENOENT 0x80010002), VitaShell fallback kept. DNS (v01.28, after hardware 'DNS lookup (mbed -13)'): waits for NetCtl CONNECTED, system resolver created with allocate/free callbacks (was NULL param), manual A queries on a bound ephemeral UDP socket to the Vita's configured primary/secondary DNS then gateway then 1.1.1.1/8.8.8.8/9.9.9.9 (id/rcode validated, retries), then hardcoded GitHub fallback IPs for api.github.com/github.com/codeload.github.com/*.githubusercontent.com appended as extra TCP/TLS candidates — SNI, Host and cert hostname always stay the real hostname. Failing stage in UI now includes detail (host, resolver/manual-DNS errno/rcode, candidate IP).

**IR <-> network fallback (v01.25)** — Android v7.14 falls back
across transports both ways on linked TVs. The Vita has no IR
blaster, so there is no IR path to fall back to or from here:
commands are network-only, and a network failure is reported in
the status line / Power diagnostics instead of blasting IR.

**Roku wake keeps your input (v01.24)** — wake is Home + PowerOn
only, never a launch/input switch, matching Android v7.13 (which
removed `launch/tvinput.hdmi1`; Vita never sent it, and its redundant
second Home is dropped). Confirmation is the power probe:
`power-mode=PowerOn` plus `active-app` reporting a real app.

**Roku power OFF fixed (v01.23)** — power-on worked in v01.22 but
turning a Roku off was one fire-and-forget `PowerOff` with no
retry. Off now mirrors the aggressive wake: a fresh probe first
(device-info `power-mode` + `active-app`, so an already-dark TV
is left alone), then ECP `PowerOff`, a verify probe for the
power-mode/active-app change, a `PowerOff` retry if still on,
and finally the ECP `Power` toggle as a fallback — only against
a fresh still-On verdict, never blind (a blind toggle could turn
a TV that did go off back on; silence after PowerOff is reported
as likely-off instead). Every stage (`stage 0` fresh probe,
`stage 1/2` PowerOff, `stage 3` toggle, verify verdicts, final
confirmed/failed) lands in Settings → Power diagnostics and
`boot.log` (`power-stage ...` lines). Other TVs' off path unchanged.

**Discovery shows real device names (v01.22)** — searching Roku lists
Roku only (no Chromecasts mixed in), and every result shows the name
the device itself reports, like Android: Roku user/friendly name +
vendor/model from device-info, Chromecast/Google TV mDNS instance +
TXT friendly name/model, Android TV mDNS name, Samsung name/model,
LG/Fire SSDP description friendlyName, Hue bridge name, Nanoleaf mDNS
name, Govee cloud deviceName (when an API key is saved), LIFX label,
Yeelight name. Rows read "Name - detail (IP)" and adding keeps the
real name.

**Smart TVs** (Android-style pad: Power/Input/Mute/Home row, VOL+CH
rockers, circular D-pad/OK, Back/Menu/Info/Guide, Search/Type,
playback row, Numbers toggle for the number pad / streaming-chip
grid, Wake-on-LAN power-on)
- **Roku** (ECP :8060) — keys, streaming launch, title search, text entry,
  MAC auto-learned for WoL
- **LG webOS** (SSAP + pointer socket, ws :3000) — pairing prompt on TV,
  client-key saved; volume/channel/playback via SSAP, navigation via
  pointer socket, streaming launch, text entry. Power-on is WoL only
  (LG has no network power-on command — same as Android).
- **Samsung** (ws :8001) — keys + streaming launch, token saved.
  Newer models that require wss :8002 TLS pairing are not yet supported.
- **Fire TV / Android TV / Google TV** (ADB :5555, v01.13) — full pad
  via `input keyevent`, streaming launch (`monkey` leanback), title
  search (global WEB_SEARCH), type-on-TV (`input text`). Enable **ADB
  debugging** on the TV first (Fire TV: Settings → My Fire TV →
  Developer options → ADB debugging ON; Android/Google TV: Developer
  options → USB/ADB debugging ON), then when the TV shows
  "Allow USB debugging?", tick **Always allow from this computer** and
  tap **Allow** — once. The app keeps one persistent RSA-2048 identity
  (`ux0:data/couchcommander/adb_keypair.bin`, never in config/logs),
  signs AUTH signature-first, and shows the key's MD5 fingerprint in
  Settings so you can compare it with the TV prompt. Discovery: mDNS
  `_amzn-wplay` / `_androidtvremote2` / `_googlecast`, SSDP
  amazon/insignia/android, then a /24 scan for open :5555. Power:
  SLEEP/WAKEUP keyevents + WoL if a MAC is set; deep sleep kills ADB,
  so wake can still need WoL or the TV remote once. Re-pair / test any
  time via Edit → Pair / re-pair.

**Smart lights** (power, focusable/touch-drag brightness slider with
live % + throttled sends, color swatches, hue rotate, themes)
- **Govee** LAN (UDP :4003, LAN Control must be on in Govee Home) +
  RGBIC segment themes via razer frames; **cloud API key in Settings**
  (system-IME entry, masked display, Test key) for dynamic + DIY
  scenes (Cloud scenes button) and cloud fallback when LAN is
  unreachable — same `openapi.api.govee.com` API as Android.
  **All 14 Android animated themes** (Christmas, Halloween, July 4th,
  Valentine, Rainbow Flow, Ocean Waves, Sunset Glow, Aurora, Party,
  Game Room, Fireplace, Movie Night, Candy, Ice) with the Android
  2-column selector, live palette previews, Slow/Normal/Fast speed;
  segment animation on Govee RGBIC (H619A = 20 segments), color
  cycling on other lights. Cross plays a theme; Circle just goes
  back and it **keeps playing** while you navigate (global pump);
  Triangle / Stop button freezes the colors, power/manual ends it.
- **WiZ** (UDP :38899), **Yeelight** (TCP :55443, LAN Control on),
  **LIFX** (binary UDP :56700)
- **Philips Hue** (bridge REST; press link button → Pair) and
  **Nanoleaf** (HTTP :16021; hold power 5–7s → Pair)

**App**: Wi-Fi discovery per platform + manual IP add, rooms with
L/R tab switching, rename/room/MAC/token editing, OLED/LCD/Light
themes, 7 accent colors (green default), config persists on ux0.
GitHub update check (v01.18, two-release notes panel v01.19, see
below): Settings → **Check for updates** / **Auto-check for
updates** — the panel shows the latest release's notes with the
previous release's underneath, scrollable.
System keyboard (v01.06): rename/room/MAC/token/extra, manual IP/name,
TV search and type-on-TV all open the Vita system IME dialog
(sceImeDialog, SCE_SYSMODULE_IME; extended-number layout for IPs,
basic-Latin + no autocap/assist for MAC/token; Search/Send enter
labels). The underlying screen keeps rendering behind the dialog
(vita2d_common_dialog_update per frame); in-app keyboard remains only
as a fallback if IME init fails. IME checkpoints in boot.log.
Rename/keyboard fix (v01.05): 4 MB vita2d temp pool
(`vita2d_init_advanced`) + fewer vertices per button — the 44-key
keyboard overflowed the default pool and crashed on rename; config
parser now preserves empty fields; kb_open/kb_done boot.log checkpoints.
Animations (v01.03): push/fade screen transitions, staggered home-card
cascade, room-chip slide, button press dips, focus/power glow, and a
discovery spinner with pulse rings — all time-based and vsync-paced.
Settings → Animations Off is the reduced-motion mode (persisted).
Discovery (v01.02) ports the Android probes/timeouts: SSDP + mDNS for
TVs (4s, then a /24 port-scan fallback if UDP finds nothing), Govee/
WiZ/LIFX/Yeelight broadcasts resent inside a 3.5s window. Sockets are
nonblocking with sceNetEpollWait; results appear live, Circle cancels,
and every send/reply is logged to ux0:data/couchcommander/boot.log.

**Not yet (honest list)**
- Samsung wss:8002 TLS pairing, Hue rooms/zones
  (single light id per device; edit id in Edit screen), widgets (n/a),
  IR anything (no blaster hardware).

## Controls

| Input | Home | TV pad | Light |
|---|---|---|---|
| D-pad / left stick | navigate / scroll | navigate buttons | navigate |
| Cross | open | press button | select |
| Circle | — | back | back (theme keeps playing) |
| Square | add device | search title | — |
| Triangle | edit (stop theme if focused light is playing) | type text | stop theme (freeze), else edit |
| L / R | switch room | volume −/+ | brightness −/+ |
| Right stick | — | volume / channel | brightness / hue |
| Start | settings | — | — |
| Touch | tap card / power | tap buttons/chips | tap + drag slider |

Hints are shown at the bottom of every screen.

## Build from source

Needs [VitaSDK](https://github.com/vitasdk/vdpm) + vita2d:

```sh
git clone https://github.com/vitasdk/vdpm
cd vdpm && ./bootstrap-vitasdk.sh --install-dir "$HOME/workspace/vitasdk"
export VITASDK="$HOME/workspace/vitasdk" PATH="$VITASDK/bin:$PATH"
vdpm install libvita2d mbedtls
cd couch-commander-vita && ./build.sh   # -> ~/workspace/your_files/CouchCommander-Vita.vpk
```

Source is a single `src/main.c` (vita2d UI, sceNet sockets, hand-rolled
HTTP/WebSocket/ADB clients, mbedtls RSA for ADB AUTH, protocol logic
ported from the Android app's SmartTvProtocol / StreamingProtocol /
GoveeProtocol / SmartLightProtocol).

## First-test checklist (needs real hardware)

- [ ] VPK installs + LiveArea icon/bg/startup look right (1000 + 2000)
- [ ] Roku discovery + pad + Netflix launch + title search
- [ ] LG pairing prompt → client-key saved → pointer navigation works
- [ ] Samsung ws:8001 connect + keys (note model/year if it refuses)
- [ ] Fire TV (Insignia): Add device → Fire TV → Discover (mDNS/subnet
      5555) or manual IP → Allow prompt appears ONCE with Always allow
      ticked → pad keys, Netflix launch, search, type; leave pad,
      reopen — NO second prompt (boot.log: path=signature);
      Settings ADB fingerprint matches the TV prompt MD5
- [ ] Android/Google TV same flow if available; power SLEEP/WAKEUP;
      deep-sleep wake failure message + WoL fallback
- [ ] Govee H619A discovery, power/brightness slider (focus + drag),
      Christmas/Halloween themes, speed, Circle back keeps playing, Triangle freeze-stop
- [ ] Settings: enter Govee API key (masked), Test key, Cloud scenes
      list + apply a dynamic and a DIY scene (boot.log on failure)
- [ ] WiZ / Hue pair / Yeelight / Nanoleaf pair / LIFX as available
- [ ] WoL power-on (TV network standby enabled; wired wakes best)
- [ ] OLED vs LCD theme, stick repeat rates, touch targets
- [ ] Rename device (Edit → Name → keyboard → Done) survives, name persists after relaunch

## Fire TV / Android TV ADB — do not repeat the Insignia auth saga

Implemented in v01.13, ported faithfully from the Android
implementation (`CcEngine.adbShell*` + `StreamingProtocol.adb*`).
Every rule below was learned the hard way on Lucas's Insignia Fire
TV, where the TV showed "Allow USB debugging?" on **every** launch
despite "always allow". They are the spec the Vita code follows:

### Identity / key storage (implemented v01.13)
- One persistent RSA-2048 identity for the app, generated **once** on
  first Fire/Android use, never per connection/device/launch. A changing
  key = a new prompt every time.
- Path (defines in `src/main.c`):
  `ux0:data/couchcommander/adb_keypair.bin` (private+public, single file
  so the pair can never be half-written/mismatched) — write to a temp
  file then rename over it, and flush/close before first use (Android
  lesson: `commit()`, not `apply()`; identity must survive an immediate
  kill). Never store priv/pub in two separately-written files.
- On load, self-check the pair with the real AUTH signing construction
  (sign a random 20-byte probe, verify with public exponent); regenerate
  only if unreadable/mismatched, and log that loudly to boot.log.
- Show the MD5 fingerprint in Settings: MD5 of the decoded 524-byte
  `android_pubkey` binary struct (not the base64/name), uppercase
  colon-separated hex — exactly as the TV prompt shows it. Same MD5
  every launch + repeat prompt = signature/trust problem; changing MD5 =
  identity is being regenerated. Don't generate a key just because
  Settings opened.
- Vita has no AndroidKeyStore; the file lives in the app's ux0 data dir
  like config.txt. It is a LAN remote-control identity, not a password —
  but still never put it in config.txt, backups, or logs.

### AUTH handshake (exact order matters)
1. TCP to TV :5555 (ADB debugging must be enabled on the TV; Fire TV:
   Settings → My Fire TV → Developer options → ADB debugging ON).
2. Send `CNXN` version `0x01000000`, maxdata 256K, payload
   `host::couchcommander\0`. 24-byte LE header: command, arg0, arg1,
   payload length, payload byte-sum checksum, `command ^ 0xFFFFFFFF`.
3. On `AUTH` arg0=1 (20-byte token): reply **signature first**
   (`AUTH` arg0=2). Send the public key **only** if adbd answers with a
   second AUTH token (signature not recognized) — never on a timer. A
   premature public key is what triggers the Allow prompt.
4. Public key (`AUTH` arg0=3): base64 of the 524-byte android_pubkey
   struct (words=64, Montgomery n0inv, modulus LE, R² mod n LE,
   exponent) + ` couchcommander@vita\0`. Then the TV shows the Allow
   prompt: user must tick **"Always allow from this computer"** and
   Allow. Socket timeout during handshake must be human-scale (Android
   uses 60s), then drop to ~20s after CNXN.
5. After the prompt, adbd may re-challenge with a fresh token — sign it
   again. Cap AUTH rounds (Android: 4) and then tell the user to revoke
   USB debugging authorizations on the TV and retry, instead of looping.
6. `CNXN` back from TV = authenticated. Log which path got there
   (no auth / signature, no prompt / public key after prompt) to
   boot.log, Android-style step log, so a repeat prompt is diagnosable.

### Signing — the two bugs that caused the saga
- The 20-byte token is **not data to be hashed**. adbd verifies with
  `RSA_verify(NID_sha1, token, 20, sig)`: the token *is* the SHA-1
  digest inside the PKCS#1 v1.5 DigestInfo. Hashing it again
  (Java `SHA1withRSA` style) produces a signature adbd can never verify
  against a trusted key → fallback to public key → prompt every launch.
  Correct: `EM = 00 01 FF..FF 00 || DigestInfo(SHA-1) || token`, then
  raw RSA private exponentiation (mbedtls: `mbedtls_rsa_private` on the
  pre-built EM, no hash step).
- DigestInfo prefix must end **`04 14`** (OCTET STRING length 20):
  `30 21 30 09 06 05 2B 0E 03 02 1A 05 00 04 14`. The Android bug was
  `04 10`; adbd's strict RSA_verify rejected every signature, and the
  app's own verify used the same wrong prefix so unit tests passed
  while real hardware failed. **Tests must assert the exact prefix
  bytes independently** — never verify with the same constant you sign
  with and call it proof.

### Session / keep-alive / reconnect
- Keep **one authenticated connection per TV** and reuse it for repeated
  keys/launches instead of re-running AUTH each time. On any failure of
  a reused connection: close, reconnect fresh **once**, then surface the
  error. Serialize access (one shell command at a time; Android uses a
  synchronized client) so parallel launches can't race two identities
  or interleave packets.
- Shell channel: `OPEN` local-id, `shell:<cmd>\0`; ack each `WRTE` with
  `OKAY` (local-id, remote-id); done on `CLSE`. Commands port from
  Android: `input keyevent <code>`, text via `input text` (spaces→`%s`,
  strip shell metachars), launch via
  `monkey -p <pkg> -c android.intent.category.LEANBACK_LAUNCHER 1`,
  search via `am start -a android.intent.action.VIEW -d '<url>' -p <pkg>`.
- Power: `SLEEP`/`WAKEUP` keyevents. Deep sleep kills ADB — if wake
  fails, say so plainly ("TV didn't wake — deep sleep kills ADB") and
  fall back to Wake-on-LAN if a MAC is known; don't retry forever.

### Insignia / Fire TV quirks to expect
- The Allow prompt is the TV trusting the **key fingerprint**, not the
  app name/IP. Same key + correct signature = silent reconnect forever;
  anything else re-prompts. If it re-prompts with the same MD5, suspect
  signature construction first, key storage second, TV trust store last
  (revoke authorizations on TV, re-allow once).
- Fire TVs may need ADB debugging re-enabled after updates/factory
  reset, and the prompt only appears while the TV is awake on the home
  screen — a sleeping TV just times out, which looks like a network bug.
- Discovery: port 5555 probe + SSDP/mDNS like Android; brand/model
  containing amazon/insignia/fire ⇒ Fire TV platform.

## v01.09 light-control regression fix
- Persistent reusable UDP socket + 1MB net pool (socket-per-send churn exhausted the 256K pool; themes reported "light unreachable", manual control died).
- Govee razer/DreamView mode exited on theme stop and before every manual power/brightness/color (light ignores manual commands in razer mode).
- Manual brightness stops a playing theme; theme start retries first frame 3x and reports stage/err; pump tolerates transient failures.

## v01.10 EHOSTDOWN / stale-IP fix
- Stage 4 = UDP send; err 0x40 = 64 = SCE_NET_EHOSTDOWN (not EMSGSIZE=40).
  Razer frame is 67-byte pkt / 92-char b64 / ~133-byte JSON, identical to Android.
- On EHOSTDOWN/EHOSTUNREACH/ENETUNREACH, manual + theme start auto-rediscover
  the Govee light (scan, match device id/sku), update stored IP, retry;
  then subnet-broadcast fallback; themes then fall back to cloud API
  (previously themes never tried cloud when an IP was stored).
- Manual cloud fallback now account-matches first; cloud control checks the
  response "code" field (HTTP 200 + code!=200 no longer counts as success).
- UDP socket SO_SNDBUF 64K; send failures log payload length.


## v01.11 Circle-stop freeze fix

Stopping a theme (Circle or Stop) used to send Govee razer-disable,
which exits DreamView mode and reverts the strip to its pre-theme
static color. Now the last sent segment frame is re-sent twice and
the light is left holding it (same as Android's Stop, which just
stops sending frames); status reads "colors frozen, Circle again =
back". Manual power/color/brightness still send razer-disable
immediately before their own command, so control is unaffected.
Cloud segmented and single-color lights already persist last state.

## v01.12 Triangle-stop / Circle-back themes UX

Cross selects/plays a theme; Circle simply goes back and the theme
keeps playing — the animation pump runs every main-loop frame on any
screen (home, TV pad, settings, edit) and inside the blocking
discovery/rediscover/subnet-scan loops. Triangle stops it and freezes
the colors (Themes screen, light screen, or home with the playing
light focused; otherwise Triangle keeps its edit/type role). Stop
button, power toggle, manual color/brightness/hue, cloud scene, or
deleting the device also end it. Home card for the playing light
shows "theme playing"; footers/hints updated everywhere.

## v01.13 Fire TV / Android TV ADB

Add device now offers **Fire TV** and **Android TV** (11 platforms).
ADB client in `src/main.c` (mbedtls via vdpm: `vdpm install mbedtls`,
linked mbedtls/mbedx509/mbedcrypto; build.sh installs it if missing):

- Persistent RSA-2048 identity at
  `ux0:data/couchcommander/adb_keypair.bin` (magic + DER, single file,
  temp-write + rename, closed before first use; kernel RNG
  `sceKernelGetRandomNumber` feeds keygen/signing). Generated once on
  first Fire/Android use (or explicit Settings tap — opening Settings
  never generates). Load self-check signs a random token and verifies
  adbd-style with the DigestInfo prefix asserted independently
  (`04 14`); corrupt/mismatched key regenerates loudly in boot.log.
  Settings shows the MD5 fingerprint of the 524-byte android_pubkey
  struct, exactly as the TV Allow prompt displays it.
- Handshake: CNXN `0x01000000`/256K/`host::couchcommander`, signature
  FIRST on AUTH token, public key (`couchcommander@vita`) only on a
  second token, post-prompt re-sign, AUTH rounds capped at 4 with
  revoke-authorizations advice, 60s deadline with on-screen
  "tick Always allow, then Allow" wait + Circle cancel. boot.log
  records stage/round/path (no-auth / signature / public-key+prompt);
  the private key is never logged.
- Session: one authenticated connection per TV, reused across keys;
  shell channels OPEN/WRTE→OKAY/CLSE, output collected; reused-
  connection failure closes and reconnects fresh once, then errors.
  Keys = Android keycode map, launch = `monkey -p <pkg> -c
  android.intent.category.LEANBACK_LAUNCHER 1` (not-installed
  detected from output), search = WEB_SEARCH intent, typing =
  sanitized `input text` (spaces `%s`), power = SLEEP/WAKEUP +
  WoL fallback with plain deep-sleep message.
- Discovery: SSDP amazon/insignia/fire + android/google
  classification, mDNS `_amzn-wplay`/`_androidtvremote2`/
  `_googlecast` (specific beats generic "(ADB)"), /24 subnet scan
  for open :5555 when the wanted platform wasn't found by UDP
  (no AUTH probe during scan, so no surprise Allow prompt).
  Adding a Fire/Android device (discovered or manual) or opening
  its pad connects immediately so pairing happens up front;
  Edit → Pair / re-pair re-runs it with instructions.
- Host-verified: EM construction + sign/verify, 524-byte pubkey
  struct (n0inv/r2), fingerprint, packet header — independent
  Python/openssl check. NOT yet hardware-verified: first real test
  is Justin's Insignia (checklist above). If the prompt repeats,
  boot.log path/fingerprint distinguishes signature vs identity
  regeneration vs TV trust store.

## v01.14 Fire TV latency + L/R mapping

- ADB keys now use one persistent interactive shell channel:
  queued, batched once per frame into a single
  `input keyevent c1 c2 ...` line, fire-and-forget (no waiting
  for command exit), TCP_NODELAY, nonblocking ack/output drain,
  sampled timing in boot.log (`adb keys batch=... flush=...`).
  Launch/search/type still use one-shot shell with output.
- Settings -> **L/R buttons**: Volume/Brightness (context,
  default; on Home acts on focused device), Rooms,
  Brightness/Volume, Off. Persisted in config.txt. The Vita's
  hardware volume +/- buttons are system-only (no SCE_CTRL
  code), so L/R shoulders are the mappable pair.

## v01.15 real power state on Home

Home power buttons now show fetched state, not the saved guess:
grey = checking/unknown, green/accent = on, red = off, with
"checking.../on/off" in the card meta. Probes run async
(nonblocking, one device at a time) on launch, every time Home
shows, every 30s on Home, and on Select. Roku device-info
power-mode, Samsung PowerState, Govee devStatus, WiZ getPilot,
LIFX GetPower, Yeelight get_prop, Hue/Nanoleaf state; LG only
over an open registered session and Fire/Android only over an
already-authenticated ADB link (status checks never trigger
pairing/Allow prompts; otherwise they stay grey/unknown).

## v01.16 ADB CNXN handshake fix

"ADB handshake failed sending CNXN" after v01.13/14 worked:
`tcp_connect_once` could return a socket that had never actually
connected (deadline passed, no error, no writable event -> fall
through), so the first CNXN send failed; stale half-open ADB
sockets were also reused unchecked, and the v01.15 power probe
could run a one-shot `dumpsys` over the live persistent shell
and trigger a close+reconnect. Fixes: connect only succeeds on
EPOLLOUT + SO_ERROR==0 (otherwise stage/errno failure, socket
closed); `send_all` captures errno and retries EAGAIN; reused
ADB sockets are health-checked (SO_ERROR/epoll HUP) and the
pump closes on hard recv errors; the whole ADB handshake
retries up to 3 attempts with backoff (signature-first, so no
repeat Allow prompt; cancel/auth-loop/timeout are final);
CNXN toast/log now carry stage + errno + attempt; the power
probe never runs over a live shell/queued keys and never
triggers a reconnect.


## v01.17 Home power button D-pad focus

Home power buttons are now explicitly D-pad selectable: Right from
a device card moves focus onto its power button (pulsing accent
ring), Cross toggles power, Left returns to the card, Up/Down
moves between power buttons (or cards, staying in column).
Touch power toggle unchanged. Triangle Edit / theme-stop and L/R
actions also work while a power button is focused. TV pad Power
was already focusable (initial focus, accent outline).

## v01.18 GitHub-release update checking (+ v01.19 two-release notes)

Settings gains **Check for updates** (shows current version +
last-checked time) and **Auto-check for updates** (toggle,
persisted in config.txt as extra fields on the `settings` line —
older configs default to on/never-checked, older builds ignore
the extra fields; default **on**).

- Auto-check runs **once per launch, ~40s in**, on a worker
  thread (`sceKernelCreateThread`) over the same sceHttp/SceHttps
  stack as Govee cloud — UI, theme pump, power probe and ADB
  never block on it. The main loop polls a result flag and shows
  the toast/dialog when the worker finishes.
- It GETs (v01.19: latest **two** releases in one request)
  `https://api.github.com/repos/flloyd401-jpg/couch-commander-vita/releases?per_page=2`
  with a `CouchCommander-Vita/01.19` User-Agent (repo slug is the
  single `CC_GITHUB_REPO` define in `src/main.c`). The latest
  release's `tag_name` is compared numerically per dotted
  component, leading `v` stripped: `v01.20` and `v1.20` are both
  newer than 01.19; `v1.9` is not. Each release object is parsed
  in isolation (brace-depth scan respecting JSON strings), so
  braces/quotes inside a release body can't fake a boundary, and
  only the latest release's `.vpk` asset / page URL are used for
  Download / View URL — the previous release is notes-only.
- Newer release → panel: "Update available: vX", **What's new in
  vX (latest)** with the full release body, then **Previous
  release: vY** with its notes underneath, in one scrollable
  view (markdown flattened for the Vita font; D-pad/stick
  Up/Down scrolls a line, L/R pages, touch-drag on the notes
  scrolls, scrollbar shows position). **Download VPK** /
  **View URL** / **Later** below (Left/Right chooses, Cross or
  tap activates, Circle = Later). Download follows redirects
  (GitHub 302s to signed storage) to
  `ux0:data/couchcommander/update.vpk` with a progress bar/%
  (Later hides the panel; the download keeps running). The file
  is size- and zip-magic-checked before it is offered.
- **Install is one manual step**: open **VitaShell**, browse to
  `ux0:data/couchcommander/update.vpk`, press Cross to install,
  relaunch. Devices/settings survive (they live in
  `ux0:data/couchcommander`). There is no self-install: a .vpk
  is a zip of an app folder, not a signed .pkg, and
  `scePromoterUtilityPromoteImport` only promotes an
  already-extracted app directory — replacing the running app
  in place has no safe, documented API and risks a corrupt
  install, so the app downloads and VitaShell installs.
- No update: auto-check is **quiet** (no panel, no toast);
  a manual check opens the same notes panel as "You're up to
  date: v01.19" — latest release notes + previous release notes
  underneath, scrollable the same way, with **View URL** /
  **Close**. If only one release exists the panel says
  "Previous release: none yet". Offline/error/404: auto-check
  is silent,
  manual check toasts the HTTP status or sceHttp error code.
  **Until the GitHub repo and its first published release exist,
  the API returns 404** — that is expected, not a bug. Every
  check/download is logged to `ux0:data/couchcommander/boot.log`
  (asset name/size only, never the signed download URL or any
  key/token).
- Honest limit: TLS to GitHub from the Vita's old sceHttps stack
  is **untested on hardware** (same stack Govee cloud uses; if
  the handshake/cert check fails, boot.log carries the
  sceHttp/sceHttps error and everything else keeps working).

## v01.20 Android power parity

Power state is network-only truth, fetched immediately on open
(all devices in parallel, one nonblocking probe slot each):
Checking (grey) -> On (green) / Off (red) from the device's
actual reply, or No reply (amber) after retries. Fire/Android
state uses a signature-only ADB connect that aborts before the
public key, so an Allow prompt can never appear from a probe.
Wake is aggressive: Roku SSDP rediscovery (refreshes IP/MAC),
repeated Wake-on-LAN (ports 9+7, limited + subnet broadcast),
Roku PowerOn+Home / Fire ADB WAKEUP, then a 15s probe loop
re-sending every 3s until the TV answers On. Every stage is
logged to boot.log and shown in Settings > Power diagnostics
(per-device state, IP, MAC, last probe/wake result; Select
refreshes). Card subtitles no longer show IPs.
