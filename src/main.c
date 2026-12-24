#define _GNU_SOURCE
/*
 * Couch Commander for PS Vita — v01.65
 * Network universal remote: Smart TVs + smart lights over Wi-Fi.
 * (Vita has no IR blaster; this is the no-blaster half of the Android app,
 *  reusing its design, icon, colors, device model and protocol logic.)
 *
 * Platforms: Roku ECP, LG webOS SSAP/pointer, Samsung Tizen ws:8001,
 * Fire TV / Android TV / Google TV via ADB :5555 (persistent RSA
 * Google Home tab (v01.65): Cast discovery/control + Matter view,
 * local only, no sign-in (Vita has no Play services).
 * v01.71: smart humidifiers/dehumidifiers in that tab -- Midea LAN
 * broadcast discovery (UDP 6445/20086, types FD/A1) + Matter/
 * HomeKit/Tuya mDNS hints; view-only (Midea V3 needs token/key).
 * v01.72: Google Home hard-crash fix (hardware: opening the tab
 * turned the Vita off). LAN-supplied strings are sanitized to
 * printable ASCII before PGF text rendering, socket drains are
 * bounded per frame, and big scan buffers moved off the stack.
 * v01.73: Google Home scroll fix (hardware: could not scroll to
 * the bottom of the tab). Focus navigation is list-aware instead
 * of geometric over visible buttons only, plus touch swipe,
 * right-stick paging and a scrollbar.
 * v01.74: Midea MSmartHome/SmartHome sign-in in the Google Home
 * tab (IME email/password, password never stored/logged) fetches
 * the per-device token/key from the SmartHome cloud, then local
 * LAN control (encrypted TCP 6444 for V3, plain V2) of FD
 * humidifiers / A1 dehumidifiers: power, status, humidity, fan.
 * Token/key + email persist in config.txt; state is only ever
 * what the appliance itself replies.
 * v01.75: Midea 40002 "user token not exist" recovery. SmartHome
 * is single-session: our login kicks the phone app, and if it
 * re-logins before device list / getToken, our accessToken dies
 * (Android v7.50 hardware, Dec 24, 2026; credentials were fine).
 * Post-login 40002 now re-logins fresh (new loginId + login,
 * password only in the caller's wiped-after buffer) and retries,
 * 3 total attempts, short backoff; list + getToken run
 * immediately after login with nothing in between. Final 40002
 * message is honest + stage-labeled (session replaced, one
 * sign-in at a time, leave SmartHome app closed/alone), never
 * email/password blame. masUrl query params are preserved with
 * alias set/replaced as the last param (v01.74 stripped them).
 * identity, signature-first AUTH -- see README Insignia lessons),
 * Govee LAN + cloud (API key in Settings: dynamic/DIY scenes,
 * segmented color), WiZ, Philips Hue, Yeelight, Nanoleaf, LIFX.
 * All 14 Android animated themes (Christmas/Halloween/...) run as
 * segment frames on Govee RGBIC, color cycling on other lights.
 * Not yet: Samsung wss:8002 TLS pairing (plain ws:8001 attempted).
 *
 * Controls: D-pad / left stick navigate, Cross select/play, Circle
 * back (a playing theme keeps playing), Triangle edit -- or stop
 * (freeze) a playing theme on the Themes/light/home screens,
 * Square add/search, L/R volume or room tab,
 * right stick volume/channel (TV) or brightness/hue (lights), touch.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <math.h>
#include <time.h>
#include <stdarg.h>

#include <psp2/ctrl.h>
#include <psp2/touch.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/sysmodule.h>
#include <psp2/ime_dialog.h>
#include <psp2/net/http.h>
#include <psp2/libssl.h>
#include <psp2/kernel/rng.h>
#include <vita2d.h>
#include <mbedtls/rsa.h>
#include <mbedtls/pk.h>
#include <mbedtls/bignum.h>
#include <mbedtls/md.h>
#include <mbedtls/ssl.h>
#include <mbedtls/sha1.h>
#include <mbedtls/aes.h> /* v01.71 Midea discovery reply decrypt */
#include <mbedtls/net_sockets.h>
#include <psp2/io/dirent.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <psp2/promoterutil.h>
#include <psp2/appmgr.h>
#include <zlib.h>
#include "ca_roots.h"
#include "qr.h" /* v01.70 report-an-issue QR (ECC M, byte mode) */

#define SCR_W 960
#define SCR_H 544
#define MAX_DEVICES 64
#define MAX_FOUND 32
#define DATA_DIR "ux0:data/couchcommander"
#define CONFIG_PATH DATA_DIR "/config.txt"
#define BOOT_LOG_PATH DATA_DIR "/boot.log"
/* App version: keep in sync with VITA_VERSION in CMakeLists.txt
 * (param.sfo APP_VER, "01.19" form). Numeric components are what
 * the update checker compares against the GitHub release tag, so
 * v01.20 / v1.20 / v02.00 all read as newer than 01.19. */
#define CC_VERSION_STR "01.75"
#define CC_VERSION_MAJOR 1
#define CC_VERSION_MINOR 75
#define CC_USER_AGENT "CouchCommander-Vita/" CC_VERSION_STR
/* GitHub repo the update checker polls (releases?per_page=2, so
 * the panel can show the latest AND previous release notes).
 * Change
 * this one define if the repo moves/renames. Until the repo and a
 * published release exist, the API answers 404: auto-check stays
 * silent, a manual check toasts the HTTP code. */
#define CC_GITHUB_REPO "flloyd401-jpg/couch-commander-vita"
#define UPDATE_VPK_PATH DATA_DIR "/update.vpk"
#define UPDATE_PART_PATH DATA_DIR "/update.vpk.part"
#define UPDATE_AUTO_DELAY_MS 40000 /* auto-check ~40s after launch */
/* Fire/Android TV ADB identity (see README "Fire TV / Android TV
 * ADB" for the full Insignia lessons): ONE persistent RSA-2048 pair,
 * generated once, stored as a single file (temp-write + rename,
 * flushed before first use) so priv/pub can never mismatch or
 * regenerate per launch -- a changing key is what made the Insignia
 * re-prompt "Allow USB debugging?" forever. AUTH token is signed as
 * the SHA-1 digest itself (DigestInfo prefix ends 04 14, NOT 04 10);
 * signature first, public key only on a second AUTH token; 60s
 * handshake timeout for the human Allow prompt; one authenticated
 * connection per TV, reconnect fresh once on failure; MD5
 * fingerprint of the 524-byte android_pubkey struct in Settings. */
#define ADB_KEYPAIR_PATH DATA_DIR "/adb_keypair.bin"
#define ADB_KEYPAIR_TMP_PATH DATA_DIR "/adb_keypair.tmp"

/* Tiny spinlock: the update-check worker thread logs and inits the
 * shared HTTPS stack while the main thread may do the same. Held
 * only for short, non-nested critical sections. */
static volatile int g_spin = 0;
static void spin_lock(volatile int *l) {
    while (__sync_lock_test_and_set(l, 1)) sceKernelDelayThread(200);
}
static void spin_unlock(volatile int *l) { __sync_lock_release(l); }

/* Crash-safe boot log: open/write/close per checkpoint so the last line
 * survives a C2-12828-1. First call truncates. Thread-safe (the
 * update worker logs too); never log secrets here. */
static int g_boot_log_started = 0;
static void boot_log(const char *fmt, ...) {
    /* Bounded: a worker dying while holding the log lock must
       never freeze the UI (v01.67 home-freeze hardening). */
    int spins = 0;
    while (__sync_lock_test_and_set(&g_spin, 1)) {
        if (++spins > 5000) return; /* ~1s: drop this line */
        sceKernelDelayThread(200);
    }
    sceIoMkdir("ux0:data", 0777);
    sceIoMkdir(DATA_DIR, 0777);
    int flags = SCE_O_WRONLY | SCE_O_CREAT |
                (g_boot_log_started ? SCE_O_APPEND : SCE_O_TRUNC);
    SceUID fd = sceIoOpen(BOOT_LOG_PATH, flags, 0666);
    g_boot_log_started = 1;
    if (fd < 0) { spin_unlock(&g_spin); return; }
    char buf[256];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n > (int)sizeof(buf) - 2) n = sizeof(buf) - 2;
    buf[n++] = '\n'; buf[n] = 0;
    sceIoWrite(fd, buf, n);
    sceIoClose(fd);
    spin_unlock(&g_spin);
}

/* ---------------- device model (mirrors Android) ---------------- */
enum Kind { KIND_TV = 0, KIND_LIGHT = 1 };
enum Platform {
    PL_ROKU, PL_LG, PL_SAMSUNG, PL_FIRE, PL_ANDROID,
    PL_GOVEE, PL_WIZ, PL_HUE, PL_YEELIGHT, PL_NANOLEAF, PL_LIFX,
    PL_COUNT
};
static const char *PLATFORM_NAMES[PL_COUNT] = {
    "Roku", "LG webOS", "Samsung", "Fire TV", "Android TV",
    "Govee", "WiZ", "Philips Hue", "Yeelight", "Nanoleaf", "LIFX"
};
static const char *PLATFORM_KEYS[PL_COUNT] = {
    "roku", "lg", "samsung", "firetv", "androidtv",
    "govee", "wiz", "hue", "yeelight", "nanoleaf", "lifx"
};
static int platform_is_tv(int p) { return p <= PL_ANDROID; }
static int platform_is_adb(int p) { return p == PL_FIRE || p == PL_ANDROID; }
enum PowerState { PWR_CHECKING = 0, PWR_ON = 1, PWR_OFF = 2, PWR_NO_REPLY = 3 };
static void wake_start(int idx);
static void roku_off_start(int idx); /* v01.23 verified Roku OFF */
static const char *power_state_name(int st) {
    return st == PWR_ON ? "On" : st == PWR_OFF ? "Off" :
           st == PWR_NO_REPLY ? "No reply" : "Checking";
}

typedef struct {
    int kind;            /* KIND_TV / KIND_LIGHT */
    int platform;
    char name[64];
    char ip[48];
    char room[32];
    char extra[64];      /* hue light id / lifx serial hex / govee sku */
    char token[160];     /* lg client-key / samsung token / hue user / nanoleaf token */
    char mac[24];        /* for Wake-on-LAN */
    int assumed_on;
    int power_known;     /* 1 only on a definite network answer */
    int power_state;     /* PWR_CHECKING/ON/OFF/NO_REPLY (v01.20) */
    int power_retries;
    long long power_next_try_ms;
    char power_diag[112]; /* last probe/wake stage, Settings diag */
    long long power_checked_ms;
    int brightness;      /* lights: last set 1..100 */
    int r, g, b;         /* lights: last set color */
} Device;

static Device g_devs[MAX_DEVICES];
static int g_ndevs = 0;

/* settings: theme 0=OLED true black, 1=LCD dark, 2=Light; accent index */
static int g_theme = 0;
static int g_accent = 0;
static int g_animations = 1; /* Settings toggle; 0 = reduced motion */
/* Govee developer API key (Settings, entered via system IME, shown
   masked, stored in config.txt on ux0 like pairing tokens; never
   logged). Empty = LAN only, exactly like Android without a key. */
static char g_govee_key[160] = "";
/* Midea MSmartHome (v01.74): account email + per-device LAN
   token/key (hex) fetched at sign-in, stored in config.txt like
   the Govee key. The password is NEVER stored or logged; token/
   key are never logged either (lengths only). */
static char g_midea_email[128] = "";
#define MIDEA_MAX_CRED 8
typedef struct {
    unsigned long long devid; /* LAN device id from discovery */
    char token[160];          /* hex */
    char key[80];             /* hex */
} MideaCred;
static MideaCred g_midea_creds[MIDEA_MAX_CRED];
static int g_midea_ncred = 0;
static int g_midea_pending_idx = -1; /* card awaiting sign-in */
static char g_midea_pending_email[128] = "";
static int g_theme_speed = 1; /* animated themes: 0 slow 1 normal 2 fast */
/* L/R shoulder mapping (Settings): 0 Volume/Brightness (context),
   1 Rooms, 2 Brightness/Volume (context), 3 Off. The Vita's
   hardware volume +/- buttons are system-only: no SCE_CTRL code
   exists for them, apps cannot read them. L/R is the mappable pair. */
static int g_lr_mode = 0;
/* GitHub update check (Settings): auto-check once per launch
   ~40s in, default ON. Persisted as extra fields on the config
   "settings" line; older configs without them default to ON /
   never-checked, and older builds ignore the extra fields.
   g_last_update_check is epoch seconds (0 = never). */
static int g_auto_update = 1;
static long long g_last_update_check = 0;
static const char *LR_MODE_NAMES[4] = {
    "Volume / Brightness", "Rooms", "Brightness / Volume", "Off"
};
static const unsigned int ACCENTS[] = {
    RGBA8(0x3D, 0xD9, 0x3D, 0xFF), /* Justin's green */
    RGBA8(0x9B, 0x6D, 0xFF, 0xFF), /* purple */
    RGBA8(0x2E, 0x9E, 0xFF, 0xFF), /* blue */
    RGBA8(0xFF, 0x8A, 0x2E, 0xFF), /* orange */
    RGBA8(0xFF, 0x4D, 0x8D, 0xFF), /* pink */
    RGBA8(0xFF, 0x3B, 0x30, 0xFF), /* red */
    RGBA8(0x00, 0xD0, 0xC5, 0xFF), /* teal */
};
#define N_ACCENTS 7
static const char *ACCENT_NAMES[N_ACCENTS] = {
    "Green", "Purple", "Blue", "Orange", "Pink", "Red", "Teal"
};

typedef struct { unsigned int bg, card, card2, ink, sub, line, red; } Palette;
static Palette pal(void) {
    Palette p;
    if (g_theme == 2) {          /* Light */
        p.bg = RGBA8(0xF2, 0xF3, 0xF5, 0xFF); p.card = RGBA8(0xFF, 0xFF, 0xFF, 0xFF);
        p.card2 = RGBA8(0xE6, 0xE8, 0xEC, 0xFF); p.ink = RGBA8(0x14, 0x16, 0x1A, 0xFF);
        p.sub = RGBA8(0x5A, 0x60, 0x6A, 0xFF); p.line = RGBA8(0xD4, 0xD8, 0xDE, 0xFF);
    } else if (g_theme == 1) {   /* LCD-friendly dark (Vita 2000) */
        p.bg = RGBA8(0x16, 0x18, 0x1D, 0xFF); p.card = RGBA8(0x22, 0x25, 0x2D, 0xFF);
        p.card2 = RGBA8(0x2C, 0x30, 0x39, 0xFF); p.ink = RGBA8(0xFF, 0xFF, 0xFF, 0xFF);
        p.sub = RGBA8(0xA8, 0xAE, 0xBA, 0xFF); p.line = RGBA8(0x3A, 0x3F, 0x4A, 0xFF);
    } else {                     /* OLED true black (Vita 1000) */
        p.bg = RGBA8(0x00, 0x00, 0x00, 0xFF); p.card = RGBA8(0x10, 0x10, 0x12, 0xFF);
        p.card2 = RGBA8(0x1B, 0x1B, 0x1F, 0xFF); p.ink = RGBA8(0xFF, 0xFF, 0xFF, 0xFF);
        p.sub = RGBA8(0x9A, 0x9E, 0xA6, 0xFF); p.line = RGBA8(0x2A, 0x2A, 0x30, 0xFF);
    }
    p.red = RGBA8(0xE5, 0x3E, 0x33, 0xFF);
    return p;
}
static unsigned int accent(void) { return ACCENTS[g_accent % N_ACCENTS]; }

/* ---------------- small utils ---------------- */
static int clampi(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }
static void copy_str(char *dst, int cap, const char *src) {
    if (!src) src = "";
    snprintf(dst, cap, "%s", src);
}
/* Decode XML/HTML entities in device names (Roku reports e.g.
   &quot;Bedroom&quot; TV). Handles named + numeric, in place. */
static void xml_entity_decode(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (*r == '&') {
            const char *semi = strchr(r, ';');
            if (semi && semi - r <= 10) {
                char ent[12]; int n = (int)(semi - r - 1);
                memcpy(ent, r + 1, n); ent[n] = 0;
                int c = -1;
                if (!strcmp(ent, "quot")) c = '"';
                else if (!strcmp(ent, "amp")) c = '&';
                else if (!strcmp(ent, "apos")) c = '\'';
                else if (!strcmp(ent, "lt")) c = '<';
                else if (!strcmp(ent, "gt")) c = '>';
                else if (ent[0] == '#') c = atoi(ent + 1);
                if (c > 0 && c < 128) { *w++ = (char)c; r = (char *)semi + 1; continue; }
            }
        }
        *w++ = *r++;
    }
    *w = 0;
}
/* sscanf("%N[...]") replacement for the six discovery field scans:
   mode 0 = [0-9.] (Yeelight IP), 1 = to end of line after blanks
   (Yeelight headers), 2 = to '<' (Roku XML names). Dropping the
   only sscanf uses keeps vfscanf (~5 KB) out of segment 0, which
   vita-elf-create needs slack in for SCE data (v01.23). */
static void scan_field(char *dst, int cap, const char *src, int mode) {
    if (mode == 1) while (*src == ' ' || *src == '\t') src++;
    int i = 0;
    while (src[i] && i < cap - 1 &&
           (mode == 0 ? (isdigit((unsigned char)src[i]) || src[i] == '.')
            : mode == 1 ? (src[i] != '\r' && src[i] != '\n')
            : src[i] != '<')) {
        dst[i] = src[i]; i++;
    }
    dst[i] = 0;
    if (mode == 2) xml_entity_decode(dst);
}
/* extract "key":"value" from JSON-ish text; returns 1 if found */
static int json_str(const char *json, const char *key, char *out, int cap) {
    if (!json) return 0;
    char pat[64]; snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p = strchr(p + strlen(pat), ':');
    if (!p) return 0;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return 0;
    p++;
    int i = 0;
    while (*p && *p != '"' && i < cap - 1) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = 0;
    return 1;
}
static int json_num(const char *json, const char *key, int *out) {
    if (!json) return 0;
    char pat[64]; snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p = strchr(p + strlen(pat), ':');
    if (!p) return 0;
    *out = atoi(p + 1);
    return 1;
}
static const char B64T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64_encode(const unsigned char *in, int len, char *out) {
    int o = 0;
    for (int i = 0; i < len; i += 3) {
        int b0 = in[i], b1 = i + 1 < len ? in[i + 1] : 0, b2 = i + 2 < len ? in[i + 2] : 0;
        out[o++] = B64T[b0 >> 2];
        out[o++] = B64T[((b0 & 3) << 4) | (b1 >> 4)];
        out[o++] = i + 1 < len ? B64T[((b1 & 15) << 2) | (b2 >> 6)] : '=';
        out[o++] = i + 2 < len ? B64T[b2 & 63] : '=';
    }
    out[o] = 0;
}
static void url_encode(const char *in, char *out, int cap) {
    int o = 0;
    for (const char *p = in; *p && o < cap - 4; p++) {
        if (isalnum((unsigned char)*p) || strchr("-_.~", *p)) out[o++] = *p;
        else o += snprintf(out + o, cap - o, "%%%02X", (unsigned char)*p);
    }
    out[o] = 0;
}
static void rgb_to_hsv(int r, int g, int b, int *h, int *s, int *v) {
    int mx = r > g ? (r > b ? r : b) : (g > b ? g : b);
    int mn = r < g ? (r < b ? r : b) : (g < b ? g : b);
    *v = mx * 100 / 255;
    *s = mx == 0 ? 0 : (mx - mn) * 100 / mx;
    if (mx == mn) { *h = 0; return; }
    float d = (float)(mx - mn), hue;
    if (mx == r) hue = 60 * fmodf((g - b) / d, 6);
    else if (mx == g) hue = 60 * ((b - r) / d + 2);
    else hue = 60 * ((r - g) / d + 4);
    if (hue < 0) hue += 360;
    *h = (int)(hue + 0.5f) % 360;
}
static void hsv_to_rgb(int h, int s, int v, int *r, int *g, int *b) {
    float hh = ((h % 360) + 360) % 360 / 60.0f, ss = clampi(s, 0, 100) / 100.0f,
          vv = clampi(v, 0, 100) / 100.0f;
    float c = vv * ss, x = c * (1 - fabsf(fmodf(hh, 2) - 1)), m = vv - c;
    float rr, gg, bb;
    if (hh < 1) { rr = c; gg = x; bb = 0; } else if (hh < 2) { rr = x; gg = c; bb = 0; }
    else if (hh < 3) { rr = 0; gg = c; bb = x; } else if (hh < 4) { rr = 0; gg = x; bb = c; }
    else if (hh < 5) { rr = x; gg = 0; bb = c; } else { rr = c; gg = 0; bb = x; }
    *r = (int)((rr + m) * 255 + 0.5f); *g = (int)((gg + m) * 255 + 0.5f);
    *b = (int)((bb + m) * 255 + 0.5f);
}
static int parse_mac(const char *mac, unsigned char out[6]) {
    if (!mac || !*mac) return 0;
    int vals[6], n = 0;
    const char *p = mac;
    while (*p && n < 6) {
        char *end;
        long v = strtol(p, &end, 16);
        if (end == p || v < 0 || v > 255) return 0;
        vals[n++] = (int)v;
        p = end;
        if (*p == ':' || *p == '-') p++;
    }
    if (n != 6) return 0;
    for (int i = 0; i < 6; i++) out[i] = (unsigned char)vals[i];
    return 1;
}
/* find first MAC-looking token in text (device-info XML/JSON) */
static int find_mac(const char *text, char *out, int cap) {
    if (!text) return 0;
    for (const char *p = text; *p; p++) {
        unsigned char m[6];
        char buf[18];
        if (strlen(p) >= 17) {
            memcpy(buf, p, 17); buf[17] = 0;
            if (buf[2] == ':' && buf[5] == ':' && buf[8] == ':' && buf[11] == ':' && buf[14] == ':'
                && parse_mac(buf, m)
                && !(m[0] == 0xFF && m[1] == 0xFF && m[2] == 0xFF)) {
                snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x",
                         m[0], m[1], m[2], m[3], m[4], m[5]);
                return 1;
            }
        }
    }
    return 0;
}

/* ---------------- networking ---------------- */
static char g_local_ip[48] = "";
static int g_net_ready = 0;

static long long now_ms(void);
static int net_errno(void);
/* Detail from the last tcp_connect/http_request failure, for status+log. */
static int g_net_last_err = 0;      /* SO_ERROR / errno of last failure */
static int g_net_last_stage = 0;    /* 1 socket 2 connect 3 timeout 4 send 5 recv */
static void net_init(void) {
    /* SceNet/SceNetCtl live in a sysmodule that must be loaded first;
     * calling sceNetInit without it crashes on launch (C2-12828-1). */
    int r = sceSysmoduleLoadModule(SCE_SYSMODULE_NET);
    boot_log("sysmodule NET load: 0x%08x", r);
    if (r < 0) return;
    static char net_mem[4 * 1024 * 1024]; /* v01.58: 1MB pool capped TCP receive window; download crawled ~16KB/4-5s (one TLS record per window/RTO) and eventually failed. 4MB lets the update socket take a 512KB SO_RCVBUF. */
    SceNetInitParam param;
    param.memory = net_mem;
    param.size = sizeof(net_mem);
    param.flags = 0;
    r = sceNetInit(&param);
    boot_log("sceNetInit: 0x%08x", r);
    if (r < 0) return;
    r = sceNetCtlInit();
    boot_log("sceNetCtlInit: 0x%08x", r);
    if (r < 0) return;
    g_net_ready = 1;
}
static void net_refresh_ip(void) {
    /* v01.67: draw_home called this EVERY frame; sceNetCtl can
       stall. Cache 5s, keep last known IP on failure. */
    static long long last_ms = 0;
    long long t = now_ms();
    if (last_ms && t - last_ms < 5000) return;
    last_ms = t;
    if (!g_net_ready) { g_local_ip[0] = 0; return; }
    SceNetCtlInfo info;
    memset(&info, 0, sizeof(info));
    if (sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_IP_ADDRESS, &info) >= 0)
        copy_str(g_local_ip, sizeof(g_local_ip), info.ip_address);
}
static void set_timeouts(int sock, int ms) {
    SceKernelTimeval tv;
    tv.sec = ms / 1000;
    tv.usec = (ms % 1000) * 1000;
    sceNetSetsockopt(sock, SCE_NET_SOL_SOCKET, SCE_NET_SO_RCVTIMEO, &tv, sizeof(tv));
    sceNetSetsockopt(sock, SCE_NET_SOL_SOCKET, SCE_NET_SO_SNDTIMEO, &tv, sizeof(tv));
}
static int fill_addr(SceNetSockaddrIn *a, const char *ip, int port) {
    memset(a, 0, sizeof(*a));
    a->sin_len = sizeof(*a);
    a->sin_family = SCE_NET_AF_INET;
    a->sin_port = sceNetHtons((unsigned short)port);
    /* Check pton: a bad stored IP used to silently become 0.0.0.0 and
       every send "failed" with no clue. Callers that ignore the return
       still get a zeroed addr, but tcp/udp helpers check it. */
    return sceNetInetPton(SCE_NET_AF_INET, ip ? ip : "", &a->sin_addr) == 1
               ? 0 : -1;
}
/* All UDP paths (Govee/WiZ/LIFX/WoL): validated sockaddr, broadcast
   opt, one retry, failure logged with errno. UDP has no connect, so
   the TCP timeout bug never applied here; silent failure did. */
static int g_udp_sock = -1;
static int udp_socket(void) {
    if (g_udp_sock >= 0) return g_udp_sock;
    int s = sceNetSocket("cc-udp", SCE_NET_AF_INET, SCE_NET_SOCK_DGRAM,
                         SCE_NET_IPPROTO_UDP);
    if (s < 0) {
        g_net_last_stage = 1; g_net_last_err = net_errno();
        boot_log("udp socket rc=%d errno=0x%08x", s, g_net_last_err);
        return -1;
    }
    int one = 1;
    sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_BROADCAST,
                     &one, sizeof(one));
    int sndbuf = 64 * 1024;
    sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_SNDBUF,
                     &sndbuf, sizeof(sndbuf));
    g_udp_sock = s;
    return s;
}
static int udp_send(const char *ip, int port, const void *data, int len, int broadcast) {
    (void)broadcast; /* broadcast opt always set on the shared socket */
    if (!g_net_ready) { g_net_last_stage = 1; g_net_last_err = 0; return -1; }
    SceNetSockaddrIn a;
    if (fill_addr(&a, ip, port) < 0) {
        g_net_last_stage = 2; g_net_last_err = 0;
        boot_log("udp bad ip '%s':%d", ip ? ip : "(null)", port);
        return -1;
    }
    /* Reuse one socket: socket-per-send churn (theme frames every
       140ms + retries) exhausted the small net pool, after which
       every light send failed and themes reported "unreachable".
       On failure, drop and recreate the socket once and retry. */
    for (int attempt = 0; attempt < 3; attempt++) {
        int s = udp_socket();
        if (s < 0) { sceKernelDelayThread(80 * 1000); continue; }
        int r = sceNetSendto(s, data, len, 0, (SceNetSockaddr *)&a, sizeof(a));
        if (r >= 0) return 0;
        int e = net_errno();
        g_net_last_stage = 4; g_net_last_err = e;
        boot_log("udp %s:%d len=%d sendto rc=%d errno=0x%08x attempt=%d",
                 ip, port, len, r, e, attempt);
        sceNetSocketClose(s);
        g_udp_sock = -1;
        sceKernelDelayThread(80 * 1000);
    }
    return -1;
}
/* Nonblocking connect + epoll-writable + SO_ERROR, exactly like the
 * discovery probe (http_probe_nb) that successfully finds the Roku.
 * The old blocking connect set SO_RCVTIMEO/SO_SNDTIMEO *before*
 * sceNetConnect; on Vita that makes connect fail/time out even though
 * the same host:port answers the nonblocking probe, so every pad key
 * reported "unreachable" for a TV discovery had just found.
 * On success the socket is switched back to blocking with timeouts
 * for the send/recv phase. Failures log rc/errno/SO_ERROR. */
static int tcp_connect_once_rcv(const char *ip, int port, int timeout_ms,
                                int rcvbuf) {
    g_net_last_err = 0; g_net_last_stage = 0;
    if (!g_net_ready) { g_net_last_stage = 1; return -1; }
    int s = sceNetSocket("cc-tcp", SCE_NET_AF_INET, SCE_NET_SOCK_STREAM,
                         SCE_NET_IPPROTO_TCP);
    if (s < 0) {
        g_net_last_stage = 1; g_net_last_err = net_errno();
        boot_log("tcp %s:%d socket rc=%d errno=0x%08x", ip, port, s,
                 g_net_last_err);
        return -1;
    }
    int one = 1;
    if (rcvbuf > 0) {
        /* Before connect: window scaling is negotiated in the SYN,
           so SO_RCVBUF after connect cannot widen the window. */
        int rb = rcvbuf;
        int rr = sceNetSetsockopt(s, SCE_NET_SOL_SOCKET,
                                  SCE_NET_SO_RCVBUF, &rb, sizeof(rb));
        int sb = 64 * 1024;
        sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_SNDBUF,
                         &sb, sizeof(sb));
        sceNetSetsockopt(s, SCE_NET_IPPROTO_TCP, SCE_NET_TCP_NODELAY,
                         &one, sizeof(one));
        unsigned int gl = sizeof(rb); int got = -1;
        sceNetGetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_RCVBUF,
                         &got, &gl);
        boot_log("tcp %s:%d rcvbuf set=%d rc=%d actual=%d",
                 ip, port, rcvbuf, rr, got);
    }
    sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, &one, sizeof(one));
    SceNetSockaddrIn a;
    if (fill_addr(&a, ip, port) < 0) {
        g_net_last_stage = 2;
        boot_log("tcp bad ip '%s':%d", ip ? ip : "(null)", port);
        sceNetSocketClose(s);
        return -1;
    }
    long long deadline = now_ms() + timeout_ms;
    int cr = sceNetConnect(s, (SceNetSockaddr *)&a, sizeof(a));
    int cerr = net_errno();
    if (cr < 0 && cerr != SCE_NET_EINPROGRESS &&
        cerr != SCE_NET_EAGAIN && cerr != SCE_NET_EWOULDBLOCK) {
        g_net_last_stage = 2; g_net_last_err = cerr;
        boot_log("tcp %s:%d connect rc=%d errno=0x%08x (immediate)",
                 ip, port, cr, cerr);
        sceNetSocketClose(s);
        return -1;
    }
    if (cr < 0) {
        /* Wait for EPOLLOUT + SO_ERROR==0. The old code fell through
           and returned the socket when the deadline passed with no
           error and no writable event -- i.e. a socket that was
           never connected. The first send on it (ADB CNXN) then
           failed with a bare "handshake failed sending CNXN". */
        int eid = sceNetEpollCreate("cc-tcp", 0);
        if (eid >= 0) {
            SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
            ev.events = SCE_NET_EPOLLOUT | SCE_NET_EPOLLERR |
                        SCE_NET_EPOLLHUP;
            ev.data.fd = s;
            sceNetEpollControl(eid, SCE_NET_EPOLL_CTL_ADD, s, &ev);
        }
        int connected = 0, soerr = 0;
        while (now_ms() < deadline) {
            int wait = (int)(deadline - now_ms());
            if (wait > 100) wait = 100;
            if (wait < 0) wait = 0;
            SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
            int n = eid >= 0 ? sceNetEpollWait(eid, &ev, 1, wait) : 0;
            if (eid < 0) sceKernelDelayThread(10 * 1000);
            unsigned int elen = sizeof(soerr);
            if (sceNetGetsockopt(s, SCE_NET_SOL_SOCKET,
                                 SCE_NET_SO_ERROR, &soerr, &elen) >= 0 &&
                soerr)
                break;
            if (n > 0 && (ev.events & SCE_NET_EPOLLOUT) &&
                !(ev.events & (SCE_NET_EPOLLERR | SCE_NET_EPOLLHUP))) {
                connected = 1;
                break;
            }
            if (n > 0 && (ev.events & (SCE_NET_EPOLLERR |
                                       SCE_NET_EPOLLHUP))) {
                unsigned int l2 = sizeof(soerr);
                sceNetGetsockopt(s, SCE_NET_SOL_SOCKET,
                                 SCE_NET_SO_ERROR, &soerr, &l2);
                if (!soerr) soerr = SCE_NET_ENOTCONN;
                break;
            }
        }
        if (eid >= 0) sceNetEpollDestroy(eid);
        if (!connected) {
            g_net_last_stage = soerr ? 2 : 3;
            g_net_last_err = soerr;
            boot_log("tcp %s:%d connect failed stage=%d rc=%d "
                     "errno=0x%08x so_error=0x%08x",
                     ip, port, g_net_last_stage, cr, cerr, soerr);
            sceNetSocketClose(s);
            return -1;
        }
    }
    /* Back to blocking for send/recv, timeouts applied only now. */
    int zero = 0;
    sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, &zero, sizeof(zero));
    set_timeouts(s, timeout_ms);
    boot_log("tcp %s:%d connected", ip, port);
    return s;
}
static int tcp_connect_rcv(const char *ip, int port, int timeout_ms,
                           int rcvbuf) {
    int s = tcp_connect_once_rcv(ip, port, timeout_ms, rcvbuf);
    if (s >= 0) return s;
    /* One retry: TVs drop the first SYN after idle/Wi-Fi power save. */
    sceKernelDelayThread(150 * 1000);
    boot_log("tcp %s:%d retrying", ip, port);
    return tcp_connect_once_rcv(ip, port, timeout_ms, rcvbuf);
}
static int tcp_connect(const char *ip, int port, int timeout_ms) {
    return tcp_connect_rcv(ip, port, timeout_ms, 0);
}
static int send_all(int s, const void *data, int len) {
    const char *p = (const char *)data;
    int sent = 0;
    long long deadline = now_ms() + 4000;
    while (sent < len) {
        int r = sceNetSend(s, p + sent, len - sent, 0);
        if (r > 0) { sent += r; continue; }
        int e = net_errno();
        if (r < 0 && (e == SCE_NET_EAGAIN ||
                      e == SCE_NET_EWOULDBLOCK ||
                      e == SCE_NET_EINPROGRESS) &&
            now_ms() < deadline) {
            sceKernelDelayThread(5 * 1000);
            continue;
        }
        /* Capture errno HERE: callers used to read net_errno() after
           other calls had overwritten it, so logs/toasts lost it. */
        g_net_last_stage = 4;
        g_net_last_err = r == 0 ? SCE_NET_ENOTCONN : e;
        return -1;
    }
    return 0;
}
/* HTTP request; response (headers+body) into buf, returns bytes or -1.
   status_out gets HTTP status if non-NULL. */
static int http_request(const char *ip, int port, const char *method, const char *path,
                        const char *body, char *buf, int cap, int *status_out) {
    int s = tcp_connect(ip, port, 3000);
    if (s < 0) return -1;
    char req[2048];
    int blen = body ? (int)strlen(body) : 0;
    /* HTTP/1.0 + no JSON content-type on empty POSTs, matching the
       working discovery probe and Roku ECP expectations. */
    int n = snprintf(req, sizeof(req),
        "%s %s HTTP/1.0\r\nHost: %s:%d\r\nConnection: close\r\n"
        "%sContent-Length: %d\r\n\r\n%s",
        method, path, ip, port,
        blen > 0 ? "Content-Type: application/json\r\n" : "",
        blen, body ? body : "");
    if (send_all(s, req, n) < 0) {
        g_net_last_stage = 4; g_net_last_err = net_errno();
        boot_log("http %s %s:%d%s send failed errno=0x%08x",
                 method, ip, port, path, g_net_last_err);
        sceNetSocketClose(s); return -1;
    }
    int total = 0;
    set_timeouts(s, 2500);
    while (total < cap - 1) {
        int r = sceNetRecv(s, buf + total, cap - 1 - total, 0);
        if (r <= 0) break;
        total += r;
    }
    buf[total] = 0;
    sceNetSocketClose(s);
    boot_log("http %s %s:%d%s -> %d bytes", method, ip, port, path, total);
    if (total == 0) { g_net_last_stage = 5; g_net_last_err = net_errno(); }
    if (status_out) {
        *status_out = 0;
        if (total > 12 && strncmp(buf, "HTTP/", 5) == 0)
            *status_out = atoi(buf + 9);
    }
    return total;
}
static const char *http_body(const char *resp) {
    const char *p = strstr(resp, "\r\n\r\n");
    return p ? p + 4 : resp;
}
static void wol_send_ip(const char *mac, const char *ip) {
    unsigned char m[6];
    if (!parse_mac(mac, m)) return;
    unsigned char pkt[102];
    memset(pkt, 0xFF, 6);
    for (int i = 0; i < 16; i++) memcpy(pkt + 6 + i * 6, m, 6);
    const char *tg[3] = { "255.255.255.255", NULL, ip };
    char sub[48] = "";
    if (g_local_ip[0]) {
        copy_str(sub, sizeof(sub), g_local_ip);
        char *dot = strrchr(sub, '.');
        if (dot) { strcpy(dot + 1, "255"); tg[1] = sub; }
    }
    for (int t = 0; t < 3; t++) if (tg[t] && tg[t][0])
        for (int port = 9; port >= 7; port -= 2)
            udp_send(tg[t], port, pkt, sizeof(pkt), t < 2);
}
static void wol_send(const char *mac) { wol_send_ip(mac, NULL); }

/* ---------------- minimal WebSocket client (LG / Samsung) ---------------- */
typedef struct {
    int sock;
    unsigned char buf[8192];
    int buflen;
} Ws;

static int ws_connect(Ws *ws, const char *ip, int port, const char *path) {
    ws->sock = -1; ws->buflen = 0;
    int s = tcp_connect(ip, port, 3000);
    if (s < 0) return -1;
    unsigned char nonce[16];
    for (int i = 0; i < 16; i++) nonce[i] = (unsigned char)rand();
    char key[32]; b64_encode(nonce, 16, key);
    char req[1024];
    int n = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n", path, ip, port, key);
    if (send_all(s, req, n) < 0) {
        boot_log("ws %s:%d%s handshake send failed errno=0x%08x",
                 ip, port, path, net_errno());
        sceNetSocketClose(s); return -1;
    }
    char resp[2048];
    int total = 0;
    set_timeouts(s, 3000);
    while (total < (int)sizeof(resp) - 1 && !strstr(resp, "\r\n\r\n")) {
        int r = sceNetRecv(s, resp + total, sizeof(resp) - 1 - total, 0);
        if (r <= 0) break;
        total += r; resp[total] = 0;
    }
    if (!strstr(resp, "101")) {
        boot_log("ws %s:%d%s no 101 (got %d bytes: %.60s)",
                 ip, port, path, total, resp);
        sceNetSocketClose(s); return -1;
    }
    boot_log("ws %s:%d%s connected", ip, port, path);
    /* keep any frame bytes that arrived after the headers */
    char *body = strstr(resp, "\r\n\r\n");
    if (body) {
        body += 4;
        int extra = total - (int)(body - resp);
        if (extra > 0) {
            memcpy(ws->buf, body, extra);
            ws->buflen = extra;
        }
    }
    ws->sock = s;
    set_timeouts(s, 60);
    return 0;
}
static void ws_close(Ws *ws) {
    if (ws->sock >= 0) sceNetSocketClose(ws->sock);
    ws->sock = -1; ws->buflen = 0;
}
static int ws_send_text(Ws *ws, const char *text) {
    if (ws->sock < 0) return -1;
    int len = (int)strlen(text);
    unsigned char hdr[14];
    int hn = 0;
    hdr[hn++] = 0x81;
    if (len < 126) hdr[hn++] = (unsigned char)(0x80 | len);
    else if (len <= 0xFFFF) {
        hdr[hn++] = 0x80 | 126;
        hdr[hn++] = (len >> 8) & 0xFF; hdr[hn++] = len & 0xFF;
    } else return -1;
    unsigned char mask[4];
    for (int i = 0; i < 4; i++) mask[i] = (unsigned char)rand();
    memcpy(hdr + hn, mask, 4); hn += 4;
    if (send_all(ws->sock, hdr, hn) < 0) return -1;
    char *masked = malloc(len > 0 ? len : 1);
    if (!masked) return -1;
    for (int i = 0; i < len; i++) masked[i] = text[i] ^ mask[i % 4];
    int r = send_all(ws->sock, masked, len);
    free(masked);
    return r;
}
/* Poll for one text message. Returns 1 + fills out, 0 = nothing yet, -1 = dead. */
static int ws_poll(Ws *ws, char *out, int cap) {
    if (ws->sock < 0) return -1;
    /* try decode from buffer first */
    for (;;) {
        if (ws->buflen >= 2) {
            int opcode = ws->buf[0] & 0x0F;
            int masked = (ws->buf[1] & 0x80) != 0;
            long plen = ws->buf[1] & 0x7F;
            int pos = 2;
            if (plen == 126) {
                if (ws->buflen < pos + 2) goto need_more;
                plen = (ws->buf[pos] << 8) | ws->buf[pos + 1]; pos += 2;
            } else if (plen == 127) {
                if (ws->buflen < pos + 8) goto need_more;
                plen = 0;
                for (int i = 0; i < 8; i++) plen = (plen << 8) | ws->buf[pos + i];
                pos += 8;
            }
            unsigned char mask[4] = {0, 0, 0, 0};
            if (masked) {
                if (ws->buflen < pos + 4) goto need_more;
                memcpy(mask, ws->buf + pos, 4); pos += 4;
            }
            if (ws->buflen < pos + plen) goto need_more;
            int is_text = (opcode == 1 || opcode == 0);
            if (is_text) {
                int n = plen < cap - 1 ? (int)plen : cap - 1;
                for (int i = 0; i < n; i++)
                    out[i] = ws->buf[pos + i] ^ mask[i % 4];
                out[n] = 0;
            }
            int consumed = pos + (int)plen;
            memmove(ws->buf, ws->buf + consumed, ws->buflen - consumed);
            ws->buflen -= consumed;
            if (opcode == 8) return -1;         /* close */
            if (is_text) return 1;
            continue;                            /* ping/pong: keep decoding */
        }
    need_more:;
        if (ws->buflen >= (int)sizeof(ws->buf)) { ws->buflen = 0; return 0; }
        int r = sceNetRecv(ws->sock, ws->buf + ws->buflen,
                           sizeof(ws->buf) - ws->buflen, 0);
        if (r == 0) return -1;
        if (r < 0) return 0;                     /* timeout: nothing yet */
        ws->buflen += r;
    }
}

/* ---------------- streaming catalog (from Android StreamingProtocol) ---------------- */
typedef struct {
    const char *name;
    int roku_id;
    const char *samsung_id;
    const char *lg_id;
    const char *android_pkg;   /* Fire / Android TV package */
    const char *search_url;    /* %s = url-encoded title */
} Service;
static const Service SERVICES[] = {
    { "Netflix",    12,     "11101200001",  "netflix",
      "com.netflix.ninja", "https://www.netflix.com/search?q=%s" },
    { "Disney+",    291097, "3201901017640", "com.disney.disneyplus-prod",
      "com.disney.disneyplus", "https://www.disneyplus.com/search?q=%s" },
    { "Hulu",       2285,   "3201601007625", "hulu",
      "com.hulu.livingroomplus", "https://www.hulu.com/search?q=%s" },
    { "Max",        61322,  "3201601007230", "com.wbd.max",
      "com.wbd.stream", "https://play.max.com/search?q=%s" },
    { "Prime Video",13,     "3201910019365", "amazon",
      "com.amazon.amazonvideo.livingroom",
      "https://www.amazon.com/s?k=%s&i=instant-video" },
    { "YouTube",    837,    "111299001912",  "youtube.leanback.v4",
      "com.google.android.youtube.tv",
      "https://www.youtube.com/results?search_query=%s" },
    { "Paramount+", 31440,  "3202110020340", "com.cbs.paramountplus",
      "com.cbs.ott", "https://www.paramountplus.com/search/?q=%s" },
    { "Peacock",    593099, "3201909019165", "com.peacocktv.peacock",
      "com.peacocktv.peacockandroid",
      "https://www.peacocktv.com/search?q=%s" },
    { "Apple TV+",  551012, "3201807016597", "com.apple.appletv",
      "com.apple.atve.androidtv.appletv",
      "https://tv.apple.com/search?term=%s" },
};
#define N_SERVICES 9

/* ---------------- TV protocol logic (ported from SmartTvProtocol) ---------------- */
static const char *roku_key(const char *a) {
    if (!strcmp(a, "power")) return "Power";
    if (!strcmp(a, "poweron")) return "PowerOn";
    if (!strcmp(a, "poweroff")) return "PowerOff";
    if (!strcmp(a, "up")) return "Up";
    if (!strcmp(a, "down")) return "Down";
    if (!strcmp(a, "left")) return "Left";
    if (!strcmp(a, "right")) return "Right";
    if (!strcmp(a, "ok")) return "Select";
    if (!strcmp(a, "back")) return "Back";
    if (!strcmp(a, "home")) return "Home";
    if (!strcmp(a, "menu") || !strcmp(a, "info")) return "Info";
    if (!strcmp(a, "guide")) return "Guide";
    if (!strcmp(a, "volup")) return "VolumeUp";
    if (!strcmp(a, "voldown")) return "VolumeDown";
    if (!strcmp(a, "mute")) return "VolumeMute";
    if (!strcmp(a, "chup")) return "ChannelUp";
    if (!strcmp(a, "chdown")) return "ChannelDown";
    if (!strcmp(a, "play") || !strcmp(a, "pause")) return "Play";
    if (!strcmp(a, "rew")) return "Rev";
    if (!strcmp(a, "ff")) return "Fwd";
    if (!strcmp(a, "stop")) return "Back";
    if (!strcmp(a, "input")) return "InputHDMI1";
    if (!strcmp(a, "enter")) return "Select";
    if (!strncmp(a, "digit", 5) && a[5] >= '0' && a[5] <= '9' && !a[6]) {
        static char lit[8];
        snprintf(lit, sizeof(lit), "Lit_%c", a[5]);
        return lit;
    }
    return NULL;
}
static const char *samsung_key(const char *a) {
    if (!strcmp(a, "power")) return "KEY_POWER";
    if (!strcmp(a, "poweron")) return "KEY_POWERON";
    if (!strcmp(a, "poweroff")) return "KEY_POWEROFF";
    if (!strcmp(a, "up")) return "KEY_UP";
    if (!strcmp(a, "down")) return "KEY_DOWN";
    if (!strcmp(a, "left")) return "KEY_LEFT";
    if (!strcmp(a, "right")) return "KEY_RIGHT";
    if (!strcmp(a, "ok")) return "KEY_ENTER";
    if (!strcmp(a, "back")) return "KEY_RETURN";
    if (!strcmp(a, "home")) return "KEY_HOME";
    if (!strcmp(a, "menu")) return "KEY_MENU";
    if (!strcmp(a, "info")) return "KEY_INFO";
    if (!strcmp(a, "guide")) return "KEY_GUIDE";
    if (!strcmp(a, "volup")) return "KEY_VOLUP";
    if (!strcmp(a, "voldown")) return "KEY_VOLDOWN";
    if (!strcmp(a, "mute")) return "KEY_MUTE";
    if (!strcmp(a, "chup")) return "KEY_CHUP";
    if (!strcmp(a, "chdown")) return "KEY_CHDOWN";
    if (!strcmp(a, "play")) return "KEY_PLAY";
    if (!strcmp(a, "pause")) return "KEY_PAUSE";
    if (!strcmp(a, "rew")) return "KEY_REWIND";
    if (!strcmp(a, "ff")) return "KEY_FF";
    if (!strcmp(a, "stop")) return "KEY_STOP";
    if (!strcmp(a, "input")) return "KEY_SOURCE";
    if (!strcmp(a, "enter")) return "KEY_ENTER";
    if (!strncmp(a, "digit", 5) && a[5] >= '0' && a[5] <= '9' && !a[6]) {
        static char key[8];
        snprintf(key, sizeof(key), "KEY_%c", a[5]);
        return key;
    }
    return NULL;
}
static const char *lg_ssap_uri(const char *a) {
    if (!strcmp(a, "poweroff")) return "ssap://system/turnOff";
    if (!strcmp(a, "volup")) return "ssap://audio/volumeUp";
    if (!strcmp(a, "voldown")) return "ssap://audio/volumeDown";
    if (!strcmp(a, "chup")) return "ssap://tv/channelUp";
    if (!strcmp(a, "chdown")) return "ssap://tv/channelDown";
    if (!strcmp(a, "play")) return "ssap://media.controls/play";
    if (!strcmp(a, "pause")) return "ssap://media.controls/pause";
    if (!strcmp(a, "rew")) return "ssap://media.controls/rewind";
    if (!strcmp(a, "ff")) return "ssap://media.controls/fastForward";
    if (!strcmp(a, "stop")) return "ssap://media.controls/stop";
    return NULL;
}
static const char *lg_pointer_button(const char *a) {
    if (!strcmp(a, "up")) return "UP";
    if (!strcmp(a, "down")) return "DOWN";
    if (!strcmp(a, "left")) return "LEFT";
    if (!strcmp(a, "right")) return "RIGHT";
    if (!strcmp(a, "ok")) return "ENTER";
    if (!strcmp(a, "back")) return "BACK";
    if (!strcmp(a, "home")) return "HOME";
    if (!strcmp(a, "menu")) return "MENU";
    if (!strcmp(a, "info")) return "INFO";
    if (!strcmp(a, "guide")) return "GUIDE";
    if (!strcmp(a, "mute")) return "MUTE";
    if (!strcmp(a, "input")) return "INPUT";
    if (!strcmp(a, "enter")) return "ENTER";
    if (!strncmp(a, "digit", 5) && a[5] >= '0' && a[5] <= '9' && !a[6])
        return a + 5;
    return NULL;
}
/* LG register manifest: same public test-signing manifest every SSAP
   client uses; TV still prompts the user to approve pairing. */
static void lg_register_json(const char *client_key, char *out, int cap) {
    char keypart[256] = "";
    if (client_key && *client_key)
        snprintf(keypart, sizeof(keypart), "\"client-key\":\"%s\",", client_key);
    snprintf(out, cap,
        "{\"type\":\"register\",\"id\":\"register_0\",\"payload\":{"
        "\"forcePairing\":false,\"pairingType\":\"PROMPT\",%s"
        "\"manifest\":{\"manifestVersion\":1,\"appVersion\":\"1.1\","
        "\"signed\":{\"created\":\"20140509\",\"appId\":\"com.lge.test\","
        "\"vendorId\":\"com.lge\",\"serial\":\"2f930e2d2cfe083771f68e4fe7bb07\","
        "\"localizedVendorNames\":{\"\":\"LG Electronics\"},"
        "\"localizedAppNames\":{\"\":\"LG Remote App\"},"
        "\"permissions\":[\"TEST_SECURE\",\"CONTROL_INPUT_TEXT\","
        "\"CONTROL_MOUSE_AND_KEYBOARD\",\"READ_INSTALLED_APPS\",\"READ_LGE_SDX\","
        "\"READ_NOTIFICATIONS\",\"SEARCH\",\"WRITE_SETTINGS\","
        "\"WRITE_NOTIFICATION_ALERT\",\"CONTROL_POWER\",\"READ_CURRENT_CHANNEL\","
        "\"READ_RUNNING_APPS\",\"READ_UPDATE_INFO\",\"UPDATE_FROM_REMOTE_APP\","
        "\"READ_LGE_TV_INPUT_EVENTS\",\"READ_TV_CURRENT_TIME\"]},"
        "\"permissions\":[\"LAUNCH\",\"LAUNCH_WEBAPP\",\"APP_TO_APP\",\"CLOSE\","
        "\"TEST_OPEN\",\"TEST_PROTECTED\",\"CONTROL_AUDIO\",\"CONTROL_DISPLAY\","
        "\"CONTROL_INPUT_JOYSTICK\",\"CONTROL_INPUT_MEDIA_RECORDING\","
        "\"CONTROL_INPUT_MEDIA_PLAYBACK\",\"CONTROL_INPUT_TV\",\"CONTROL_POWER\","
        "\"READ_APP_STATUS\",\"READ_CURRENT_CHANNEL\",\"READ_INPUT_DEVICE_LIST\","
        "\"READ_NETWORK_STATE\",\"READ_RUNNING_APPS\",\"READ_TV_CHANNEL_LIST\","
        "\"WRITE_NOTIFICATION_TOAST\",\"READ_POWER_STATE\",\"READ_COUNTRY_INFO\"],"
        "\"signatures\":[{\"signatureVersion\":1,\"signature\":"
        "\"eyJhbGdvcml0aG0iOiJSU0EtU0hBMjU2Iiwia2V5SWQiOiJ0ZXN0LXNpZ25pbmctY2VydCIsInNpZ25hdHVyZVZlcnNpb24iOjF9.hrVRgjCwXVvE2OOSpDZ58hR+59aFNwYDyjQgKk3auukd7pcegmE2CzPCa0bJ0ZsRAcKkCTJrWo5iDzNhMBWRyaMOv5zWSrthlf7G128qvIlpMT0YNY+n/FaOHE73uLrS/g7swl3/qH/BGFG2Hu4RlL48eb3lLKqTt2xKHdCs6Cd4RMfJPYnzgvI4BNrFUKsjkcu+WD4OO2A27Pq1n50cMchmcaXadJhGrOqH5YmHdOCj5NSHzJYrsW0HPlpuAx/ECMeIZYDh6RMqaFM2DXzdKX9NmmyqzJ3o/0lkk/N97gfVRLW5hA29yeAwaCViZNCP8iC9aO0q9fQojoa7NQnAtw==\"}]}}}",
        keypart);
}

/* ---------------- live sessions (LG / Samsung) ---------------- */
static Ws g_ws = { -1, {0}, 0 };        /* main SSAP / samsung socket */
static Ws g_ws_ptr = { -1, {0}, 0 };    /* LG pointer socket */
static int g_session_dev = -1;          /* device index session belongs to */
static int g_session_ready = 0;         /* registered / connected event seen */
static char g_status[160] = "";
static int g_status_ttl = 0;
static void set_status(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vsnprintf(g_status, sizeof(g_status), fmt, ap);
    va_end(ap);
    g_status_ttl = 60 * 4;
}
/* Signature-only ADB probes (home power sweep / wake) must stay
   silent: Justin kept getting a random "Fire TV unreachable (ADB)
   ... stage 3" toast on the home screen for a TV that was simply
   off/asleep. Probe failures land in boot.log + Power diagnostics
   (No reply) only; the ADB error toast shows only when he actually
   opens the Fire/Android TV pad (full connect, not sig-only). */
static int g_adb_sig_only = 0; /* probe: never send pubkey/prompt */
/* v01.67 async power probe (defined with power code below) */
static volatile int g_adb_probe_busy = 0;
static SceUID g_adb_probe_thid = 0;
static void adb_status(const char *fmt, ...) {
    if (g_adb_sig_only) return;
    va_list ap; va_start(ap, fmt);
    vsnprintf(g_status, sizeof(g_status), fmt, ap);
    va_end(ap);
    g_status_ttl = 60 * 4;
}
static void save_config(void); /* fwd */

static void session_close(void) {
    ws_close(&g_ws);
    ws_close(&g_ws_ptr);
    g_session_dev = -1;
    g_session_ready = 0;
}
/* Open (or reuse) the websocket session for an LG/Samsung device. */
static int session_open(int idx) {
    Device *d = &g_devs[idx];
    if (g_session_dev == idx && g_ws.sock >= 0) return 0;
    session_close();
    if (d->platform == PL_LG) {
        if (ws_connect(&g_ws, d->ip, 3000, "/") < 0) {
            set_status("LG connect failed at %s err 0x%08x - TV on?", d->ip, g_net_last_err);
            return -1;
        }
        char reg[4096];
        lg_register_json(d->token, reg, sizeof(reg));
        ws_send_text(&g_ws, reg);
        g_session_dev = idx;
        g_session_ready = 0;
        set_status(d->token[0] ? "Connecting to LG..." :
                   "Approve pairing on the TV, then wait...");
        return 0;
    }
    if (d->platform == PL_SAMSUNG) {
        char name_b64[64];
        b64_encode((const unsigned char *)"Couch Commander", 15, name_b64);
        char path[512];
        snprintf(path, sizeof(path),
                 "/api/v2/channels/samsung.remote.control?name=%s%s%s",
                 name_b64, d->token[0] ? "&token=" : "", d->token);
        if (ws_connect(&g_ws, d->ip, 8001, path) < 0) {
            set_status("Samsung connect failed at %s err 0x%08x (wss:8002 models = v2)", d->ip, g_net_last_err);
            return -1;
        }
        g_session_dev = idx;
        g_session_ready = 0;
        set_status("Connecting to Samsung - approve on TV if asked...");
        return 0;
    }
    return 0;
}
/* Drain session messages; capture pairing tokens; open LG pointer socket. */
static void session_pump(void) {
    if (g_session_dev < 0 || g_ws.sock < 0) return;
    Device *d = &g_devs[g_session_dev];
    char msg[4096];
    int r;
    while ((r = ws_poll(&g_ws, msg, sizeof(msg))) == 1) {
        if (d->platform == PL_LG) {
            char key[160];
            if (strstr(msg, "\"registered\"") && json_str(msg, "client-key", key, sizeof(key))) {
                if (strcmp(key, d->token) != 0) {
                    copy_str(d->token, sizeof(d->token), key);
                    save_config();
                }
                g_session_ready = 1;
                set_status("LG connected");
                /* ask for pointer socket */
                ws_send_text(&g_ws,
                    "{\"type\":\"request\",\"id\":\"ptr_0\",\"uri\":"
                    "\"ssap://com.webos.service.networkinput/getPointerInputSocket\"}");
            } else if (strstr(msg, "socketPath")) {
                char path[256];
                if (json_str(msg, "socketPath", path, sizeof(path))) {
                    /* ws://ip:port/path */
                    char host[64] = ""; int port = 3000; char pth[192] = "/";
                    const char *p = strstr(path, "://");
                    p = p ? p + 3 : path;
                    const char *colon = strchr(p, ':');
                    const char *slash = strchr(p, '/');
                    if (colon && (!slash || colon < slash)) {
                        snprintf(host, sizeof(host), "%.*s", (int)(colon - p), p);
                        port = atoi(colon + 1);
                    } else if (slash) {
                        snprintf(host, sizeof(host), "%.*s", (int)(slash - p), p);
                    }
                    if (slash) copy_str(pth, sizeof(pth), slash);
                    if (!host[0]) copy_str(host, sizeof(host), d->ip);
                    ws_close(&g_ws_ptr);
                    if (ws_connect(&g_ws_ptr, host, port, pth) == 0)
                        set_status("LG connected (pointer ready)");
                }
            } else if (strstr(msg, "\"pwr\"") &&
                       (strstr(msg, "powerState") || strstr(msg, "\"state\""))) {
                int on = strstr(msg, "Active") || strstr(msg, "\"On\"") ||
                         strstr(msg, "Screen On");
                d->assumed_on = on ? 1 : 0; d->power_known = 1;
                d->power_state = on ? PWR_ON : PWR_OFF;
                d->power_retries = 0; d->power_next_try_ms = 0;
                copy_str(d->power_diag, sizeof(d->power_diag),
                         "LG getPowerState reply");
                d->power_checked_ms = now_ms();
                boot_log("power %s (LG) = %s", d->name, on ? "ON" : "OFF");
            } else if (strstr(msg, "\"error\"")) {
                set_status("LG error - try removing + re-adding TV");
            }
        } else if (d->platform == PL_SAMSUNG) {
            if (strstr(msg, "ms.channel.connect")) {
                char tok[160];
                if (json_str(msg, "token", tok, sizeof(tok)) && strcmp(tok, d->token)) {
                    copy_str(d->token, sizeof(d->token), tok);
                    save_config();
                }
                g_session_ready = 1;
                set_status("Samsung connected");
            } else if (strstr(msg, "ms.channel.unauthorized")) {
                set_status("Samsung denied - approve Couch Commander on TV");
            }
        }
    }
    if (r < 0) {
        session_close();
        set_status("TV connection closed");
    }
    /* drain pointer socket so it doesn't back up */
    if (g_ws_ptr.sock >= 0) {
        char junk[512];
        while (ws_poll(&g_ws_ptr, junk, sizeof(junk)) == 1) { }
    }
}

/* ---------------- Fire TV / Android TV via ADB :5555 ----------------
 * Ported from Android CcEngine.adbShell* + StreamingProtocol.adb*.
 * The Insignia lessons (README) are load-bearing here:
 *  - ONE persistent RSA-2048 identity, generated once, single file,
 *    temp-write + rename, flushed before first use.
 *  - AUTH: signature FIRST; public key only on a second AUTH token
 *    (a premature public key is what triggers the Allow prompt).
 *  - The 20-byte token IS the SHA-1 digest (do not hash it again);
 *    DigestInfo prefix ends 04 14, not 04 10.
 *  - 60s human-scale handshake timeout for the Allow prompt.
 *  - One authenticated connection per TV, reused; on failure close,
 *    reconnect fresh ONCE, then surface the error.
 * The private key is never logged (only stage/round/path + the
 * public MD5 fingerprint, which the TV prompt itself displays). */
static void draw_screen(void);   /* fwd: pairing-wait frames */
static void theme_anim_pump(void); /* fwd: keep themes alive while waiting */

#define ADB_PORT 5555
#define ADB_CMD_CNXN 0x4E584E43u
#define ADB_CMD_AUTH 0x48545541u
#define ADB_CMD_OPEN 0x4E45504Fu
#define ADB_CMD_OKAY 0x59414B4Fu
#define ADB_CMD_WRTE 0x45545257u
#define ADB_CMD_CLSE 0x45534C43u

static mbedtls_pk_context g_adb_pk;
static int g_adb_key_loaded = 0;
static char g_adb_fingerprint[64] = ""; /* MD5 of android_pubkey struct */
static int g_adb_sock = -1;
static int g_adb_dev = -1;              /* device index socket belongs to */
static unsigned int g_adb_local_id = 1;
static unsigned char g_adb_rbuf[16384];
static int g_adb_rlen = 0;
/* Fast key path: ONE persistent interactive shell channel, keys
   queued and flushed once per frame as a single batched
   `input keyevent c1 c2 ...` line, fire-and-forget (no waiting
   for command exit / CLSE, no per-key boot.log file IO). */
static unsigned int g_adb_shell_local = 0, g_adb_shell_remote = 0;
static int g_adb_shell_ready = 1; /* ADB flow control: one WRTE in flight */
static long long g_adb_shell_sent_ms = 0;
static int g_adb_epoll = -1;
static int g_adb_keyq[64]; static int g_adb_keyq_n = 0;
static int g_adb_keyq_dev = -1;
static long long g_adb_keyq_first_ms = 0;
static long long g_adb_stat_flush_ms = 0; static int g_adb_stat_batches = 0;

static int adb_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    /* Vita kernel RNG; chunked in case of size limits. */
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done > 256 ? 256 : len - done;
        if (sceKernelGetRandomNumber(out + done, chunk) < 0) {
            for (size_t i = 0; i < chunk; i++)
                out[done + i] = (unsigned char)(rand() ^ (now_ms() >> (i % 5)));
        }
        done += chunk;
    }
    return 0;
}
/* EM = 00 01 FF..FF 00 || DigestInfo(SHA-1) || token(20).
   Token is the digest itself -- hashing it again was saga bug #1;
   prefix ending 04 10 instead of 04 14 was saga bug #2. */
static const unsigned char ADB_DIGEST_INFO_PREFIX[15] = {
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E,
    0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14
};
static int adb_build_em(const unsigned char *token, int token_len,
                        unsigned char *em, int em_len) {
    if (token_len != 20 || em_len < 20 + 15 + 11) return -1;
    memset(em, 0xFF, em_len);
    em[0] = 0x00; em[1] = 0x01;
    int pos = em_len - 20 - 15;
    em[pos - 1] = 0x00;
    memcpy(em + pos, ADB_DIGEST_INFO_PREFIX, 15);
    memcpy(em + pos + 15, token, 20);
    return 0;
}
static int adb_sign_token(const unsigned char *token, int token_len,
                          unsigned char *sig, int sig_cap) {
    mbedtls_rsa_context *rsa = mbedtls_pk_rsa(g_adb_pk);
    if (!rsa) return -1;
    int klen = (int)mbedtls_rsa_get_len(rsa);
    if (klen > sig_cap) return -1;
    unsigned char em[512];
    if (klen > (int)sizeof(em)) return -1;
    if (adb_build_em(token, token_len, em, klen) < 0) return -1;
    /* Raw private exponentiation of the pre-built EM: no hash step. */
    int r = mbedtls_rsa_private(rsa, adb_rng, NULL, em, sig);
    return r == 0 ? klen : -1;
}
/* Verify exactly the way adbd does, with the prefix bytes asserted
   independently of the signing constant. */
static int adb_self_check(void) {
    mbedtls_rsa_context *rsa = mbedtls_pk_rsa(g_adb_pk);
    if (!rsa) return -1;
    unsigned char token[20], sig[512], recovered[512];
    adb_rng(NULL, token, sizeof(token));
    int klen = adb_sign_token(token, 20, sig, sizeof(sig));
    if (klen < 0) return -1;
    if (mbedtls_rsa_public(rsa, sig, recovered) != 0) return -1;
    static const unsigned char want_prefix[15] = {
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E,
        0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14
    };
    int pos = klen - 20 - 15;
    if (recovered[0] != 0x00 || recovered[1] != 0x01 ||
        recovered[pos - 1] != 0x00 ||
        memcmp(recovered + pos, want_prefix, 15) != 0 ||
        memcmp(recovered + pos + 15, token, 20) != 0)
        return -1;
    return 0;
}
static void mpi_write_le(const mbedtls_mpi *v, unsigned char *out, int len) {
    unsigned char be[512];
    memset(be, 0, sizeof(be));
    mbedtls_mpi_write_binary(v, be + (sizeof(be) - len), len);
    for (int i = 0; i < len; i++) out[i] = be[sizeof(be) - 1 - i];
}
static void put_le32(unsigned char *p, unsigned int v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
    p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
/* 524-byte android_pubkey struct: words, n0inv, modulus LE,
   R^2 mod n LE, exponent. Returns length or -1. */
static int adb_pubkey_binary(unsigned char *out, int cap) {
    if (cap < 524) return -1;
    mbedtls_rsa_context *rsa = mbedtls_pk_rsa(g_adb_pk);
    if (!rsa) return -1;
    mbedtls_mpi N, E, two32, nmod, inv, n0inv, r2;
    mbedtls_mpi_init(&N); mbedtls_mpi_init(&E);
    mbedtls_mpi_init(&two32); mbedtls_mpi_init(&nmod);
    mbedtls_mpi_init(&inv); mbedtls_mpi_init(&n0inv);
    mbedtls_mpi_init(&r2);
    int rc = -1;
    if (mbedtls_rsa_export(rsa, &N, NULL, NULL, NULL, &E) != 0) goto done;
    if (mbedtls_mpi_lset(&two32, 1) != 0 ||
        mbedtls_mpi_shift_l(&two32, 32) != 0) goto done;
    if (mbedtls_mpi_mod_mpi(&nmod, &N, &two32) != 0) goto done;
    if (mbedtls_mpi_inv_mod(&inv, &nmod, &two32) != 0) goto done;
    if (mbedtls_mpi_sub_mpi(&n0inv, &two32, &inv) != 0) goto done;
    if (mbedtls_mpi_mod_mpi(&n0inv, &n0inv, &two32) != 0) goto done;
    if (mbedtls_mpi_lset(&r2, 1) != 0 ||
        mbedtls_mpi_shift_l(&r2, 4096) != 0 ||
        mbedtls_mpi_mod_mpi(&r2, &r2, &N) != 0) goto done;
    put_le32(out, 64);
    mpi_write_le(&n0inv, out + 4, 4);
    mpi_write_le(&N, out + 8, 256);
    mpi_write_le(&r2, out + 264, 256);
    mpi_write_le(&E, out + 520, 4);
    rc = 524;
done:
    mbedtls_mpi_free(&N); mbedtls_mpi_free(&E);
    mbedtls_mpi_free(&two32); mbedtls_mpi_free(&nmod);
    mbedtls_mpi_free(&inv); mbedtls_mpi_free(&n0inv);
    mbedtls_mpi_free(&r2);
    return rc;
}
static void adb_update_fingerprint(void) {
    unsigned char pub[524], digest[16];
    g_adb_fingerprint[0] = 0;
    if (adb_pubkey_binary(pub, sizeof(pub)) != 524) return;
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
    if (!md || mbedtls_md(md, pub, 524, digest) != 0) return;
    int o = 0;
    for (int i = 0; i < 16; i++)
        o += snprintf(g_adb_fingerprint + o,
                      sizeof(g_adb_fingerprint) - o,
                      i ? ":%02X" : "%02X", digest[i]);
}
/* File: magic "CCADBKP1" + u32 LE der_len + PKCS#1/PKCS#8 DER.
   Single file so priv/pub can never be half-written/mismatched. */
static int adb_key_save(void) {
    unsigned char der[4096];
    int n = mbedtls_pk_write_key_der(&g_adb_pk, der, sizeof(der));
    if (n <= 0) { boot_log("adb key der write rc=%d", n); return -1; }
    unsigned char *derp = der + sizeof(der) - n;
    sceIoMkdir(DATA_DIR, 0777);
    SceUID fd = sceIoOpen(ADB_KEYPAIR_TMP_PATH,
                          SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0600);
    if (fd < 0) { boot_log("adb key tmp open rc=0x%08x", fd); return -1; }
    unsigned char hdr[12];
    memcpy(hdr, "CCADBKP1", 8);
    put_le32(hdr + 8, (unsigned int)n);
    int ok = sceIoWrite(fd, hdr, 12) == 12 &&
             sceIoWrite(fd, derp, n) == n;
    sceIoClose(fd); /* flushed/closed before first use (commit lesson) */
    if (!ok) { boot_log("adb key tmp write failed"); return -1; }
    sceIoRemove(ADB_KEYPAIR_PATH);
    int r = sceIoRename(ADB_KEYPAIR_TMP_PATH, ADB_KEYPAIR_PATH);
    boot_log("adb key saved (rename rc=0x%08x, der_len=%d)", r, n);
    return r < 0 ? -1 : 0;
}
static int adb_key_load_file(void) {
    SceUID fd = sceIoOpen(ADB_KEYPAIR_PATH, SCE_O_RDONLY, 0);
    if (fd < 0) return -1;
    static unsigned char buf[8192];
    int total = 0, r;
    while (total < (int)sizeof(buf) &&
           (r = sceIoRead(fd, buf + total, sizeof(buf) - total)) > 0)
        total += r;
    sceIoClose(fd);
    if (total < 12 || memcmp(buf, "CCADBKP1", 8) != 0) {
        boot_log("adb key file bad magic/len=%d", total);
        return -2;
    }
    unsigned int der_len = buf[8] | (buf[9] << 8) |
                           ((unsigned int)buf[10] << 16) |
                           ((unsigned int)buf[11] << 24);
    if (der_len == 0 || 12 + (int)der_len > total) {
        boot_log("adb key file bad der_len=%u total=%d", der_len, total);
        return -2;
    }
    mbedtls_pk_init(&g_adb_pk);
    r = mbedtls_pk_parse_key(&g_adb_pk, buf + 12, der_len,
                             NULL, 0, adb_rng, NULL);
    if (r != 0) {
        boot_log("adb key parse rc=-0x%04x", -r);
        mbedtls_pk_free(&g_adb_pk);
        return -2;
    }
    return 0;
}
/* Load the persistent identity; generate ONCE if absent (or loudly
   regenerate if corrupt -- that re-prompts on every TV, so it is
   logged). create=0 never generates (Settings display only). */
static int g_adb_key_probe_done = 0; /* Settings display probe cache */
static int adb_key_ensure(int create) {
    if (g_adb_key_loaded) return 0;
    if (!create && g_adb_key_probe_done) return -1;
    int r = adb_key_load_file();
    if (r == 0) {
        if (adb_self_check() == 0) {
            g_adb_key_loaded = 1;
            adb_update_fingerprint();
            boot_log("adb key loaded, fingerprint %s", g_adb_fingerprint);
            return 0;
        }
        boot_log("adb key SELF-CHECK FAILED - identity unusable");
        mbedtls_pk_free(&g_adb_pk);
        r = -2;
    }
    if (!create) { g_adb_key_probe_done = 1; return -1; }
    if (r == -2)
        boot_log("adb key corrupt/mismatched - REGENERATING "
                 "(TVs will re-prompt Allow once)");
    set_status("Creating ADB key (one time, a few seconds)...");
    draw_screen();
    mbedtls_pk_init(&g_adb_pk);
    if (mbedtls_pk_setup(&g_adb_pk,
            mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) != 0) {
        boot_log("adb key pk_setup failed");
        return -1;
    }
    long long t0 = now_ms();
    r = mbedtls_rsa_gen_key(mbedtls_pk_rsa(g_adb_pk), adb_rng, NULL,
                            2048, 65537);
    boot_log("adb rsa gen_key rc=%d in %lldms", r, now_ms() - t0);
    if (r != 0 || adb_self_check() != 0) {
        boot_log("adb key generation/self-check failed");
        mbedtls_pk_free(&g_adb_pk);
        return -1;
    }
    if (adb_key_save() < 0) {
        /* Still usable this session, but would re-prompt next launch:
           say so instead of silently regenerating forever. */
        set_status("ADB key could not be saved - check ux0 space");
    }
    g_adb_key_loaded = 1;
    adb_update_fingerprint();
    boot_log("adb key ready, fingerprint %s", g_adb_fingerprint);
    return 0;
}
static void adb_close(void) {
    if (g_adb_sock >= 0) sceNetSocketClose(g_adb_sock);
    if (g_adb_epoll >= 0) sceNetEpollDestroy(g_adb_epoll);
    g_adb_epoll = -1;
    g_adb_sock = -1;
    g_adb_dev = -1;
    g_adb_rlen = 0;
    g_adb_shell_local = g_adb_shell_remote = 0;
    g_adb_shell_ready = 1; g_adb_shell_sent_ms = 0;
    g_adb_keyq_n = 0; g_adb_keyq_dev = -1;
}
static int adb_send_packet(unsigned int cmd, unsigned int arg0,
                           unsigned int arg1, const void *payload,
                           int len) {
    unsigned char hdr[24];
    unsigned int sum = 0;
    const unsigned char *p = (const unsigned char *)payload;
    for (int i = 0; i < len; i++) sum += p[i];
    put_le32(hdr, cmd); put_le32(hdr + 4, arg0);
    put_le32(hdr + 8, arg1); put_le32(hdr + 12, (unsigned int)len);
    put_le32(hdr + 16, sum); put_le32(hdr + 20, cmd ^ 0xFFFFFFFFu);
    if (send_all(g_adb_sock, hdr, 24) < 0) return -1;
    if (len > 0 && send_all(g_adb_sock, payload, len) < 0) return -1;
    return 0;
}
static unsigned int get_le32(const unsigned char *p) {
    return p[0] | (p[1] << 8) | ((unsigned int)p[2] << 16) |
           ((unsigned int)p[3] << 24);
}
/* Read exactly n stream bytes before deadline; draws pairing-wait
   frames + Circle-cancels while waiting (prompt wait only). */
static int adb_read_exact(unsigned char *out, int n, long long deadline,
                          const char *wait_label) {
    int got = 0;
    SceCtrlData pad0; memset(&pad0, 0, sizeof(pad0));
    sceCtrlPeekBufferPositive(0, &pad0, 1);
    int circle_was = (pad0.buttons & SCE_CTRL_CIRCLE) != 0;
    long long last_draw = 0;
    set_timeouts(g_adb_sock, 200);
    while (got < n) {
        if (g_adb_rlen > 0) {
            int take = g_adb_rlen < n - got ? g_adb_rlen : n - got;
            memcpy(out + got, g_adb_rbuf, take);
            memmove(g_adb_rbuf, g_adb_rbuf + take, g_adb_rlen - take);
            g_adb_rlen -= take;
            got += take;
            continue;
        }
        if (now_ms() >= deadline) return -1;
        int r = sceNetRecv(g_adb_sock, g_adb_rbuf,
                           sizeof(g_adb_rbuf), 0);
        if (r > 0) { g_adb_rlen = r; continue; }
        if (r == 0) return -1; /* closed */
        if (wait_label) {
            SceCtrlData pad; memset(&pad, 0, sizeof(pad));
            sceCtrlPeekBufferPositive(0, &pad, 1);
            int down = (pad.buttons & SCE_CTRL_CIRCLE) != 0;
            if (down && !circle_was) return -2; /* cancelled */
            circle_was = down;
            if (now_ms() - last_draw > 500) {
                last_draw = now_ms();
                long long left = (deadline - now_ms()) / 1000;
                set_status("%s %llds (Circle cancels)",
                           wait_label, left < 0 ? 0 : left);
                theme_anim_pump();
                draw_screen();
            }
        }
    }
    return 0;
}
/* Receive one ADB packet. Payload malloc'd (caller frees), capped;
   oversized payloads are drained and truncated. */
static int adb_recv_packet(unsigned int *cmd, unsigned int *arg0,
                           unsigned int *arg1, unsigned char **payload,
                           int *plen, long long deadline,
                           const char *wait_label) {
    unsigned char hdr[24];
    *payload = NULL; *plen = 0;
    int r = adb_read_exact(hdr, 24, deadline, wait_label);
    if (r < 0) return r;
    *cmd = get_le32(hdr); *arg0 = get_le32(hdr + 4);
    *arg1 = get_le32(hdr + 8);
    unsigned int len = get_le32(hdr + 12);
    if (get_le32(hdr + 20) != (*cmd ^ 0xFFFFFFFFu)) {
        boot_log("adb bad magic cmd=0x%08x", *cmd);
        return -1;
    }
    if (len > 1024 * 1024) {
        boot_log("adb implausible payload len=%u cmd=0x%08x", len, *cmd);
        return -1;
    }
    int keep = len > 65536 ? 65536 : (int)len;
    unsigned char *buf = malloc(keep + 1);
    if (!buf) return -1;
    if (keep > 0 &&
        adb_read_exact(buf, keep, deadline, wait_label) < 0) {
        free(buf); return -1;
    }
    /* drain any truncated remainder */
    unsigned int left = len - keep;
    while (left > 0) {
        unsigned char sink[4096];
        int chunk = left > sizeof(sink) ? (int)sizeof(sink) : (int)left;
        if (adb_read_exact(sink, chunk, deadline, wait_label) < 0) {
            free(buf); return -1;
        }
        left -= chunk;
    }
    buf[keep] = 0;
    *payload = buf; *plen = keep;
    return 0;
}
/* Connect + AUTH handshake. Status/log narrate each stage so a
   repeat prompt is diagnosable from boot.log alone. */
/* A reused socket is only trusted if the kernel still thinks it
   is connected: TV sleep / adbd restart / Wi-Fi drop leaves a
   half-open socket that passes "sock >= 0" and then fails on the
   first send. SO_ERROR + epoll HUP/ERR catch most of those. */
static int adb_socket_alive(void) {
    if (g_adb_sock < 0) return 0;
    int soerr = 0; unsigned int el = sizeof(soerr);
    if (sceNetGetsockopt(g_adb_sock, SCE_NET_SOL_SOCKET,
                         SCE_NET_SO_ERROR, &soerr, &el) >= 0 && soerr) {
        boot_log("adb stale socket so_error=0x%08x - closing", soerr);
        return 0;
    }
    if (g_adb_epoll >= 0) {
        SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
        if (sceNetEpollWait(g_adb_epoll, &ev, 1, 0) > 0 &&
            (ev.events & (SCE_NET_EPOLLERR | SCE_NET_EPOLLHUP)) &&
            !(ev.events & SCE_NET_EPOLLIN)) {
            boot_log("adb stale socket epoll=0x%x - closing",
                     ev.events);
            return 0;
        }
    }
    return 1;
}
static int adb_connect_once(int idx, int attempt) {
    Device *d = &g_devs[idx];
    if (g_adb_dev == idx && g_adb_sock >= 0) {
        if (adb_socket_alive()) return 0;
        adb_close();
    } else adb_close();
    if (adb_key_ensure(1) < 0) {
        adb_status("ADB key unavailable - see boot.log");
        return -1;
    }
    boot_log("adb connect %s (%s) %s:%d fingerprint=%s",
             d->name, PLATFORM_NAMES[d->platform], d->ip, ADB_PORT,
             g_adb_fingerprint);
    adb_status("Connecting to %s (ADB)...", d->name);
    if (!g_adb_sig_only) draw_screen();
    int s = tcp_connect_once_rcv(d->ip, ADB_PORT, g_adb_sig_only ? 3500 : 3000, 0); /* wrapper retries whole handshake */
    if (s < 0) {
        boot_log("adb tcp failed stage=%d err=0x%08x",
                 g_net_last_stage, g_net_last_err);
        adb_status("%s unreachable (ADB) - TV on? ADB debugging on? "
                   "stage %d err 0x%08x", d->name,
                   g_net_last_stage, g_net_last_err);
        return -1;
    }
    g_adb_sock = s;
    g_adb_rlen = 0;
    static const char cnxn[] = "host::couchcommander";
    if (adb_send_packet(ADB_CMD_CNXN, 0x01000000u, 256 * 1024,
                        cnxn, sizeof(cnxn)) < 0) { /* incl. NUL */
        boot_log("adb CNXN send failed attempt=%d stage=%d "
                 "errno=0x%08x", attempt, g_net_last_stage,
                 g_net_last_err);
        adb_close();
        adb_status("ADB handshake failed sending CNXN "
                   "(stage %d err 0x%08x)", g_net_last_stage,
                   g_net_last_err);
        return -1;
    }
    boot_log("adb CNXN sent");
    long long deadline = now_ms() + (g_adb_sig_only ? 6000 : 60000);
    int auth_rounds = 0, sent_pubkey = 0, sent_sig = 0;
    const char *path = "no-auth";
    while (now_ms() < deadline) {
        unsigned int cmd, a0, a1;
        unsigned char *payload; int plen;
        const char *wait = sent_pubkey
            ? "On TV: tick Always allow, then Allow - waiting"
            : NULL;
        int r = adb_recv_packet(&cmd, &a0, &a1, &payload, &plen,
                                deadline, wait);
        if (r == -2) {
            boot_log("adb handshake cancelled by user");
            adb_close();
            adb_status("ADB pairing cancelled");
            return -1;
        }
        if (r < 0) {
            boot_log("adb handshake recv failed attempt=%d rounds=%d "
                     "pubkey=%d errno=0x%08x", attempt, auth_rounds,
                     sent_pubkey, net_errno());
            adb_close();
            adb_status(sent_pubkey
                ? "No Allow on TV - wake it, tick Always allow, retry"
                : "%s ADB handshake timed out - TV awake?", d->name);
            return -1;
        }
        if (cmd == ADB_CMD_CNXN) {
            boot_log("adb CNXN from TV path=%s banner=%.48s",
                     path, payload ? (char *)payload : "");
            free(payload);
            g_adb_dev = idx;
            set_timeouts(g_adb_sock, 20000);
            { int one = 1; /* small packets: kill Nagle delay */
              sceNetSetsockopt(g_adb_sock, SCE_NET_IPPROTO_TCP,
                               SCE_NET_TCP_NODELAY, &one, sizeof(one)); }
            g_adb_epoll = sceNetEpollCreate("cc-adb", 0);
            if (g_adb_epoll >= 0) {
                SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
                ev.events = SCE_NET_EPOLLIN; ev.data.fd = g_adb_sock;
                sceNetEpollControl(g_adb_epoll, SCE_NET_EPOLL_CTL_ADD,
                                   g_adb_sock, &ev);
            }
            adb_status(sent_pubkey ? "Paired with %s" :
                       "Connected to %s", d->name);
            return 0;
        }
        if (cmd == ADB_CMD_AUTH && a0 == 1) {
            auth_rounds++;
            boot_log("adb AUTH token round=%d len=%d sig_sent=%d "
                     "pubkey_sent=%d", auth_rounds, plen, sent_sig,
                     sent_pubkey);
            if (auth_rounds > 4) {
                free(payload);
                boot_log("adb AUTH rounds exceeded");
                adb_close();
                adb_status("ADB auth looping - revoke USB debugging "
                           "authorizations on TV, then retry");
                return -1;
            }
            if (!sent_sig) {
                /* Signature FIRST, always. */
                unsigned char sig[512];
                int slen = adb_sign_token(payload, plen, sig,
                                          sizeof(sig));
                free(payload);
                if (slen < 0) {
                    boot_log("adb sign token failed");
                    adb_close();
                    adb_status("ADB signing failed - see boot.log");
                    return -1;
                }
                if (adb_send_packet(ADB_CMD_AUTH, 2, 0, sig, slen) < 0) {
                    adb_close();
                    adb_status("ADB signature send failed");
                    return -1;
                }
                sent_sig = 1;
                path = "signature (no prompt)";
                boot_log("adb signature sent (%d bytes)", slen);
            } else if (g_adb_sig_only) {
                free(payload);
                boot_log("adb sig-only probe: signature not accepted, aborting (no prompt)");
                adb_close();
                adb_status("%s not authorized for ADB probe", d->name);
                return -1;
            } else if (!sent_pubkey) {
                /* Second token: signature not recognized -> public
                   key, TV shows Allow prompt. */
                free(payload);
                unsigned char pub[524];
                if (adb_pubkey_binary(pub, sizeof(pub)) != 524) {
                    adb_close();
                    adb_status("ADB public key build failed");
                    return -1;
                }
                char b64[720];
                b64_encode(pub, 524, b64);
                char body[800];
                int blen = snprintf(body, sizeof(body),
                                    "%s couchcommander@vita", b64) + 1;
                if (adb_send_packet(ADB_CMD_AUTH, 3, 0, body, blen) < 0) {
                    adb_close();
                    adb_status("ADB public key send failed");
                    return -1;
                }
                sent_pubkey = 1;
                sent_sig = 0; /* re-sign fresh token after prompt */
                path = "public key + Allow prompt";
                boot_log("adb public key sent - waiting for Allow "
                         "on TV (fingerprint %s)", g_adb_fingerprint);
                adb_status("On TV: tick Always allow, then Allow");
                draw_screen();
            } else {
                /* Post-prompt re-challenge: sign again. */
                unsigned char sig[512];
                int slen = adb_sign_token(payload, plen, sig,
                                          sizeof(sig));
                free(payload);
                if (slen < 0 ||
                    adb_send_packet(ADB_CMD_AUTH, 2, 0, sig, slen) < 0) {
                    adb_close();
                    adb_status("ADB re-sign after prompt failed");
                    return -1;
                }
                sent_sig = 1;
                boot_log("adb post-prompt signature sent");
            }
            continue;
        }
        boot_log("adb unexpected packet cmd=0x%08x a0=%u a1=%u len=%d",
                 cmd, a0, a1, plen);
        free(payload);
    }
    boot_log("adb handshake deadline exceeded rounds=%d pubkey=%d",
             auth_rounds, sent_pubkey);
    adb_close();
    adb_status("ADB pairing timed out - wake TV, Allow, retry");
    return -1;
}

/* FireOS ADB self-heal (v01.42). Hardware: home probe kept timing
   out "stage 3 err 0" against the saved IP. Fire TVs move under
   DHCP and adbd drops the first SYN after sleep, so a saved-IP
   timeout is not proof the TV is gone. Scan the /24 for open :5555
   (parallel, ~0.6s), then identity-verify each candidate with a
   signature-only connect: only the TV that already trusts our key
   completes AUTH, and sig-only can never pop an Allow prompt on a
   stranger's TV. On a verified hit at a new IP, update + save it.
   If exactly one candidate is open but unverified (never paired),
   adopt its IP so the caller's full connect can pair there.
   Returns 1 = connected (socket live), 0 = IP adopted, retry full
   connect, -1 = nothing found. Probe calls throttled to 60s/device
   so the 30s home sweep cannot scan-storm; pad opens force it. */
/* Aggressive FireOS wake probe (v01.46): 3 parallel SYNs to
   :5555 staggered 150ms. adbd after sleep drops first SYN;
   parallel probes nudge it awake before sig handshake. */
static void adb_parallel_wake_probe(const char *ip) {
    int socks[3] = {-1,-1,-1};
    for (int i = 0; i < 3; i++) {
        int sk = sceNetSocket("cc-adb-wake", SCE_NET_AF_INET,
                              SCE_NET_SOCK_STREAM, SCE_NET_IPPROTO_TCP);
        if (sk < 0) continue;
        int one = 1;
        sceNetSetsockopt(sk, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO,
                         &one, sizeof(one));
        SceNetSockaddrIn a; fill_addr(&a, ip, ADB_PORT);
        sceNetConnect(sk, (SceNetSockaddr *)&a, sizeof(a));
        socks[i] = sk;
        sceKernelDelayThread(150 * 1000);
    }
    sceKernelDelayThread(500 * 1000);
    for (int i = 0; i < 3; i++)
        if (socks[i] >= 0) sceNetSocketClose(socks[i]);
    boot_log("adb parallel wake probe x3 -> %s:5555", ip);
}
static long long g_adb_rediscover_ms[MAX_DEVICES];
static int adb_rediscover(int idx, int force) {
    Device *d = &g_devs[idx];
    if (!g_local_ip[0] || !g_net_ready) return -1;
    long long now = now_ms();
    if (!force && g_adb_rediscover_ms[idx] &&
        now - g_adb_rediscover_ms[idx] < 20000) return -1;
    g_adb_rediscover_ms[idx] = now;
    char prefix[48]; copy_str(prefix, sizeof(prefix), g_local_ip);
    char *dot = strrchr(prefix, '.'); if (!dot) return -1; *dot = 0;
    char cand[8][48]; int ncand = 0;
    boot_log("adb rediscover %s old_ip=%s scan %s.0/24:5555",
             d->name, d->ip, prefix);
    for (int base = 1; base <= 254 && ncand < 8; base += 128) {
        int socks[128]; char ips[128][48]; int ns = 0;
        int eid = sceNetEpollCreate("cc-adb-scan", 0);
        for (int i = 0; i < 128 && base + i <= 254; i++) {
            snprintf(ips[ns], sizeof(ips[ns]), "%s.%d", prefix, base + i);
            if (!strcmp(ips[ns], g_local_ip)) continue;
            int sk = sceNetSocket("cc-adb-scan", SCE_NET_AF_INET,
                                  SCE_NET_SOCK_STREAM, SCE_NET_IPPROTO_TCP);
            if (sk < 0) continue;
            int one = 1;
            sceNetSetsockopt(sk, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO,
                             &one, sizeof(one));
            SceNetSockaddrIn a; fill_addr(&a, ips[ns], ADB_PORT);
            sceNetConnect(sk, (SceNetSockaddr *)&a, sizeof(a));
            if (eid >= 0) {
                SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
                ev.events = SCE_NET_EPOLLOUT | SCE_NET_EPOLLERR |
                            SCE_NET_EPOLLHUP;
                ev.data.fd = sk;
                sceNetEpollControl(eid, SCE_NET_EPOLL_CTL_ADD, sk, &ev);
            }
            socks[ns++] = sk;
        }
        int done[128] = {0};
        long long deadline = now_ms() + 900;
        while (now_ms() < deadline && eid >= 0) {
            SceNetEpollEvent evs[128];
            int n = sceNetEpollWait(eid, evs, 128, 100);
            for (int i = 0; i < n; i++) {
                for (int j = 0; j < ns; j++) {
                    if (done[j] || evs[i].data.fd != socks[j]) continue;
                    done[j] = 1;
                    int err = 1; unsigned int el = sizeof(err);
                    sceNetGetsockopt(socks[j], SCE_NET_SOL_SOCKET,
                                     SCE_NET_SO_ERROR, &err, &el);
                    /* v01.46: pending connects report SO_ERROR=0
                       on Vita (v01.44 discovery bug) -- require
                       getpeername success so only truly open
                       :5555 sockets count as candidates. */
                    SceNetSockaddrIn pa; unsigned int pl = sizeof(pa);
                    int peer_ok = sceNetGetpeername(
                        socks[j], (SceNetSockaddr *)&pa, &pl) >= 0;
                    if ((evs[i].events & SCE_NET_EPOLLOUT) &&
                        !(evs[i].events & (SCE_NET_EPOLLERR |
                                           SCE_NET_EPOLLHUP)) &&
                        err == 0 && peer_ok && ncand < 8) {
                        copy_str(cand[ncand], 48, ips[j]); ncand++;
                        boot_log("adb rediscover candidate %s:5555 open",
                                 ips[j]);
                    }
                }
            }
        }
        for (int i = 0; i < ns; i++) sceNetSocketClose(socks[i]);
        if (eid >= 0) sceNetEpollDestroy(eid);
    }
    if (!ncand) {
        boot_log("adb rediscover: no :5555 open (TV off/deep sleep or "
                 "ADB debugging off)");
        return -1;
    }
    char old_ip[48]; copy_str(old_ip, sizeof(old_ip), d->ip);
    int was_sig = g_adb_sig_only;
    g_adb_sig_only = 1;
    for (int i = 0; i < ncand; i++) {
        copy_str(d->ip, sizeof(d->ip), cand[i]);
        if (adb_connect_once(idx, 1) == 0 ||
            (sceKernelDelayThread(700 * 1000),
             adb_connect_once(idx, 2) == 0)) {
            g_adb_sig_only = was_sig;
            if (strcmp(old_ip, cand[i])) {
                boot_log("adb rediscover: %s IP %s -> %s (key verified)",
                         d->name, old_ip, cand[i]);
                save_config();
                if (!was_sig)
                    set_status("%s found at %s - reconnected",
                               d->name, cand[i]);
            } else
                boot_log("adb rediscover: %s answered at saved IP %s "
                         "on retry (first SYN dropped)", d->name, cand[i]);
            return 1;
        }
    }
    g_adb_sig_only = was_sig;
    if (ncand == 1 && strcmp(old_ip, cand[0])) {
        copy_str(d->ip, sizeof(d->ip), cand[0]);
        save_config();
        boot_log("adb rediscover: adopting sole candidate %s -> %s "
                 "(unverified, pairing may be needed)",
                 old_ip, cand[0]);
        return 0;
    }
    copy_str(d->ip, sizeof(d->ip), old_ip);
    boot_log("adb rediscover: %d candidates, none verified our key",
             ncand);
    return -1;
}
/* Robust connect: up to 3 handshake attempts with backoff.
   adbd on Fire TV drops/refuses the first connection after sleep,
   after a previous half-open socket, or while it is still tearing
   down the last session -- a single attempt surfaced that as
   "ADB handshake failed sending CNXN" even though the TV was fine
   seconds later. Retrying is safe: signature-first AUTH means no
   Allow prompt can repeat, and each attempt starts from a fully
   closed socket. Cancel (Circle during pairing wait) is final. */
static int adb_connect(int idx) {
    if (g_adb_dev == idx && g_adb_sock >= 0 && adb_socket_alive())
        return 0;
    /* v01.67: power probe runs on a worker; never race it for
       the shared ADB state. User-initiated connect during a
       probe fails fast with a status instead of corrupting. */
    if (g_adb_probe_busy &&
        sceKernelGetThreadId() != g_adb_probe_thid) {
        set_status("Checking %s power - try again in a moment",
                   g_devs[idx].name);
        return -1;
    }
    if (g_adb_sig_only) {
        /* v01.46: Fire TV No reply persisted on home open. adbd
           after sleep drops first SYN and answers slowly, so
           one 2.2s attempt settled amber prematurely. Try saved
           IP twice (3.5s TCP / 6s handshake each), then
           rediscovery self-heal, then one more saved-IP try. */
        if (g_devs[idx].mac[0]) wol_send(g_devs[idx].mac);
        adb_parallel_wake_probe(g_devs[idx].ip);
        if (adb_connect_once(idx, 1) == 0) return 0;
        sceKernelDelayThread(800 * 1000);
        adb_parallel_wake_probe(g_devs[idx].ip);
        if (adb_connect_once(idx, 2) == 0) return 0;
        if (g_devs[idx].mac[0]) wol_send(g_devs[idx].mac);
        if (adb_rediscover(idx, 0) == 1) return 0;
        sceKernelDelayThread(800 * 1000);
        adb_parallel_wake_probe(g_devs[idx].ip);
        if (adb_connect_once(idx, 3) == 0) return 0;
        sceKernelDelayThread(1200 * 1000);
        return adb_connect_once(idx, 4) == 0 ? 0 : -1;
    }
    for (int attempt = 1; attempt <= 3; attempt++) {
        if (adb_connect_once(idx, attempt) == 0) return 0;
        /* Pairing-cancel / auth-loop statuses are user-actionable
           finals; don't hammer the TV behind them. */
        if (strstr(g_status, "cancelled") ||
            strstr(g_status, "auth looping") ||
            strstr(g_status, "key unavailable") ||
            strstr(g_status, "signing failed") ||
            strstr(g_status, "public key build") ||
            strstr(g_status, "timed out") ||
            strstr(g_status, "No Allow"))
            return -1;
        if (attempt < 3) {
            boot_log("adb connect attempt %d failed - retrying", attempt);
            adb_status("Retrying ADB connection to %s (%d/3)...",
                       g_devs[idx].name, attempt + 1);
            draw_screen();
            sceKernelDelayThread(attempt * 450 * 1000);
        }
    }
    boot_log("adb connect failed after 3 attempts last_status=%s",
             g_status);
    /* Pad open is user intent: force rediscovery. Verified hit =
       connected; adopted sole candidate = one full pairing attempt
       at the new IP. */
    int rd = adb_rediscover(idx, 1);
    if (rd == 1) return 0;
    if (rd == 0 && adb_connect_once(idx, 1) == 0) return 0;
    if (rd >= 0)
        adb_status("%s unreachable (ADB) at %s - TV on? ADB debugging on?",
                   g_devs[idx].name, g_devs[idx].ip);
    return -1;
}
/* One shell command on the authenticated connection. Output (if
   wanted) collected up to cap-1. Returns 0 on clean CLSE. */
static int adb_shell_once(int idx, const char *cmd,
                          char *out, int cap) {
    if (out && cap > 0) out[0] = 0;
    if (adb_connect(idx) < 0) return -1;
    unsigned int local = g_adb_local_id++;
    if (g_adb_local_id == 0) g_adb_local_id = 1;
    char dest[1024];
    int dlen = snprintf(dest, sizeof(dest), "shell:%s", cmd) + 1;
    if (dlen > (int)sizeof(dest)) return -1;
    /* Log the verb only: typed text stays out of boot.log. */
    char verb[32];
    snprintf(verb, sizeof(verb), "%s", cmd);
    char *sp = strchr(verb, ' '); if (sp) *sp = 0;
    boot_log("adb shell %s (local=%u, cmd_len=%d)", verb, local,
             (int)strlen(cmd));
    if (adb_send_packet(ADB_CMD_OPEN, local, 0, dest, dlen) < 0) {
        boot_log("adb OPEN send failed errno=0x%08x", net_errno());
        return -1;
    }
    unsigned int remote = 0;
    int out_len = 0, opened = 0;
    long long deadline = now_ms() + 15000;
    while (now_ms() < deadline) {
        unsigned int c, a0, a1;
        unsigned char *payload; int plen;
        if (adb_recv_packet(&c, &a0, &a1, &payload, &plen,
                            deadline, NULL) < 0) {
            boot_log("adb shell recv failed verb=%s opened=%d "
                     "errno=0x%08x", verb, opened, net_errno());
            return -1;
        }
        if (a1 != local && c != ADB_CMD_CNXN) {
            /* Stale channel traffic: ack WRTE so adbd doesn't stall. */
            if (c == ADB_CMD_WRTE)
                adb_send_packet(ADB_CMD_OKAY, a1, a0, NULL, 0);
            free(payload);
            continue;
        }
        if (c == ADB_CMD_OKAY) {
            remote = a0;
            opened = 1;
            free(payload);
        } else if (c == ADB_CMD_WRTE) {
            remote = a0;
            opened = 1;
            if (out && cap > 1 && plen > 0) {
                int take = plen < cap - 1 - out_len
                               ? plen : cap - 1 - out_len;
                if (take > 0) {
                    memcpy(out + out_len, payload, take);
                    out_len += take;
                    out[out_len] = 0;
                }
            }
            free(payload);
            if (adb_send_packet(ADB_CMD_OKAY, local, remote,
                                NULL, 0) < 0)
                return -1;
        } else if (c == ADB_CMD_CLSE) {
            free(payload);
            adb_send_packet(ADB_CMD_CLSE, local, a0, NULL, 0);
            boot_log("adb shell %s done opened=%d out_len=%d",
                     verb, opened, out_len);
            return opened ? 0 : -1;
        } else {
            boot_log("adb shell unexpected cmd=0x%08x", c);
            free(payload);
        }
    }
    boot_log("adb shell %s deadline exceeded", verb);
    return -1;
}
/* Reused-connection failure: close, reconnect fresh ONCE, retry. */
static int adb_shell(int idx, const char *cmd, char *out, int cap) {
    int reused = (g_adb_dev == idx && g_adb_sock >= 0);
    if (adb_shell_once(idx, cmd, out, cap) == 0) return 0;
    if (!reused) { adb_close(); return -1; }
    boot_log("adb reused connection failed - reconnecting once");
    adb_close();
    if (adb_shell_once(idx, cmd, out, cap) == 0) return 0;
    adb_close();
    return -1;
}
/* Nonblocking drain of shell-channel traffic (OKAY acks, shell
   prompt/output WRTE, CLSE). Parses only complete packets from
   the shared stream buffer; partial packets stay buffered for
   adb_read_exact. Never blocks the UI. */
static void adb_pump(void) {
    if (g_adb_sock < 0 || g_adb_epoll < 0) return;
    for (int iter = 0; iter < 8; iter++) {
        SceNetEpollEvent ev;
        if (sceNetEpollWait(g_adb_epoll, &ev, 1, 0) <= 0) break;
        if (g_adb_rlen >= (int)sizeof(g_adb_rbuf)) break;
        int r = sceNetRecv(g_adb_sock, g_adb_rbuf + g_adb_rlen,
                           sizeof(g_adb_rbuf) - g_adb_rlen, 0);
        if (r == 0) { boot_log("adb pump: connection closed by TV"); adb_close(); return; }
        if (r < 0) {
            int e = net_errno();
            if (e != SCE_NET_EAGAIN && e != SCE_NET_EWOULDBLOCK &&
                e != SCE_NET_EINPROGRESS) {
                boot_log("adb pump: recv errno=0x%08x - closing", e);
                adb_close();
                return;
            }
            break;
        }
        g_adb_rlen += r;
    }
    while (g_adb_rlen >= 24) {
        unsigned int cmd = get_le32(g_adb_rbuf);
        unsigned int a0 = get_le32(g_adb_rbuf + 4);
        unsigned int a1 = get_le32(g_adb_rbuf + 8);
        unsigned int len = get_le32(g_adb_rbuf + 12);
        if (len > 1024 * 1024) { boot_log("adb pump: bad len, closing"); adb_close(); return; }
        if (g_adb_rlen < 24 + (int)len) break; /* partial: wait */
        if (cmd == ADB_CMD_OKAY && a1 == g_adb_shell_local)
            g_adb_shell_ready = 1;
        else if (cmd == ADB_CMD_WRTE)
            adb_send_packet(ADB_CMD_OKAY, a1, a0, NULL, 0);
        else if (cmd == ADB_CMD_CLSE && a1 == g_adb_shell_local) {
            g_adb_shell_local = g_adb_shell_remote = 0;
            boot_log("adb shell channel closed by TV (will reopen)");
        }
        int used = 24 + (int)len;
        memmove(g_adb_rbuf, g_adb_rbuf + used, g_adb_rlen - used);
        g_adb_rlen -= used;
    }
}
/* Open the persistent interactive shell once. Waits only for the
   channel OKAY (one-time), never per key. */
static int adb_shell_open(int idx) {
    if (adb_connect(idx) < 0) return -1;
    if (g_adb_shell_remote) return 0;
    long long t0 = now_ms();
    unsigned int local = g_adb_local_id++;
    if (g_adb_local_id == 0) g_adb_local_id = 1;
    if (adb_send_packet(ADB_CMD_OPEN, local, 0, "shell:", 7) < 0) return -1;
    long long deadline = now_ms() + 4000;
    while (now_ms() < deadline) {
        unsigned int c, a0, a1; unsigned char *payload; int plen;
        if (adb_recv_packet(&c, &a0, &a1, &payload, &plen, deadline, NULL) < 0)
            return -1;
        free(payload);
        if (a1 != local) {
            if (c == ADB_CMD_WRTE) adb_send_packet(ADB_CMD_OKAY, a1, a0, NULL, 0);
            continue;
        }
        if (c == ADB_CMD_OKAY || c == ADB_CMD_WRTE) {
            if (c == ADB_CMD_WRTE) adb_send_packet(ADB_CMD_OKAY, local, a0, NULL, 0);
            g_adb_shell_local = local; g_adb_shell_remote = a0; g_adb_shell_ready = 1;
            boot_log("adb persistent shell open in %lldms", now_ms() - t0);
            return 0;
        }
        if (c == ADB_CMD_CLSE) return -1;
    }
    return -1;
}
/* Queue a keycode; flushed once per frame by adb_flush_keys().
   Returns instantly - UI never waits on the TV. */
static int adb_queue_key(int idx, int code) {
    if (g_adb_dev != idx || g_adb_sock < 0) {
        /* First use / pairing: synchronous connect + shell open. */
        if (adb_shell_open(idx) < 0) return -1;
    }
    if (g_adb_keyq_dev != idx) { g_adb_keyq_n = 0; g_adb_keyq_dev = idx; }
    if (g_adb_keyq_n >= 64) return 0; /* drop excess repeats */
    if (g_adb_keyq_n == 0) g_adb_keyq_first_ms = now_ms();
    g_adb_keyq[g_adb_keyq_n++] = code;
    return 0;
}
static void adb_flush_keys(void) {
    adb_pump();
    if (g_adb_keyq_n == 0) return;
    if (!g_adb_shell_ready && g_adb_shell_remote &&
        now_ms() - g_adb_shell_sent_ms < 2000)
        return; /* wait for OKAY; queue keeps coalescing */
    int idx = g_adb_keyq_dev, n = g_adb_keyq_n;
    int codes[64]; memcpy(codes, g_adb_keyq, n * sizeof(int));
    g_adb_keyq_n = 0;
    long long t0 = now_ms();
    if (adb_shell_open(idx) < 0) {
        /* One fresh reconnect attempt, then give up loudly. */
        adb_close();
        if (adb_shell_open(idx) < 0) {
            set_status("%s ADB key failed - TV awake? ADB debugging on?",
                       g_devs[idx].name);
            return;
        }
    }
    char line[512]; int o = snprintf(line, sizeof(line), "input keyevent");
    for (int i = 0; i < n && o < (int)sizeof(line) - 8; i++)
        o += snprintf(line + o, sizeof(line) - o, " %d", codes[i]);
    line[o++] = '\n'; line[o] = 0;
    g_adb_shell_ready = 0; g_adb_shell_sent_ms = now_ms();
    if (adb_send_packet(ADB_CMD_WRTE, g_adb_shell_local,
                        g_adb_shell_remote, line, o) < 0) {
        boot_log("adb fast key WRTE failed errno=0x%08x - closing",
                 net_errno());
        adb_close();
        set_status("%s ADB key failed - TV awake? ADB debugging on?",
                   g_devs[idx].name);
        return;
    }
    /* Timing log sampled: file IO per key was part of the lag. */
    long long dt = now_ms() - t0;
    g_adb_stat_flush_ms += dt; g_adb_stat_batches++;
    if (dt > 50 || g_adb_stat_batches % 20 == 0)
        boot_log("adb keys batch=%d queue_wait=%lldms flush=%lldms "
                 "avg_flush=%lldms", n, t0 - g_adb_keyq_first_ms, dt,
                 g_adb_stat_flush_ms / g_adb_stat_batches);
}
static int adb_keycode(const char *a) {
    if (!strcmp(a, "power")) return 26;
    if (!strcmp(a, "poweron")) return 224;   /* WAKEUP */
    if (!strcmp(a, "poweroff")) return 223;  /* SLEEP */
    if (!strcmp(a, "up")) return 19;
    if (!strcmp(a, "down")) return 20;
    if (!strcmp(a, "left")) return 21;
    if (!strcmp(a, "right")) return 22;
    if (!strcmp(a, "ok")) return 23;
    if (!strcmp(a, "enter")) return 66;
    if (!strcmp(a, "back")) return 4;
    if (!strcmp(a, "home")) return 3;
    if (!strcmp(a, "menu")) return 82;
    if (!strcmp(a, "info")) return 165;
    if (!strcmp(a, "guide")) return 172;
    if (!strcmp(a, "volup")) return 24;
    if (!strcmp(a, "voldown")) return 25;
    if (!strcmp(a, "mute")) return 164;
    if (!strcmp(a, "chup")) return 166;
    if (!strcmp(a, "chdown")) return 167;
    if (!strcmp(a, "play")) return 126;
    if (!strcmp(a, "pause")) return 127;
    if (!strcmp(a, "rew")) return 89;
    if (!strcmp(a, "ff")) return 90;
    if (!strcmp(a, "stop")) return 86;
    if (!strcmp(a, "input")) return 178;
    if (!strncmp(a, "digit", 5) && a[5] >= '0' && a[5] <= '9' && !a[6])
        return 7 + (a[5] - '0');
    return -1;
}

/* ---------------- TV actions ---------------- */
static int tv_key(int idx, const char *action) {
    Device *d = &g_devs[idx];
    char buf[1024];
    if (d->platform == PL_ROKU) {
        const char *k = roku_key(action);
        if (!k) return -1;
        char path[128];
        snprintf(path, sizeof(path), "/keypress/%s", k);
        int st = 0;
        int r = http_request(d->ip, 8060, "POST", path, "", buf, sizeof(buf), &st);
        if (r < 0) { set_status("Roku unreachable at %s (stage %d err 0x%08x)", d->ip, g_net_last_stage, g_net_last_err); return -1; }
        return 0;
    }
    if (d->platform == PL_LG) {
        if (session_open(idx) < 0) return -1;
        const char *uri = lg_ssap_uri(action);
        if (uri) {
            char req[512];
            snprintf(req, sizeof(req),
                     "{\"type\":\"request\",\"id\":\"k\",\"uri\":\"%s\"}", uri);
            return ws_send_text(&g_ws, req);
        }
        const char *btn = lg_pointer_button(action);
        if (btn && g_ws_ptr.sock >= 0) {
            char m[96];
            snprintf(m, sizeof(m), "type:button\nname:%s\n\n", btn);
            return ws_send_text(&g_ws_ptr, m);
        }
        if (btn) set_status("LG pointer socket not ready yet...");
        return -1;
    }
    if (d->platform == PL_SAMSUNG) {
        if (session_open(idx) < 0) return -1;
        const char *k = samsung_key(action);
        if (!k) return -1;
        char req[384];
        snprintf(req, sizeof(req),
            "{\"method\":\"ms.remote.control\",\"params\":{\"Cmd\":\"Click\","
            "\"DataOfCmd\":\"%s\",\"Option\":\"false\","
            "\"TypeOfRemote\":\"SendRemoteKey\"}}", k);
        return ws_send_text(&g_ws, req);
    }
    if (platform_is_adb(d->platform)) {
        int code = adb_keycode(action);
        if (code < 0) return -1;
        if (adb_queue_key(idx, code) < 0) {
            if (!strstr(g_status, "ADB") && !strstr(g_status, "Allow"))
                set_status("%s ADB key failed - TV awake? ADB debugging on?",
                           d->name);
            return -1;
        }
        return 0;
    }
    return -1;
}
static void tv_power_toggle(int idx) {
    Device *d = &g_devs[idx];
    /* Network-only truth: only a definite On toggles off; Off /
       No reply / Checking all run the aggressive wake sequence. */
    if (d->power_state == PWR_ON && d->platform == PL_ROKU) {
        /* v01.23: ON worked, OFF didn't -- a single fire-and-forget
           PowerOff with no retry/fallback. Roku now runs the
           verified off sequence (fresh probe -> PowerOff -> verify
           power-mode/active-app change -> PowerOff retry -> Power
           toggle fallback -> verify; stages in Power diagnostics). */
        roku_off_start(idx);
    } else if (d->power_state == PWR_ON) {
        tv_key(idx, "poweroff");
        d->power_state = PWR_CHECKING; d->power_known = 0;
        copy_str(d->power_diag, sizeof(d->power_diag),
                 "power off sent, verifying");
        set_status("%s power off sent", d->name);
        /* verify shortly via sweep retries */
        d->power_next_try_ms = now_ms() + 1500;
        d->power_retries = 0;
    } else {
        wake_start(idx);
    }
    save_config();
}
static void tv_launch(int idx, int svc) {
    Device *d = &g_devs[idx];
    const Service *s = &SERVICES[svc];
    char buf[1024], path[256];
    if (d->platform == PL_ROKU) {
        snprintf(path, sizeof(path), "/launch/%d", s->roku_id);
        int st = 0;
        if (http_request(d->ip, 8060, "POST", path, "", buf, sizeof(buf), &st) < 0)
            set_status("Roku unreachable at %s (stage %d err 0x%08x)", d->ip, g_net_last_stage, g_net_last_err);
        else set_status("Launching %s", s->name);
    } else if (d->platform == PL_LG) {
        if (session_open(idx) < 0) return;
        char req[384];
        snprintf(req, sizeof(req),
            "{\"type\":\"request\",\"id\":\"launch\",\"uri\":"
            "\"ssap://system.launcher/launch\",\"payload\":{\"id\":\"%s\"}}", s->lg_id);
        ws_send_text(&g_ws, req);
        set_status("Launching %s", s->name);
    } else if (platform_is_adb(d->platform)) {
        char cmd[256], out[512];
        snprintf(cmd, sizeof(cmd),
                 "monkey -p %s -c android.intent.category.LEANBACK_LAUNCHER 1",
                 s->android_pkg);
        if (adb_shell(idx, cmd, out, sizeof(out)) < 0)
            set_status("Launch failed - %s ADB reachable?", d->name);
        else if (strstr(out, "monkey aborted") ||
                 strstr(out, "No activities found"))
            set_status("%s not installed on %s", s->name, d->name);
        else set_status("Launching %s", s->name);
    } else if (d->platform == PL_SAMSUNG) {
        snprintf(path, sizeof(path), "/api/v2/applications/%s", s->samsung_id);
        int st = 0;
        if (http_request(d->ip, 8001, "POST", path, "", buf, sizeof(buf), &st) < 0)
            set_status("Samsung unreachable at %s (stage %d err 0x%08x)", d->ip, g_net_last_stage, g_net_last_err);
        else set_status("Launching %s", s->name);
    }
}
static void tv_search_title(int idx, const char *title) {
    Device *d = &g_devs[idx];
    if (platform_is_adb(d->platform)) {
        char clean[160]; int o = 0;
        for (const char *p = title; *p && o < (int)sizeof(clean) - 1; p++)
            if (*p != '\'' && *p != '"' && *p != '`' && *p != '$' &&
                *p != '\\' && *p != ';' && *p != '&' && *p != '|')
                clean[o++] = *p;
        clean[o] = 0;
        char cmd[384];
        snprintf(cmd, sizeof(cmd),
                 "am start -a android.intent.action.WEB_SEARCH "
                 "--es query '%s'", clean);
        if (adb_shell(idx, cmd, NULL, 0) == 0)
            set_status("Searching \"%s\" on %s", clean, d->name);
        else set_status("Search failed - %s ADB reachable?", d->name);
        return;
    }
    if (d->platform != PL_ROKU) {
        set_status("Title search: Roku/Fire/Android (launch app, then type)");
        return;
    }
    char enc[256], path[512], buf[512];
    url_encode(title, enc, sizeof(enc));
    snprintf(path, sizeof(path), "/search/browse?keyword=%s&launch=true", enc);
    int st = 0;
    if (http_request(d->ip, 8060, "POST", path, "", buf, sizeof(buf), &st) < 0)
        set_status("Roku unreachable at %s (stage %d err 0x%08x)", d->ip, g_net_last_stage, g_net_last_err);
    else set_status("Searching \"%s\"", title);
}
static void tv_type_text(int idx, const char *text) {
    Device *d = &g_devs[idx];
    if (d->platform == PL_ROKU) {
        char buf[512];
        for (const char *p = text; *p; p++) {
            char path[64];
            if (*p == ' ') snprintf(path, sizeof(path), "/keypress/Lit_%%20");
            else snprintf(path, sizeof(path), "/keypress/Lit_%c", *p);
            int st = 0;
            http_request(d->ip, 8060, "POST", path, "", buf, sizeof(buf), &st);
        }
        set_status("Typed on Roku");
    } else if (d->platform == PL_LG) {
        if (session_open(idx) < 0) return;
        char esc[256]; int o = 0;
        for (const char *p = text; *p && o < 240; p++) {
            if (*p == '"' || *p == '\\') esc[o++] = '\\';
            esc[o++] = *p;
        }
        esc[o] = 0;
        char req[512];
        snprintf(req, sizeof(req),
            "{\"type\":\"request\",\"id\":\"ime\",\"uri\":"
            "\"ssap://com.webos.service.ime/insertText\",\"payload\":"
            "{\"text\":\"%s\",\"replace\":0}}", esc);
        ws_send_text(&g_ws, req);
        set_status("Typed on LG");
    } else if (platform_is_adb(d->platform)) {
        /* Android adbTextCommand: strip shell metachars, spaces -> %s */
        char clean[320]; int o = 0;
        for (const char *p = text; *p && o < (int)sizeof(clean) - 3; p++) {
            if (isalnum((unsigned char)*p) || strchr(".,_@-", *p))
                clean[o++] = *p;
            else if (*p == ' ') { clean[o++] = '%'; clean[o++] = 's'; }
        }
        clean[o] = 0;
        if (!clean[0]) { set_status("Nothing typeable in that text"); return; }
        char cmd[400];
        snprintf(cmd, sizeof(cmd), "input text '%s'", clean);
        if (adb_shell(idx, cmd, NULL, 0) == 0)
            set_status("Typed on %s", d->name);
        else set_status("Typing failed - %s ADB reachable?", d->name);
    } else {
        set_status("Text entry not supported on Samsung");
    }
}

/* ---------------- Govee cloud (developer API) ----------------
 * Same API as Android (GoveeProtocol.CLOUD_BASE): HTTPS
 * https://openapi.api.govee.com, header Govee-API-Key (applied for
 * in Govee Home: profile -> Settings -> Apply for API key; Govee
 * emails the key). Dynamic scenes: POST /router/api/v1/device/scenes
 * (lightScene), DIY scenes: POST .../device/diy-scenes (diyScene,
 * user-created/saved in Govee Home; Share Space itself has no
 * public API). Apply via POST .../device/control dynamic_scene.
 * Vita TLS is old: if the handshake/cert check fails we log the
 * sceHttp/sceHttps error and fall back to LAN control + local
 * themes, which need no key at all. The key is never logged. */
#define GOVEE_CLOUD_BASE "https://openapi.api.govee.com"
static void save_config(void); /* fwd: defined with config persistence */
static void light_apply(int idx, int op); /* fwd: defined below */
static int govee_rediscover(int idx); /* fwd: defined with discovery */
static int govee_broadcast_send(const char *body); /* fwd */
static int g_cloud_ready = 0;  /* 0 uninit, 1 ready, -1 failed */
static int g_cloud_last_err = 0;
static long long g_cloud_last_cmd_ms = 0; /* rate-limit spacing */

/* Shared HTTPS stack init (Govee cloud + GitHub update check).
   Spinlock-guarded: the update worker thread and the main thread
   (Govee) can both arrive here first. */
static volatile int g_https_spin = 0;
static int govee_cloud_init(void) {
    spin_lock(&g_https_spin);
    if (g_cloud_ready != 0) {
        int ok = g_cloud_ready > 0 ? 0 : -1;
        spin_unlock(&g_https_spin);
        return ok;
    }
    int r = sceSysmoduleLoadModule(SCE_SYSMODULE_HTTPS);
    boot_log("cloud sysmodule HTTPS load: 0x%08x", r);
    r = sceSysmoduleLoadModule(SCE_SYSMODULE_HTTP);
    boot_log("cloud sysmodule HTTP load: 0x%08x", r);
    r = sceSslInit(512 * 1024);
    boot_log("cloud sceSslInit: 0x%08x", r);
    r = sceHttpInit(1024 * 1024);
    boot_log("cloud sceHttpInit: 0x%08x", r);
    if (r < 0 && r != SCE_HTTP_ERROR_ALREADY_INITED) {
        g_cloud_ready = -1; g_cloud_last_err = r;
        spin_unlock(&g_https_spin);
        return -1;
    }
    /* Default CA list (no client cert). Log-only: some firmwares
       return an error here yet still verify with built-in roots. */
    r = sceHttpsLoadCert(0, NULL, NULL, NULL);
    boot_log("cloud sceHttpsLoadCert(default): 0x%08x", r);
    g_cloud_ready = 1;
    spin_unlock(&g_https_spin);
    return 0;
}
/* HTTPS request to Govee cloud. Returns body bytes or -1.
   status_out gets HTTP status. Failures log stage + error code. */
static int govee_cloud_request(const char *method, const char *path,
                               const char *body, char *buf, int cap,
                               int *status_out) {
    if (status_out) *status_out = 0;
    if (buf && cap > 0) buf[0] = 0;
    if (!g_govee_key[0]) { g_cloud_last_err = 0; return -1; }
    if (govee_cloud_init() < 0) return -1;
    char url[256];
    snprintf(url, sizeof(url), "%s%s", GOVEE_CLOUD_BASE, path);
    int tmpl = sceHttpCreateTemplate(CC_USER_AGENT,
                                     SCE_HTTP_VERSION_1_1, 0);
    if (tmpl < 0) {
        g_cloud_last_err = tmpl;
        boot_log("cloud template failed 0x%08x", tmpl);
        return -1;
    }
    sceHttpSetConnectTimeOut(tmpl, 8 * 1000 * 1000);
    sceHttpSetSendTimeOut(tmpl, 10 * 1000 * 1000);
    sceHttpSetRecvTimeOut(tmpl, 10 * 1000 * 1000);
    sceHttpSetResolveTimeOut(tmpl, 5 * 1000 * 1000);
    int conn = sceHttpCreateConnectionWithURL(tmpl, url, 0);
    if (conn < 0) {
        g_cloud_last_err = conn;
        boot_log("cloud connection failed 0x%08x (%s)", conn, path);
        sceHttpDeleteTemplate(tmpl);
        return -1;
    }
    int blen = body ? (int)strlen(body) : 0;
    int req = sceHttpCreateRequestWithURL(conn,
        !strcmp(method, "GET") ? SCE_HTTP_METHOD_GET : SCE_HTTP_METHOD_POST,
        url, blen);
    if (req < 0) {
        g_cloud_last_err = req;
        boot_log("cloud request create failed 0x%08x (%s)", req, path);
        sceHttpDeleteConnection(conn);
        sceHttpDeleteTemplate(tmpl);
        return -1;
    }
    sceHttpAddRequestHeader(req, "Govee-API-Key", g_govee_key,
                            SCE_HTTP_HEADER_OVERWRITE);
    sceHttpAddRequestHeader(req, "Content-Type", "application/json",
                            SCE_HTTP_HEADER_OVERWRITE);
    sceHttpAddRequestHeader(req, "Accept", "application/json",
                            SCE_HTTP_HEADER_OVERWRITE);
    int r = sceHttpSendRequest(req, body, blen);
    if (r < 0) {
        int ssl_err = 0; unsigned int ssl_detail = 0;
        sceHttpsGetSslError(req, &ssl_err, &ssl_detail);
        g_cloud_last_err = r;
        boot_log("cloud %s %s send failed 0x%08x ssl_err=0x%08x detail=0x%x",
                 method, path, r, ssl_err, ssl_detail);
        sceHttpDeleteRequest(req);
        sceHttpDeleteConnection(conn);
        sceHttpDeleteTemplate(tmpl);
        return -1;
    }
    int status = 0;
    sceHttpGetStatusCode(req, &status);
    if (status_out) *status_out = status;
    int total = 0;
    if (buf && cap > 1) {
        while (total < cap - 1) {
            int n = sceHttpReadData(req, buf + total, cap - 1 - total);
            if (n < 0) {
                boot_log("cloud %s %s read failed 0x%08x after %d bytes",
                         method, path, n, total);
                break;
            }
            if (n == 0) break;
            total += n;
        }
        buf[total] = 0;
    }
    boot_log("cloud %s %s -> HTTP %d, %d bytes", method, path, status, total);
    sceHttpDeleteRequest(req);
    sceHttpDeleteConnection(conn);
    sceHttpDeleteTemplate(tmpl);
    return total;
}
static void json_esc(const char *in, char *out, int cap) {
    int o = 0;
    for (const char *p = in ? in : ""; *p && o < cap - 3; p++) {
        if (*p == '"' || *p == '\\') out[o++] = '\\';
        if ((unsigned char)*p < 0x20) continue;
        out[o++] = *p;
    }
    out[o] = 0;
}
/* POST /device/control with a capability body; 0 ok, -1 fail.
   Spaced >=1100ms apart like Android (Govee rate-limits per device). */
static int govee_cloud_control_body(const char *body) {
    long long wait = 1100 - (now_ms() - g_cloud_last_cmd_ms);
    if (g_cloud_last_cmd_ms && wait > 0)
        sceKernelDelayThread((unsigned int)wait * 1000);
    g_cloud_last_cmd_ms = now_ms();
    static char resp[4096];
    int st = 0;
    int n = govee_cloud_request("POST", "/router/api/v1/device/control",
                                body, resp, sizeof(resp), &st);
    if (n < 0) return -1;
    if (st == 429) {
        boot_log("cloud control rate limited (429)");
        set_status("Govee cloud rate limit - wait a moment");
        return -1;
    }
    if (st >= 400) {
        boot_log("cloud control HTTP %d", st);
        return -1;
    }
    /* Govee wraps errors in HTTP 200 with a non-200 "code" in the
       body; counting that as success made the API look dead. */
    int code = 0;
    if (json_num(resp, "code", &code) && code != 200) {
        boot_log("cloud control rejected code=%d resp=%.120s", code, resp);
        g_cloud_last_err = code;
        return -1;
    }
    return 0;
}
static void govee_req_id(char *out, int cap) {
    snprintf(out, cap, "cc-%lld", now_ms());
}
/* Cloud power/brightness/color for a Govee device (LAN fallback /
   no-IP path). sku = extra, cloud device id = token. */
static int govee_cloud_match(int idx); /* fwd */
static int govee_cloud_simple(int idx, int op) {
    Device *d = &g_devs[idx];
    if (!g_govee_key[0]) return -1;
    if (govee_cloud_match(idx) < 0) return -1;
    if (!d->extra[0] || !d->token[0]) return -1;
    char sku[80], dev[200], req[32], body[640];
    json_esc(d->extra, sku, sizeof(sku));
    json_esc(d->token, dev, sizeof(dev));
    govee_req_id(req, sizeof(req));
    const char *type, *inst;
    long value;
    if (op == 0) {
        type = "devices.capabilities.on_off"; inst = "powerSwitch";
        value = d->assumed_on ? 1 : 0;
    } else if (op == 1) {
        type = "devices.capabilities.range"; inst = "brightness";
        value = clampi(d->brightness, 1, 100);
    } else {
        type = "devices.capabilities.color_setting"; inst = "colorRgb";
        value = ((long)clampi(d->r, 0, 255) << 16) |
                ((long)clampi(d->g, 0, 255) << 8) | clampi(d->b, 0, 255);
    }
    snprintf(body, sizeof(body),
        "{\"requestId\":\"%s\",\"payload\":{\"sku\":\"%s\",\"device\":\"%s\","
        "\"capability\":{\"type\":\"%s\",\"instance\":\"%s\",\"value\":%ld}}}",
        req, sku, dev, type, inst, value);
    return govee_cloud_control_body(body);
}
/* Match this light on the Govee account (Android logic): exact
   device id, else sku+name, else unique sku. Stores cloud id into
   token (and sku into extra if blank). 0 ok. */
static int govee_cloud_match(int idx) {
    Device *d = &g_devs[idx];
    if (!g_govee_key[0]) return -1;
    if (d->extra[0] && d->token[0]) return 0; /* already matched */
    static char resp[65536];
    int st = 0;
    int n = govee_cloud_request("GET", "/router/api/v1/user/devices",
                                NULL, resp, sizeof(resp), &st);
    if (n < 0 || st >= 400) {
        boot_log("cloud match: devices fetch failed st=%d err=0x%08x",
                 st, g_cloud_last_err);
        return -1;
    }
    /* Split device objects by "sku" occurrences (Android parser). */
    char best_dev[160] = "", best_sku[64] = "";
    int sku_matches = 0, exact = 0;
    const char *p = resp;
    while ((p = strstr(p, "\"sku\"")) != NULL) {
        const char *next = strstr(p + 5, "\"sku\"");
        int chunk_len = next ? (int)(next - p) : (int)strlen(p);
        static char chunk[8192];
        if (chunk_len > (int)sizeof(chunk) - 1) chunk_len = sizeof(chunk) - 1;
        memcpy(chunk, p, chunk_len); chunk[chunk_len] = 0;
        char sku[64], dev[160], name[96];
        sku[0] = dev[0] = name[0] = 0;
        json_str(chunk, "sku", sku, sizeof(sku));
        json_str(chunk, "device", dev, sizeof(dev));
        json_str(chunk, "deviceName", name, sizeof(name));
        p += 5;
        if (!dev[0]) continue;
        if (d->extra[0] && !strcmp(sku, d->extra)) sku_matches++;
        int is_exact = (d->token[0] && !strcasecmp(dev, d->token)) ||
                       (d->extra[0] && !strcmp(sku, d->extra) &&
                        name[0] && !strcmp(name, d->name));
        if (is_exact) {
            copy_str(best_dev, sizeof(best_dev), dev);
            copy_str(best_sku, sizeof(best_sku), sku);
            exact = 1;
        } else if (!exact && d->extra[0] && !strcmp(sku, d->extra) &&
                   sku_matches == 1) {
            copy_str(best_dev, sizeof(best_dev), dev);
            copy_str(best_sku, sizeof(best_sku), sku);
        }
    }
    if (!best_dev[0]) {
        boot_log("cloud match: no match sku='%s' name='%s' sku_matches=%d",
                 d->extra, d->name, sku_matches);
        return -1;
    }
    copy_str(d->token, sizeof(d->token), best_dev);
    if (!d->extra[0]) copy_str(d->extra, sizeof(d->extra), best_sku);
    save_config();
    boot_log("cloud match ok sku=%s exact=%d", d->extra, exact);
    return 0;
}
/* Settings -> Test Govee key: GET user/devices, count + report. */
static void govee_test_key(void) {
    if (!g_govee_key[0]) {
        set_status("No Govee API key saved - tap the key row first");
        return;
    }
    set_status("Testing Govee key...");
    static char resp[65536];
    int st = 0;
    int n = govee_cloud_request("GET", "/router/api/v1/user/devices",
                                NULL, resp, sizeof(resp), &st);
    if (n < 0) {
        set_status("Govee cloud unreachable err 0x%08x (see boot.log)",
                   g_cloud_last_err);
        return;
    }
    if (st == 401 || st == 403) {
        set_status("Govee rejected the key (HTTP %d) - check it", st);
        return;
    }
    if (st >= 400) {
        set_status("Govee cloud error HTTP %d", st);
        return;
    }
    int count = 0;
    const char *p = resp;
    while ((p = strstr(p, "\"deviceName\"")) != NULL) { count++; p += 12; }
    boot_log("cloud key test ok devices=%d", count);
    set_status("Govee key works - %d device%s on account",
               count, count == 1 ? "" : "s");
}
/* ------------- GitHub release update check (v01.18/v01.19) -------------
 * Settings > Check for updates, plus one auto-check ~40s after
 * launch when the Settings toggle is on (default). All network
 * work runs on a worker thread (sceKernelCreateThread) over the
 * same sceHttp/SceHttps stack as Govee cloud, so the UI, theme
 * pump, power probe and ADB never block on it. The worker only
 * writes the g_upd_* result fields and flips g_upd_result_ready;
 * the main loop polls that flag (update_pump) and does all UI,
 * toasts and config saves itself.
 *
 * Endpoint (v01.19): GET https://api.github.com/repos/
 * <CC_GITHUB_REPO>/releases?per_page=2 with a User-Agent header
 * (GitHub rejects requests without one), so ONE request returns
 * the latest two releases. The panel shows the latest version +
 * its full release notes ("what's new") with the previous
 * release's version + notes underneath, in one scrollable view
 * (D-pad Up/Down, sticks, L/R page, touch drag; Left/Right picks
 * Download VPK / View URL / Later). A manual check that finds no
 * newer release opens the same notes view ("You're up to date",
 * View URL / Close); an auto-check with no update stays quiet.
 * Tag compare is numeric per dotted component, leading "v"
 * stripped: v01.20 and v1.20 are both newer than 01.19, v1.9 is
 * not. Only the LATEST release's .vpk asset / page URL are used
 * for Download / View URL; the previous release is notes-only.
 *
 * Install step is manual on purpose: a .vpk is a zip of an app
 * folder, not a signed .pkg. scePromoterUtilityPromoteImport
 * promotes an already-extracted app directory (that is how
 * VitaShell installs after unzipping); there is no safe,
 * documented API to replace the currently running app in place,
 * and hand-extracting over ux0:app/CCMD00001 while running risks
 * a corrupt install. So we download to
 * ux0:data/couchcommander/update.vpk and tell the user to open
 * VitaShell and install it from there. Config/devices live in
 * ux0:data/couchcommander and survive the reinstall.
 *
 * Failure policy: auto-check is silent on offline/error/404/
 * up-to-date (404 until the repo + first release exist); manual
 * check shows the notes panel when up to date and toasts the
 * HTTP status or sceHttp error code on failure. Every check and
 * download is logged to boot.log (asset name/size only, never
 * the signed download URL, never any key/token). */
static int g_ime_active; /* tentative; defined with IME below */
static int g_focus;      /* tentative; defined with UI state below */
enum UpdResult {
    UPD_RES_NONE = 0, UPD_RES_UPTODATE, UPD_RES_NEWER, UPD_RES_ERROR,
    UPD_RES_DOWNLOADED, UPD_RES_DL_ERROR,
    UPD_RES_INSTALLED, UPD_RES_INSTALL_ERROR, UPD_RES_HELPER_READY
};
enum UpdDialogMode {
    UPD_DLG_OPTIONS = 0, /* update available: notes + Download/View/Later */
    UPD_DLG_UPTODATE,    /* manual check, no newer: notes + View/Close */
    UPD_DLG_URL, UPD_DLG_PROGRESS, UPD_DLG_DONE,
    UPD_DLG_INSTALLING, UPD_DLG_INSTALLED
};
static volatile int g_upd_busy = 0; /* 0 idle, 1 checking, 2 downloading, 3 installing */
static volatile int g_upd_result_ready = 0;
/* v01.66 verified helper launch: main stays alive (Installing
   dialog on screen) until the helper process is confirmed
   running; launch retries in-app instead of blind ExitProcess
   dropping the user to LiveArea (Justin Dec 24, 2026:
   "No I don't want it to close... all do it from within the
   app only"). */
static int g_helper_launching = 0;
static int g_helper_launch_tries = 0;
static long long g_helper_launch_next_ms = 0;
static long long g_helper_launch_poll_ms = 0;
static volatile int g_upd_dl_percent = -1; /* -1 = total unknown */
static volatile int g_upd_dl_kb_done = 0, g_upd_dl_kb_total = 0;
static int g_upd_manual = 0;        /* current/last check was manual */
static int g_upd_result = UPD_RES_NONE;
static int g_upd_http_status = 0;
static int g_upd_err = 0;           /* sceHttp error when no HTTP status */
static char g_upd_stage[192] = "";   /* failing stage, shown in UI (v01.28) */
static int g_upd_mbed_err = 0;      /* primary mbedTLS/DNS/socket error */
static unsigned int g_upd_verify = 0; /* cert verify flags when relevant */
static int g_upd_no_release = 0;    /* HTTP 200 but releases list empty */
#define UPD_NOTES_CAP 4096
static char g_upd_new_version[32] = "";  /* latest release tag, no "v" */
static char g_upd_notes[UPD_NOTES_CAP] = ""; /* latest release body */
static char g_upd_prev_version[32] = ""; /* previous release tag, no "v" */
static char g_upd_prev_notes[UPD_NOTES_CAP] = ""; /* previous body */
static int g_upd_has_prev = 0;      /* a second release was returned */
static char g_upd_release_url[256] = "";
static char g_upd_asset_url[640] = "";
static char g_upd_asset_name[128] = "";
static int g_upd_asset_size = 0;
static int g_upd_dialog_open = 0;
static int g_upd_dialog_mode = UPD_DLG_OPTIONS;
static int g_upd_url_return = UPD_DLG_OPTIONS; /* mode View URL came from */
static int g_upd_saved_focus = 0;
/* After the update dialog opens/closes, swallow input until every
   button + touch is released (and a short grace passes). Hardware
   v01.47: Circle/Later on the v01.48 prompt exited to LiveArea --
   the dismiss press (or a bounce/repeat of it) leaked into the
   Settings screen underneath, whose bottom row is Exit app, and
   the Later touch target overlaps that row. Never let the press
   that dismisses a modal also act on the screen below it. */
static long long g_input_swallow_until = 0;
static int g_input_swallow_release = 0;
static long long g_launch_ms = 0;   /* set in main before the loop */
static int g_upd_auto_done = 0;     /* auto-check fired (or manual did) */
static int g_upd_uptodate_shown = 0; /* up-to-date dialog: once per launch */
/* Scrollable notes view (v01.19): latest notes, then previous
   release notes underneath, pre-wrapped to display lines on the
   main thread when the panel opens (update_notes_build, defined
   with draw_update_dialog). Kind: 0 body, 1 heading, 2 dim note.
   Geometry shared by draw + touch-drag input. */
#define UPD_PANEL_X 120
#define UPD_PANEL_Y 44
#define UPD_PANEL_W 720
#define UPD_PANEL_H 452
#define UPD_NOTES_X (UPD_PANEL_X + 40)
#define UPD_NOTES_TOP (UPD_PANEL_Y + 104)  /* viewport top (px) */
#define UPD_NOTES_W (UPD_PANEL_W - 96)     /* text width, scrollbar right */
#define UPD_NOTES_LINE_H 21
#define UPD_NOTES_VISIBLE 10
#define UPD_NOTES_MAX_LINES 384
static char g_upd_lines[UPD_NOTES_MAX_LINES][128];
static unsigned char g_upd_line_kind[UPD_NOTES_MAX_LINES];
static int g_upd_nlines = 0;
static int g_upd_scroll = 0;        /* first visible line */
static void update_notes_build(void); /* fwd: with draw_update_dialog */
static int update_scroll_max(void) {
    int m = g_upd_nlines - UPD_NOTES_VISIBLE;
    return m > 0 ? m : 0;
}

/* Parse a JSON string value; q points at its opening quote.
   Unescapes \" \\ \/ \n \r \t \b \f and \uXXXX (non-ASCII becomes
   '?': the PGF font has no emoji/CJK glyphs for release notes).
   Raw UTF-8 sequences collapse to a single '?'. Truncates to cap. */
static int json_parse_string_at(const char *q, char *out, int cap) {
    if (!q || *q != '"' || cap < 2) return 0;
    q++;
    int o = 0;
    while (*q && *q != '"') {
        unsigned int cp;
        if (*q == '\\' && q[1]) {
            q++;
            switch (*q) {
            case 'n': cp = '\n'; q++; break;
            case 'r': cp = '\r'; q++; break;
            case 't': cp = ' '; q++; break;
            case 'b': case 'f': cp = ' '; q++; break;
            case 'u': {
                unsigned int v = 0; int ok = 1;
                for (int i = 1; i <= 4; i++) {
                    char c = q[i]; v <<= 4;
                    if (c >= '0' && c <= '9') v += c - '0';
                    else if (c >= 'a' && c <= 'f') v += c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F') v += c - 'A' + 10;
                    else { ok = 0; break; }
                }
                if (ok) {
                    cp = v; q += 5;
                    /* swallow a following low surrogate so an
                       emoji becomes one '?', not two */
                    if (v >= 0xD800 && v <= 0xDBFF &&
                        q[0] == '\\' && q[1] == 'u') q += 6;
                } else { cp = 'u'; q++; }
                break;
            }
            default: cp = (unsigned char)*q; q++; break;
            }
        } else if ((unsigned char)*q >= 0x80) {
            cp = '?';
            while ((unsigned char)*q >= 0x80) q++;
        } else {
            cp = (unsigned char)*q++;
        }
        if (cp == '\r') continue;
        if (cp != '\n' && cp < 0x20) cp = ' ';
        if (cp >= 0x7F) cp = '?';
        if (o < cap - 1) out[o++] = (char)cp;
    }
    out[o] = 0;
    return 1;
}
/* Find "key" : "value" within [json, end); returns pointer to the
   value's opening quote, or NULL. Matches preceded by a backslash
   are skipped: inside a release body, a quoted word is escaped
   (\"tag_name\"), so it must never read as a real key. The end
   bound keeps one release object from bleeding into the next. */
static const char *json_value_quote_in(const char *json, const char *end,
                                       const char *key) {
    if (!json || !end || end <= json) return NULL;
    char pat[64]; snprintf(pat, sizeof(pat), "\"%s\"", key);
    int patlen = strlen(pat);
    const char *p = json;
    while ((p = strstr(p, pat)) != NULL && p + patlen <= end) {
        if (p > json && p[-1] == '\\') { p += patlen; continue; }
        const char *c = p + patlen;
        while (c < end && (*c == ' ' || *c == '\t' ||
                           *c == '\n' || *c == '\r')) c++;
        if (c < end && *c == ':') {
            c++;
            while (c < end && (*c == ' ' || *c == '\t' ||
                               *c == '\n' || *c == '\r')) c++;
            if (c < end && *c == '"') return c;
            return NULL; /* key present but value is not a string */
        }
        p += patlen; /* "key" mentioned without a colon: keep looking */
    }
    return NULL;
}
static int json_str_unescape_in(const char *json, const char *end,
                                const char *key, char *out, int cap) {
    const char *q = json_value_quote_in(json, end, key);
    if (!q) { if (cap > 0) out[0] = 0; return 0; }
    return json_parse_string_at(q, out, cap);
}
/* Split a releases?per_page=2 response into its first two
   top-level objects. Brace-depth scan that respects JSON strings
   and escapes, so braces/quotes inside release bodies or asset
   names cannot fake an object boundary. A bare object (the old
   releases/latest shape) counts as one. Returns 0, 1 or 2;
   starts[i]/ends[i] bracket object i (end is one past its '}'). */
static int json_release_objects(const char *json,
                                const char *starts[2],
                                const char *ends[2]) {
    starts[0] = starts[1] = ends[0] = ends[1] = NULL;
    if (!json) return 0;
    const char *p = json;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '[' && *p != '{') return 0;
    int count = 0, depth = 0, in_str = 0, esc = 0;
    const char *obj_start = NULL;
    for (; *p && count < 2; p++) {
        char c = *p;
        if (in_str) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') in_str = 0;
            continue;
        }
        if (c == '"') { in_str = 1; continue; }
        if (c == '{') {
            if (depth == 0) obj_start = p;
            depth++;
        } else if (c == '}') {
            if (depth > 0 && --depth == 0 && obj_start) {
                starts[count] = obj_start;
                ends[count] = p + 1;
                count++;
                obj_start = NULL;
            }
        }
    }
    return count;
}
/* Numeric dotted-version compare: tag "v01.19"/"1.19"/"v2" vs the
   running CC_VERSION_MAJOR.MINOR. Returns 1 if tag is newer. */
static int version_tag_is_newer(const char *tag) {
    int cur[4] = { CC_VERSION_MAJOR, CC_VERSION_MINOR, 0, 0 };
    int got[4] = { 0, 0, 0, 0 };
    const char *p = tag ? tag : "";
    while (*p == ' ' || *p == 'v' || *p == 'V') p++;
    int n = 0;
    while (*p && n < 4) {
        if (!isdigit((unsigned char)*p)) break;
        got[n++] = atoi(p);
        while (isdigit((unsigned char)*p)) p++;
        if (*p == '.') p++; else break;
    }
    if (n == 0) return 0;
    for (int i = 0; i < 4; i++) {
        if (got[i] != cur[i]) return got[i] > cur[i];
    }
    return 0;
}
/* Find the first .vpk asset within one release object [json, end):
   fills url/name/size. Asset objects carry name/size before
   browser_download_url, so those are searched backwards from the
   URL key (bounded, never before the object start). Scoping to
   the latest object means a previous release's asset can never
   be offered as the update. */
static int find_vpk_asset(const char *json, const char *end,
                          char *url, int url_cap,
                          char *name, int name_cap, int *size_out) {
    const char *p = json;
    *size_out = 0;
    while ((p = strstr(p, "\"browser_download_url\"")) != NULL &&
           p < end) {
        if (p > json && p[-1] == '\\') { p += 22; continue; }
        const char *colon = strchr(p, ':');
        const char *q = colon ? strchr(colon, '"') : NULL;
        if (q && q >= end) break;
        char cand[640];
        if (q && json_parse_string_at(q, cand, sizeof(cand))) {
            int len = strlen(cand);
            if (len > 4 && !strcasecmp(cand + len - 4, ".vpk")) {
                copy_str(url, url_cap, cand);
                name[0] = 0;
                const char *floor = p - json > 4096 ? p - 4096 : json;
                const char *best = NULL, *s = floor;
                while ((s = strstr(s, "\"name\"")) != NULL && s < p) {
                    best = s; s += 6;
                }
                if (best) {
                    const char *c2 = strchr(best, ':');
                    const char *q2 = c2 ? strchr(c2, '"') : NULL;
                    if (q2 && q2 < p)
                        json_parse_string_at(q2, name, name_cap);
                }
                const char *bs = NULL; s = floor;
                while ((s = strstr(s, "\"size\"")) != NULL && s < p) {
                    bs = s; s += 6;
                }
                if (bs) {
                    const char *c3 = strchr(bs, ':');
                    if (c3 && c3 < p) *size_out = atoi(c3 + 1);
                }
                if (!name[0]) copy_str(name, name_cap, "CouchCommander-Vita.vpk");
                return 1;
            }
        }
        p += 22;
    }
    return 0;
}
static void https_close_ids(int tmpl, int conn, int req) {
    if (req >= 0) sceHttpDeleteRequest(req);
    if (conn >= 0) sceHttpDeleteConnection(conn);
    if (tmpl >= 0) sceHttpDeleteTemplate(tmpl);
}

/* ---- mbedTLS HTTPS (update check/download primary path) ----
 * Sony sceSsl is a 2014 TLS stack: modern GitHub endpoints reject /
 * fail its handshake, and sceHttp errors there are opaque. mbedTLS
 * is already linked for ADB RSA, so updates use it directly:
 * TLS 1.2, SNI + hostname verify against embedded public roots
 * (ca_roots.h: DigiCert G2/G3, ISRG X1, Sectigo R46, USERTrust --
 * covers api.github.com, github.com and the signed asset CDN),
 * DNS via sceNetResolver, socket via the proven tcp_connect.
 * Redirects (asset 302 to signed storage) and chunked encoding
 * are handled; body streams to a sink callback. sceHttp remains
 * as fallback if this path fails before any body byte. */
typedef int (*HttpsSink)(void *ctx, const unsigned char *data, int len);
/* v01.58 download resume: when >0, https_fetch_mbed sends
   "Range: bytes=<n>-" on every hop (GitHub 302 -> signed CDN
   honours it with 206). Set only by the download worker. */
static long long g_https_range_from = 0;
static int cc_entropy(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    return sceKernelGetRandomNumber(out, len) == 0 ? 0 : -1;
}
static int cc_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int s = *(int *)ctx;
    int r = sceNetSend(s, buf, (int)len, 0);
    if (r < 0) {
        int e = net_errno();
        if (e == SCE_NET_EAGAIN || e == SCE_NET_EWOULDBLOCK ||
            e == SCE_NET_ETIMEDOUT)
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return r;
}
static int cc_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int s = *(int *)ctx;
    int r = sceNetRecv(s, buf, (int)len, 0);
    if (r < 0) {
        int e = net_errno();
        if (e == SCE_NET_EAGAIN || e == SCE_NET_EWOULDBLOCK ||
            e == SCE_NET_ETIMEDOUT)
            return MBEDTLS_ERR_SSL_WANT_READ;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    return r; /* 0 = orderly close */
}
typedef struct {
    mbedtls_ssl_context *ssl;
    unsigned char buf[32768]; /* v01.58: was 8KB; ssl_read now drains 2 TLS records per call */
    int pos, len, eof;
} HttpsReader;
static int hr_fill(HttpsReader *hr) {
    if (hr->pos < hr->len) return hr->len - hr->pos;
    if (hr->eof) return 0;
    long long deadline = now_ms() + 25000;
    for (;;) {
        int r = mbedtls_ssl_read(hr->ssl, hr->buf, sizeof(hr->buf));
        if (r == MBEDTLS_ERR_SSL_WANT_READ ||
            r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (now_ms() > deadline) return MBEDTLS_ERR_SSL_TIMEOUT;
            sceKernelDelayThread(10 * 1000);
            continue;
        }
        if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || r == 0) {
            hr->eof = 1; return 0;
        }
        if (r < 0) return r;
        hr->pos = 0; hr->len = r;
        return r;
    }
}
/* Read one CRLF/LF line (headers, chunk sizes). Returns len or <0. */
static int hr_line(HttpsReader *hr, char *out, int cap) {
    int o = 0;
    for (;;) {
        int avail = hr_fill(hr);
        if (avail < 0) return avail;
        if (avail == 0) break;
        unsigned char c = hr->buf[hr->pos++];
        if (c == '\n') break;
        if (c != '\r' && o < cap - 1) out[o++] = (char)c;
    }
    out[o] = 0;
    return o;
}
static int hr_exact(HttpsReader *hr, long long n, HttpsSink sink, void *ctx,
                    long long *total) {
    while (n > 0) {
        int avail = hr_fill(hr);
        if (avail < 0) return avail;
        if (avail == 0) return -1; /* truncated */
        int take = avail < n ? avail : (int)n;
        if (sink(ctx, hr->buf + hr->pos, take) < 0) return -2;
        hr->pos += take; n -= take; *total += take;
    }
    return 0;
}
/* ---- DNS for update HTTPS (v01.28) ----
 * v01.27 failed on hardware at "DNS lookup (mbed -13)": -13 was our
 * own resolve_host() giving up. Two likely causes, both fixed:
 *  1. sceNetResolverCreate was passed NULL param -- the API takes
 *     allocate/free callbacks (SceNetResolverParam); supply them.
 *  2. Manual DNS used an UNBOUND UDP socket + sceNetRecv; on Vita
 *     an unbound datagram socket may never get its reply delivered.
 *     Bind ephemeral INADDR_ANY:0 first, sceNetRecvfrom, validate
 *     transaction id / QR / rcode, retry each server.
 * Order: wait for NetCtl CONNECTED -> system resolver (allocator
 * param) -> manual A queries to the Vita's configured primary /
 * secondary DNS, then default gateway, then 1.1.1.1 / 8.8.8.8 /
 * 9.9.9.9 -> hardcoded GitHub fallback IPs (api/github/codeload +
 * *.githubusercontent.com Fastly) appended as extra candidates.
 * https_fetch_mbed tries every candidate IP for TCP+TLS, always
 * with SNI + Host + cert hostname = the real hostname, so a
 * fallback IP is still fully authenticated. Stage detail (which
 * resolver/server, errno/rcode) is kept for UI + boot.log. */
static char g_upd_dns_detail[192] = "";
static void *cc_resolver_alloc(unsigned int size, int rid,
                               const char *name, void *user) {
    (void)rid; (void)name; (void)user;
    return malloc(size ? size : 1);
}
static void cc_resolver_free(void *ptr, int rid, const char *name,
                             void *user) {
    (void)rid; (void)name; (void)user;
    free(ptr);
}
static int ip_candidate_add(char ips[][48], int max, int n,
                            const char *ip) {
    if (!ip || !ip[0] || n >= max) return n;
    SceNetInAddr a;
    if (sceNetInetPton(SCE_NET_AF_INET, ip, &a) != 1) return n;
    for (int i = 0; i < n; i++) if (!strcmp(ips[i], ip)) return n;
    copy_str(ips[n], 48, ip);
    return n + 1;
}
static int github_fallback_ips(const char *host, char ips[][48],
                               int max, int n) {
    static const char *api[] = {
        "140.82.112.5","140.82.112.6","140.82.113.5","140.82.113.6",
        "140.82.114.5","140.82.114.6","140.82.116.5","140.82.116.6",
        "20.205.243.168", NULL };
    static const char *web[] = {
        "140.82.112.3","140.82.112.4","140.82.113.3","140.82.113.4",
        "140.82.114.3","140.82.114.4","140.82.116.3","140.82.116.4",
        "20.205.243.166", NULL };
    static const char *code[] = {
        "140.82.112.9","140.82.112.10","140.82.113.9","140.82.113.10",
        "140.82.114.9","140.82.114.10","140.82.116.9","140.82.116.10",
        NULL };
    static const char *cdn[] = {
        "185.199.108.133","185.199.109.133","185.199.110.133",
        "185.199.111.133", NULL };
    const char **list = NULL;
    int hl = (int)strlen(host);
    if (!strcasecmp(host, "api.github.com")) list = api;
    else if (!strcasecmp(host, "github.com") ||
             !strcasecmp(host, "www.github.com")) list = web;
    else if (!strcasecmp(host, "codeload.github.com")) list = code;
    else if (hl > 22 &&
             !strcasecmp(host + hl - 22, ".githubusercontent.com"))
        list = cdn;
    if (!list) return n;
    int before = n;
    for (int i = 0; list[i]; i++)
        n = ip_candidate_add(ips, max, n, list[i]);
    if (n > before)
        boot_log("update dns %s: +%d hardcoded fallback IPs (SNI kept)",
                 host, n - before);
    return n;
}
/* Skip a DNS name at off (compression-aware). Returns new off/-1. */
static int dns_skip_name(const unsigned char *m, int rn, int off) {
    for (int hops = 0; hops < 16; hops++) {
        if (off >= rn) return -1;
        unsigned char c = m[off];
        if (c == 0) return off + 1;
        if ((c & 0xc0) == 0xc0) return off + 2 <= rn ? off + 2 : -1;
        off += c + 1;
    }
    return -1;
}
static int manual_dns_query(const char *host, const char *server,
                            char ips[][48], int max, int n,
                            char *why, int why_cap) {
    unsigned char q[512]; int qn = 0;
    unsigned short id = (unsigned short)
        ((now_ms() & 0xffff) ^ (unsigned int)(uintptr_t)host);
    if (!id) id = 0x4343;
    q[qn++] = id >> 8; q[qn++] = id & 255;
    q[qn++] = 0x01; q[qn++] = 0x00; /* RD */
    q[qn++] = 0; q[qn++] = 1; q[qn++] = 0; q[qn++] = 0;
    q[qn++] = 0; q[qn++] = 0; q[qn++] = 0; q[qn++] = 0;
    const char *hp = host;
    while (*hp) {
        const char *dot = strchr(hp, '.');
        int ll = dot ? (int)(dot - hp) : (int)strlen(hp);
        if (ll <= 0 || ll > 63 || qn + ll + 6 > (int)sizeof(q)) {
            snprintf(why, why_cap, "bad host"); return n;
        }
        q[qn++] = (unsigned char)ll; memcpy(q + qn, hp, ll); qn += ll;
        hp += ll + (dot ? 1 : 0);
        if (!dot) break;
    }
    q[qn++] = 0; q[qn++] = 0; q[qn++] = 1; q[qn++] = 0; q[qn++] = 1;
    for (int attempt = 0; attempt < 2; attempt++) {
        int us = sceNetSocket("cc-dnsq", SCE_NET_AF_INET,
                              SCE_NET_SOCK_DGRAM, SCE_NET_IPPROTO_UDP);
        if (us < 0) {
            snprintf(why, why_cap, "%s socket errno 0x%x",
                     server, net_errno());
            continue;
        }
        set_timeouts(us, 3000);
        /* Bind ephemeral BEFORE sendto (v01.28 fix): an unbound
           Vita UDP socket can silently never receive the reply. */
        SceNetSockaddrIn ba;
        memset(&ba, 0, sizeof(ba));
        ba.sin_len = sizeof(ba);
        ba.sin_family = SCE_NET_AF_INET;
        ba.sin_port = sceNetHtons(0);
        ba.sin_addr.s_addr = 0; /* INADDR_ANY */
        int br = sceNetBind(us, (SceNetSockaddr *)&ba, sizeof(ba));
        SceNetSockaddrIn da;
        int sr = (br < 0 || fill_addr(&da, server, 53) < 0) ? -1 :
            sceNetSendto(us, q, qn, 0, (SceNetSockaddr *)&da,
                         sizeof(da));
        if (sr < 0) {
            snprintf(why, why_cap, "%s %s errno 0x%x", server,
                     br < 0 ? "bind" : "send", net_errno());
            boot_log("update dns manual %s via %s attempt %d: %s",
                     host, server, attempt + 1, why);
            sceNetSocketClose(us);
            continue;
        }
        long long deadline = now_ms() + 3000;
        int got = 0;
        while (now_ms() < deadline) {
            unsigned char resp[1024];
            SceNetSockaddrIn from; unsigned int flen = sizeof(from);
            memset(&from, 0, sizeof(from));
            int rn = sceNetRecvfrom(us, resp, sizeof(resp), 0,
                                    (SceNetSockaddr *)&from, &flen);
            if (rn < 0) {
                snprintf(why, why_cap, "%s recv errno 0x%x",
                         server, net_errno());
                break;
            }
            if (rn < 12) continue;
            unsigned short rid2 = (resp[0] << 8) | resp[1];
            if (rid2 != id || !(resp[2] & 0x80)) continue; /* not ours */
            int rcode = resp[3] & 0x0f;
            int qd = (resp[4] << 8) | resp[5];
            int an = (resp[6] << 8) | resp[7];
            if (rcode != 0) {
                snprintf(why, why_cap, "%s rcode %d", server, rcode);
                break;
            }
            int off = 12, bad = 0;
            for (int i = 0; i < qd; i++) {
                off = dns_skip_name(resp, rn, off);
                if (off < 0 || off + 4 > rn) { bad = 1; break; }
                off += 4;
            }
            int before = n;
            for (int i = 0; !bad && i < an; i++) {
                off = dns_skip_name(resp, rn, off);
                if (off < 0 || off + 10 > rn) break;
                int type = (resp[off] << 8) | resp[off + 1];
                int rdlen = (resp[off + 8] << 8) | resp[off + 9];
                off += 10;
                if (off + rdlen > rn) break;
                if (type == 1 && rdlen == 4) {
                    char ip[48];
                    snprintf(ip, sizeof(ip), "%u.%u.%u.%u", resp[off],
                             resp[off+1], resp[off+2], resp[off+3]);
                    n = ip_candidate_add(ips, max, n, ip);
                }
                off += rdlen;
            }
            if (n > before) {
                boot_log("update dns %s -> %s (manual %s, %d answers)",
                         host, ips[before], server, an);
                got = 1;
            } else
                snprintf(why, why_cap, "%s no A record (an=%d)",
                         server, an);
            break;
        }
        sceNetSocketClose(us);
        if (got) return n;
        boot_log("update dns manual %s via %s attempt %d: %s",
                 host, server, attempt + 1, why);
    }
    return n;
}
/* Resolve host to candidate IPs. Returns count (>=1) or 0 with
   g_upd_dns_detail describing every stage that failed. */
static int resolve_candidates(const char *host, char ips[][48],
                              int max) {
    int n = 0;
    g_upd_dns_detail[0] = 0;
    /* literal IPv4? */
    int dots = 0, digits = 1;
    for (const char *p = host; *p; p++) {
        if (*p == '.') dots++;
        else if (!isdigit((unsigned char)*p)) digits = 0;
    }
    if (digits && dots == 3)
        return ip_candidate_add(ips, max, 0, host);
    if (!g_net_ready) {
        snprintf(g_upd_dns_detail, sizeof(g_upd_dns_detail),
                 "net not ready");
        return github_fallback_ips(host, ips, max, 0);
    }
    /* Wait briefly for Wi-Fi association/DHCP: resolver + manual
       DNS both fail spuriously while NetCtl is still CONNECTING
       (e.g. auto-check right after wake). */
    int state = -1;
    for (int i = 0; i < 50; i++) {
        if (sceNetCtlInetGetState(&state) < 0) break;
        if (state == SCE_NETCTL_STATE_CONNECTED) break;
        sceKernelDelayThread(100 * 1000);
    }
    char local_ip[16] = "", dns1[16] = "", dns2[16] = "", gw[16] = "";
    SceNetCtlInfo info;
    memset(&info, 0, sizeof(info));
    if (sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_IP_ADDRESS, &info) >= 0)
        copy_str(local_ip, sizeof(local_ip), info.ip_address);
    memset(&info, 0, sizeof(info));
    if (sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_PRIMARY_DNS, &info) >= 0)
        copy_str(dns1, sizeof(dns1), info.primary_dns);
    memset(&info, 0, sizeof(info));
    if (sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_SECONDARY_DNS, &info) >= 0)
        copy_str(dns2, sizeof(dns2), info.secondary_dns);
    memset(&info, 0, sizeof(info));
    if (sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_DEFAULT_ROUTE, &info) >= 0)
        copy_str(gw, sizeof(gw), info.default_route);
    boot_log("update dns %s: netctl state=%d ip=%s dns=%s/%s gw=%s",
             host, state, local_ip[0] ? local_ip : "-",
             dns1[0] ? dns1 : "-", dns2[0] ? dns2 : "-",
             gw[0] ? gw : "-");
    /* 1) System resolver, WITH allocator param (was NULL). */
    SceNetResolverParam rparam;
    rparam.allocate = cc_resolver_alloc;
    rparam.free = cc_resolver_free;
    rparam.user = NULL;
    int rid = sceNetResolverCreate("cc-dns", &rparam, 0);
    if (rid >= 0) {
        SceNetInAddr addr; memset(&addr, 0, sizeof(addr));
        int r = sceNetResolverStartNtoa(rid, host, &addr, 5, 2, 0);
        int rerr = 0;
        if (r < 0) sceNetResolverGetError(rid, &rerr);
        sceNetResolverDestroy(rid);
        if (r >= 0) {
            const unsigned char *b = (const unsigned char *)&addr;
            char ip[48];
            snprintf(ip, sizeof(ip), "%u.%u.%u.%u",
                     b[0], b[1], b[2], b[3]);
            n = ip_candidate_add(ips, max, n, ip);
            boot_log("update dns %s -> %s (resolver)", host, ip);
        } else {
            snprintf(g_upd_dns_detail, sizeof(g_upd_dns_detail),
                     "resolver 0x%08x/%d", r, rerr);
            boot_log("update dns resolver %s failed 0x%08x err=%d, "
                     "manual DNS", host, r, rerr);
        }
    } else {
        snprintf(g_upd_dns_detail, sizeof(g_upd_dns_detail),
                 "resolver create 0x%08x", rid);
        boot_log("update dns resolver create failed 0x%08x, manual DNS",
                 rid);
    }
    /* 2) Manual DNS: configured servers first, then gateway, then
          public resolvers. Skipped only if resolver already gave
          an answer AND it is not a GitHub host (fallbacks below
          still cover GitHub candidate retry). */
    if (n == 0) {
        const char *servers[8];
        int ns = 0;
        servers[ns++] = dns1; servers[ns++] = dns2; servers[ns++] = gw;
        servers[ns++] = "1.1.1.1"; servers[ns++] = "8.8.8.8";
        servers[ns++] = "9.9.9.9";
        char tried[8][16]; int ntried = 0;
        for (int i = 0; i < ns && n == 0; i++) {
            const char *srv = servers[i];
            if (!srv[0] || !strcmp(srv, "0.0.0.0")) continue;
            int dup = 0;
            for (int j = 0; j < ntried; j++)
                if (!strcmp(tried[j], srv)) dup = 1;
            if (dup) continue;
            copy_str(tried[ntried++], 16, srv);
            char why[96] = "";
            n = manual_dns_query(host, srv, ips, max, n,
                                 why, sizeof(why));
            if (n == 0 && why[0]) {
                int cur = (int)strlen(g_upd_dns_detail);
                snprintf(g_upd_dns_detail + cur,
                         sizeof(g_upd_dns_detail) - cur,
                         "%s%s", cur ? "; " : "", why);
            }
        }
    }
    /* 3) Hardcoded GitHub IPs as extra candidates (SNI/Host/cert
          hostname stay the real host in https_fetch_mbed). */
    n = github_fallback_ips(host, ips, max, n);
    if (n == 0 && !g_upd_dns_detail[0])
        snprintf(g_upd_dns_detail, sizeof(g_upd_dns_detail),
                 "no DNS answer, state=%d ip=%s", state,
                 local_ip[0] ? local_ip : "-");
    return n;
}
static void upd_stage(const char *stage) {
    copy_str(g_upd_stage, sizeof(g_upd_stage), stage);
    boot_log("update stage: %s", stage);
}
/* One HTTPS GET (following <=5 redirects). On success returns 0,
 * status/total/clen filled, body delivered to sink (only for the
 * final response). err_out gets mbedTLS/DNS/socket error. */
static int https_fetch_mbed(const char *url, const char *accept,
                            HttpsSink sink, void *ctx,
                            int *status_out, long long *total_out,
                            long long *clen_out, int *err_out) {
    *status_out = 0; *total_out = 0; *clen_out = 0; *err_out = 0;
    static char cur[2048];
    copy_str(cur, sizeof(cur), url);
    for (int hop = 0; hop <= 5; hop++) {
        char host[256] = "", path[1792] = "/";
        int port = 443;
        const char *p = cur;
        if (!strncmp(p, "https://", 8)) p += 8;
        else if (!strncmp(p, "http://", 7)) { p += 7; port = 80; }
        else { upd_stage("bad URL"); *err_out = -10; return -1; }
        const char *slash = strchr(p, '/');
        const char *hend = slash ? slash : p + strlen(p);
        const char *colon = NULL;
        for (const char *q = p; q < hend; q++) if (*q == ':') colon = q;
        int hlen = (int)((colon ? colon : hend) - p);
        if (hlen <= 0 || hlen >= (int)sizeof(host)) { upd_stage("bad host"); *err_out = -11; return -1; }
        snprintf(host, sizeof(host), "%.*s", hlen, p);
        if (colon) port = atoi(colon + 1);
        if (slash) copy_str(path, sizeof(path), slash);
        char ips[12][48];
        upd_stage("DNS lookup");
        int nips = resolve_candidates(host, ips, 12);
        if (nips <= 0) {
            char stage[192];
            snprintf(stage, sizeof(stage), "DNS lookup %s: %s", host,
                     g_upd_dns_detail[0] ? g_upd_dns_detail : "no answer");
            upd_stage(stage);
            boot_log("update mbed dns %s failed: %s", host,
                     g_upd_dns_detail);
            *err_out = -13; return -1;
        }
        /* Try every candidate IP (DNS answer first, hardcoded
           GitHub fallbacks after). SNI, Host header and cert
           hostname verification always use the real hostname, so
           fallback IPs cannot impersonate GitHub. */
        mbedtls_entropy_context entropy;
        mbedtls_ctr_drbg_context drbg;
        mbedtls_ssl_context ssl;
        mbedtls_ssl_config conf;
        mbedtls_x509_crt ca;
        int sock = -1, rc = -13;
        char last_why[128] = "";
        for (int cand = 0; cand < nips; cand++) {
            const char *ip = ips[cand];
            char stage[192];
            snprintf(stage, sizeof(stage), "TCP connect %s (%s)",
                     host, ip);
            upd_stage(stage);
            sock = tcp_connect_rcv(ip, port, 8000, 512 * 1024);
            if (sock < 0) {
                rc = g_net_last_err ? g_net_last_err : -14;
                snprintf(last_why, sizeof(last_why),
                         "TCP %s errno 0x%x", ip, rc);
                boot_log("update tcp %s (%s:%d) failed errno 0x%x, "
                         "next candidate", host, ip, port, rc);
                continue;
            }
            boot_log("update tcp %s (%s:%d) connected", host, ip, port);
            set_timeouts(sock, 20000);
            mbedtls_entropy_init(&entropy);
            mbedtls_ctr_drbg_init(&drbg);
            mbedtls_ssl_init(&ssl);
            mbedtls_ssl_config_init(&conf);
            mbedtls_x509_crt_init(&ca);
            rc = mbedtls_ctr_drbg_seed(&drbg, cc_entropy, NULL,
                                       (const unsigned char *)"cc-upd", 6);
            if (rc == 0)
                rc = mbedtls_x509_crt_parse(&ca,
                         (const unsigned char *)CC_CA_ROOTS,
                         strlen(CC_CA_ROOTS) + 1);
            if (rc == 0)
                rc = mbedtls_ssl_config_defaults(&conf,
                         MBEDTLS_SSL_IS_CLIENT,
                         MBEDTLS_SSL_TRANSPORT_STREAM,
                         MBEDTLS_SSL_PRESET_DEFAULT);
            if (rc == 0) {
                /* Cap at TLS 1.2 (see v01.27: TLS 1.3/PSA dies
                   on the Vita mbedTLS port). */
                mbedtls_ssl_conf_min_tls_version(&conf,
                    MBEDTLS_SSL_VERSION_TLS1_2);
                mbedtls_ssl_conf_max_tls_version(&conf,
                    MBEDTLS_SSL_VERSION_TLS1_2);
                mbedtls_ssl_conf_authmode(&conf,
                    MBEDTLS_SSL_VERIFY_REQUIRED);
                mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
                mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random,
                                     &drbg);
                mbedtls_ssl_conf_read_timeout(&conf, 20000);
                rc = mbedtls_ssl_setup(&ssl, &conf);
            }
            /* SNI + hostname verify = real host, never the IP. */
            if (rc == 0) rc = mbedtls_ssl_set_hostname(&ssl, host);
            if (rc != 0) upd_stage("TLS setup/CA parse");
            if (rc == 0) {
                snprintf(stage, sizeof(stage),
                         "TLS handshake %s (%s)", host, ip);
                upd_stage(stage);
                mbedtls_ssl_set_bio(&ssl, &sock, cc_bio_send,
                                    cc_bio_recv, NULL);
                long long hs_deadline = now_ms() + 20000;
                while ((rc = mbedtls_ssl_handshake(&ssl)) != 0) {
                    if (rc != MBEDTLS_ERR_SSL_WANT_READ &&
                        rc != MBEDTLS_ERR_SSL_WANT_WRITE) break;
                    if (now_ms() > hs_deadline) {
                        rc = MBEDTLS_ERR_SSL_TIMEOUT; break;
                    }
                    sceKernelDelayThread(10 * 1000);
                }
                if (rc == 0)
                    boot_log("update tls %s via %s ok %s %s", host, ip,
                             mbedtls_ssl_get_version(&ssl),
                             mbedtls_ssl_get_ciphersuite(&ssl));
            }
            if (rc == 0) break; /* connected + authenticated */
            unsigned int flags = mbedtls_ssl_get_verify_result(&ssl);
            g_upd_verify = flags;
            if (flags) upd_stage("TLS cert verify");
            snprintf(last_why, sizeof(last_why),
                     "TLS %s rc -0x%04x verify 0x%x", ip, -rc, flags);
            boot_log("update mbed tls %s via %s failed rc=-0x%04x "
                     "verify=0x%x, next candidate",
                     host, ip, -rc, flags);
            { const mbedtls_x509_crt *pc = mbedtls_ssl_get_peer_cert(&ssl);
              if (pc) { char ib[256];
                mbedtls_x509_dn_gets(ib, sizeof(ib), &pc->issuer);
                boot_log("update peer issuer=%s valid %04d-%02d-%02d.."
                         "%04d-%02d-%02d", ib, pc->valid_from.year,
                         pc->valid_from.mon, pc->valid_from.day,
                         pc->valid_to.year, pc->valid_to.mon,
                         pc->valid_to.day); } }
            mbedtls_x509_crt_free(&ca); mbedtls_ssl_free(&ssl);
            mbedtls_ssl_config_free(&conf); mbedtls_ctr_drbg_free(&drbg);
            mbedtls_entropy_free(&entropy);
            sceNetSocketClose(sock); sock = -1;
        }
        if (rc != 0 || sock < 0) {
            char stage[192];
            snprintf(stage, sizeof(stage), "%s %s: %s",
                     strstr(last_why, "TLS") ? "TLS handshake" :
                     "TCP connect", host, last_why);
            upd_stage(stage);
            *err_out = rc;
            return -1;
        }
        char req[2304];
        char range_hdr[64] = "";
        if (g_https_range_from > 0)
            snprintf(range_hdr, sizeof(range_hdr),
                     "Range: bytes=%lld-\r\n", g_https_range_from);
        int reqlen = snprintf(req, sizeof(req),
            "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
            "Accept: %s\r\n%s%sConnection: close\r\n\r\n",
            path, host, CC_USER_AGENT,
            accept ? accept : "*/*",
            (accept && strstr(accept, "github"))
                ? "X-GitHub-Api-Version: 2022-11-28\r\n" : "",
            range_hdr);
        upd_stage("HTTPS request");
        rc = 0;
        for (int sent = 0; sent < reqlen; ) {
            int w = mbedtls_ssl_write(&ssl,
                        (const unsigned char *)req + sent, reqlen - sent);
            if (w == MBEDTLS_ERR_SSL_WANT_READ ||
                w == MBEDTLS_ERR_SSL_WANT_WRITE) {
                sceKernelDelayThread(10 * 1000); continue;
            }
            if (w < 0) { rc = w; break; }
            sent += w;
        }
        HttpsReader hr; memset(&hr, 0, sizeof(hr)); hr.ssl = &ssl;
        char line[1024];
        int status = 0;
        long long clen = -1;
        int chunked = 0;
        long long range_start = -1;
        char location[2048] = "";
        if (rc >= 0 && hr_line(&hr, line, sizeof(line)) >= 0)
            sscanf(line, "HTTP/%*s %d", &status);
        while (status && hr_line(&hr, line, sizeof(line)) > 0) {
            if (!strncasecmp(line, "Content-Length:", 15))
                clen = atoll(line + 15);
            else if (!strncasecmp(line, "Transfer-Encoding:", 18) &&
                     strcasestr(line, "chunked"))
                chunked = 1;
            else if (!strncasecmp(line, "Content-Range:", 14)) {
                const char *v = strstr(line, "bytes ");
                if (v) range_start = atoll(v + 6);
            }
            else if (!strncasecmp(line, "Location:", 9)) {
                const char *v = line + 9;
                while (*v == ' ') v++;
                copy_str(location, sizeof(location), v);
            }
        }
        int fail = 0;
        upd_stage("HTTPS response");
        if (rc < 0) fail = rc;
        else if (!status) fail = -20;
        else if ((status == 301 || status == 302 || status == 303 ||
                  status == 307 || status == 308) && location[0]) {
            boot_log("update mbed redirect HTTP %d hop %d", status, hop + 1);
            /* location may be relative to this host */
            if (location[0] == '/') {
                char abs[2048];
                snprintf(abs, sizeof(abs), "https://%s%s", host, location);
                copy_str(cur, sizeof(cur), abs);
            } else copy_str(cur, sizeof(cur), location);
            mbedtls_ssl_close_notify(&ssl);
            mbedtls_x509_crt_free(&ca); mbedtls_ssl_free(&ssl);
            mbedtls_ssl_config_free(&conf); mbedtls_ctr_drbg_free(&drbg);
            mbedtls_entropy_free(&entropy);
            sceNetSocketClose(sock);
            continue;
        } else if (g_https_range_from > 0 && status == 200) {
            /* Server ignored Range: full body would corrupt the
               partial file if appended. Fail before any body byte
               so the worker truncates and restarts clean. */
            *status_out = status;
            boot_log("update mbed range ignored (HTTP 200 at %lld), "
                     "restart from zero", g_https_range_from);
            fail = -30;
        } else if (g_https_range_from > 0 && status == 206 &&
                   range_start >= 0 &&
                   range_start != g_https_range_from) {
            *status_out = status;
            boot_log("update mbed range mismatch want %lld got %lld",
                     g_https_range_from, range_start);
            fail = -31;
        } else {
            *status_out = status;
            *clen_out = clen > 0 ? clen : 0;
            long long total = 0;
            if (chunked) {
                for (;;) {
                    if (hr_line(&hr, line, sizeof(line)) < 0) { fail = -21; break; }
                    long long n = strtoll(line, NULL, 16);
                    if (n <= 0) {
                        /* trailer lines until blank */
                        while (hr_line(&hr, line, sizeof(line)) > 0) {}
                        break;
                    }
                    if (hr_exact(&hr, n, sink, ctx, &total) < 0) { fail = -22; break; }
                    hr_line(&hr, line, sizeof(line)); /* CRLF */
                }
            } else if (clen >= 0) {
                if (hr_exact(&hr, clen, sink, ctx, &total) < 0) fail = -23;
            } else {
                for (;;) {
                    int avail = hr_fill(&hr);
                    if (avail < 0) { fail = avail; break; }
                    if (avail == 0) break;
                    if (sink(ctx, hr.buf + hr.pos, avail) < 0) { fail = -24; break; }
                    total += avail; hr.pos += avail;
                }
            }
            *total_out = total;
        }
        mbedtls_ssl_close_notify(&ssl);
        mbedtls_x509_crt_free(&ca); mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf); mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&entropy);
        sceNetSocketClose(sock);
        if (fail) { *err_out = fail; return -1; }
        boot_log("update mbed GET %s -> HTTP %d, %lld bytes", host,
                 *status_out, *total_out);
        return 0;
    }
    *err_out = -25;
    return -1;
}
typedef struct { char *buf; int cap; int len; } MemSink;
static int mem_sink(void *ctx, const unsigned char *data, int len) {
    MemSink *m = ctx;
    int take = len;
    if (m->len + take > m->cap - 1) take = m->cap - 1 - m->len;
    if (take > 0) memcpy(m->buf + m->len, data, take);
    m->len += take;
    return 0; /* truncate silently, caller checks total */
}
/* One HTTPS GET, sent and status read, body not yet read.
   Returns 0 with tmpl/conn/req/status filled, or -1 with err set
   to the sceHttp error. Caller reads via sceHttpReadData(req..)
   and closes with https_close_ids. */
static int https_get_open(const char *url, const char *accept,
                          int recv_timeout_s,
                          int *tmpl_out, int *conn_out, int *req_out,
                          int *status_out, int *err_out) {
    *tmpl_out = *conn_out = *req_out = -1;
    *status_out = 0; *err_out = 0;
    if (govee_cloud_init() < 0) { *err_out = g_cloud_last_err; return -1; }
    int tmpl = sceHttpCreateTemplate(CC_USER_AGENT, SCE_HTTP_VERSION_1_1, 0);
    if (tmpl < 0) { *err_out = tmpl; return -1; }
    sceHttpSetConnectTimeOut(tmpl, 10 * 1000 * 1000);
    sceHttpSetSendTimeOut(tmpl, 10 * 1000 * 1000);
    sceHttpSetRecvTimeOut(tmpl, recv_timeout_s * 1000 * 1000);
    sceHttpSetResolveTimeOut(tmpl, 8 * 1000 * 1000);
    /* GitHub asset downloads 302 to a signed storage URL. */
    sceHttpSetAutoRedirect(tmpl, SCE_HTTP_ENABLE);
    sceHttpSetResponseHeaderMaxSize(tmpl, 16384);
    int conn = sceHttpCreateConnectionWithURL(tmpl, url, 0);
    if (conn < 0) { *err_out = conn; https_close_ids(tmpl, -1, -1); return -1; }
    int req = sceHttpCreateRequestWithURL(conn, SCE_HTTP_METHOD_GET, url, 0);
    if (req < 0) { *err_out = req; https_close_ids(tmpl, conn, -1); return -1; }
    sceHttpAddRequestHeader(req, "User-Agent", CC_USER_AGENT,
                            SCE_HTTP_HEADER_OVERWRITE);
    if (accept)
        sceHttpAddRequestHeader(req, "Accept", accept,
                                SCE_HTTP_HEADER_OVERWRITE);
    if (accept && strstr(accept, "github"))
        sceHttpAddRequestHeader(req, "X-GitHub-Api-Version", "2022-11-28",
                                SCE_HTTP_HEADER_OVERWRITE);
    int r = sceHttpSendRequest(req, NULL, 0);
    if (r < 0) {
        int ssl_err = 0; unsigned int ssl_detail = 0;
        sceHttpsGetSslError(req, &ssl_err, &ssl_detail);
        boot_log("update https send failed 0x%08x ssl_err=0x%08x detail=0x%x",
                 r, ssl_err, ssl_detail);
        *err_out = r;
        https_close_ids(tmpl, conn, req);
        return -1;
    }
    sceHttpGetStatusCode(req, status_out);
    *tmpl_out = tmpl; *conn_out = conn; *req_out = req;
    return 0;
}
/* https_get_open + manual redirect following as a belt-and-braces
   fallback if auto-redirect did not engage (absolute Location
   URLs only, max 5 hops). The signed URL is never logged. */
static int https_get_open_follow(const char *url, const char *accept,
                                 int recv_timeout_s,
                                 int *tmpl_out, int *conn_out, int *req_out,
                                 int *status_out, int *err_out) {
    /* Signed storage redirect URLs are long; give them room. */
    static char cur[2048];
    copy_str(cur, sizeof(cur), url);
    for (int hop = 0; hop <= 5; hop++) {
        int r = https_get_open(cur, accept, recv_timeout_s,
                               tmpl_out, conn_out, req_out,
                               status_out, err_out);
        if (r < 0) return -1;
        int st = *status_out;
        if (st != 301 && st != 302 && st != 303 && st != 307 && st != 308)
            return 0;
        char *header = NULL; unsigned int hsize = 0;
        const char *loc = NULL; unsigned int llen = 0;
        if (sceHttpGetAllResponseHeaders(*req_out, &header, &hsize) < 0 ||
            !header ||
            sceHttpParseResponseHeader(header, hsize, "Location",
                                       &loc, &llen) < 0 || !loc ||
            llen == 0 || llen >= sizeof(cur)) {
            boot_log("update https redirect HTTP %d without usable Location", st);
            return 0; /* caller reports the 3xx status */
        }
        char next[2048];
        snprintf(next, sizeof(next), "%.*s", (int)llen, loc);
        /* header buffer intentionally not freed: ownership is
           undocumented in VitaSDK and this runs at most a few
           times per launch; leaking a few KB beats a bad free. */
        if (strncmp(next, "https://", 8) && strncmp(next, "http://", 7)) {
            boot_log("update https redirect to non-absolute URL, stopping");
            return 0;
        }
        boot_log("update https following redirect HTTP %d (hop %d)", st, hop + 1);
        https_close_ids(*tmpl_out, *conn_out, *req_out);
        copy_str(cur, sizeof(cur), next);
    }
    boot_log("update https too many redirects");
    *err_out = -1;
    return -1;
}
static void update_finish(int result) {
    g_upd_result = result;
    __sync_synchronize();
    g_upd_result_ready = 1; /* main loop clears this + g_upd_busy */
}
static int update_check_worker(SceSize args, void *argp) {
    (void)args; (void)argp;
    char url[256];
    /* Latest TWO releases in one request (v01.19): [0] decides
       update-or-not and supplies the .vpk asset + page URL, [1]
       is shown underneath as "previous release" notes. */
    snprintf(url, sizeof(url),
             "https://api.github.com/repos/%s/releases?per_page=2",
             CC_GITHUB_REPO);
    boot_log("update check start manual=%d current=v%s url=%s",
             g_upd_manual, CC_VERSION_STR, url);
    static char resp[524288]; /* two release objects + bodies */
    int status = 0, err = 0, total = 0, read_err = 0;
    MemSink ms = { resp, (int)sizeof(resp), 0 };
    long long mtotal = 0, mclen = 0;
    int mbed_ok = 0;
    for (int attempt = 0; attempt < 2 && !mbed_ok; attempt++) {
        if (attempt) { boot_log("update check mbed retry"); sceKernelDelayThread(500*1000); ms.len = 0; status = 0; err = 0; }
        mbed_ok = https_fetch_mbed(url, "application/vnd.github+json",
                         mem_sink, &ms, &status, &mtotal, &mclen,
                         &err) == 0;
    }
    if (mbed_ok) {
        total = ms.len;
        resp[total] = 0;
    } else {
        g_upd_mbed_err = err;
        boot_log("update check mbed failed stage=%s err=%d verify=0x%x, "
                 "sceHttp fallback", g_upd_stage, err, g_upd_verify);
        int tmpl, conn, req;
        status = 0; err = 0;
        if (https_get_open_follow(url, "application/vnd.github+json", 15,
                                  &tmpl, &conn, &req, &status, &err) < 0) {
            g_upd_http_status = 0; g_upd_err = err;
            boot_log("update check failed err=0x%08x (offline or TLS?)", err);
            update_finish(UPD_RES_ERROR);
            return sceKernelExitDeleteThread(0);
        }
        while (total < (int)sizeof(resp) - 1) {
            int n = sceHttpReadData(req, resp + total,
                                    sizeof(resp) - 1 - total);
            if (n < 0) { read_err = n; break; }
            if (n == 0) break;
            total += n;
        }
        resp[total] = 0;
        https_close_ids(tmpl, conn, req);
    }
    g_upd_http_status = status;
    boot_log("update check HTTP %d, %d bytes%s", status, total,
             read_err ? " (read error)" : "");
    if (status != 200) {
        g_upd_err = read_err;
        if (status == 404)
            boot_log("update check 404: repo/release not published yet (%s)",
                     CC_GITHUB_REPO);
        update_finish(UPD_RES_ERROR);
        return sceKernelExitDeleteThread(0);
    }
    const char *starts[2], *ends[2];
    int nrel = json_release_objects(resp, starts, ends);
    if (nrel == 0) { /* HTTP 200 with [] : repo exists, no releases */
        g_upd_err = read_err;
        g_upd_no_release = 1;
        boot_log("update check: releases list empty (none published)");
        update_finish(UPD_RES_ERROR);
        return sceKernelExitDeleteThread(0);
    }
    char tag[64] = "";
    if (!json_str_unescape_in(starts[0], ends[0], "tag_name",
                              tag, sizeof(tag)) || !tag[0]) {
        g_upd_err = read_err;
        boot_log("update check: no tag_name in latest release");
        update_finish(UPD_RES_ERROR);
        return sceKernelExitDeleteThread(0);
    }
    const char *ver = tag;
    while (*ver == ' ' || *ver == 'v' || *ver == 'V') ver++;
    copy_str(g_upd_new_version, sizeof(g_upd_new_version), ver);
    if (!json_str_unescape_in(starts[0], ends[0], "html_url",
                              g_upd_release_url,
                              sizeof(g_upd_release_url)) ||
        !g_upd_release_url[0])
        snprintf(g_upd_release_url, sizeof(g_upd_release_url),
                 "https://github.com/%s/releases", CC_GITHUB_REPO);
    /* Notes are parsed either way: the update panel shows them,
       and so does a manual up-to-date check (v01.19). */
    if (!json_str_unescape_in(starts[0], ends[0], "body",
                              g_upd_notes, sizeof(g_upd_notes)) ||
        !g_upd_notes[0])
        copy_str(g_upd_notes, sizeof(g_upd_notes), "(no release notes)");
    g_upd_has_prev = 0;
    g_upd_prev_version[0] = 0; g_upd_prev_notes[0] = 0;
    if (nrel >= 2) {
        char ptag[64] = "";
        if (json_str_unescape_in(starts[1], ends[1], "tag_name",
                                 ptag, sizeof(ptag)) && ptag[0]) {
            const char *pv = ptag;
            while (*pv == ' ' || *pv == 'v' || *pv == 'V') pv++;
            copy_str(g_upd_prev_version, sizeof(g_upd_prev_version), pv);
            if (!json_str_unescape_in(starts[1], ends[1], "body",
                                      g_upd_prev_notes,
                                      sizeof(g_upd_prev_notes)) ||
                !g_upd_prev_notes[0])
                copy_str(g_upd_prev_notes, sizeof(g_upd_prev_notes),
                         "(no release notes)");
            g_upd_has_prev = 1;
        }
    }
    boot_log("update check releases=%d latest=%s notes=%d chars "
             "previous=%s prev_notes=%d chars",
             nrel, tag, (int)strlen(g_upd_notes),
             g_upd_has_prev ? g_upd_prev_version : "(none)",
             (int)strlen(g_upd_prev_notes));
    g_upd_asset_url[0] = 0; g_upd_asset_name[0] = 0; g_upd_asset_size = 0;
    if (!version_tag_is_newer(tag)) {
        boot_log("update check up to date: latest=%s current=v%s",
                 tag, CC_VERSION_STR);
        update_finish(UPD_RES_UPTODATE);
        return sceKernelExitDeleteThread(0);
    }
    int have_asset = find_vpk_asset(starts[0], ends[0], g_upd_asset_url,
                                    sizeof(g_upd_asset_url),
                                    g_upd_asset_name,
                                    sizeof(g_upd_asset_name),
                                    &g_upd_asset_size);
    boot_log("update available: %s (current v%s) vpk_asset=%s size=%d",
             tag, CC_VERSION_STR,
             have_asset ? g_upd_asset_name : "(none)", g_upd_asset_size);
    update_finish(UPD_RES_NEWER);
    return sceKernelExitDeleteThread(0);
}
typedef struct {
    SceUID fd;
    long long done, expect;
    int fail;
    /* v01.58: buffer to 128KB before sceIoWrite. Writing every
       8KB TLS chunk straight to ux0: stalled the recv loop
       (window closed while the card wrote), compounding the
       tiny-window crawl. Progress still updates on receive. */
    unsigned char buf[128 * 1024];
    int buflen;
} FileSink;
static int file_sink_flush(FileSink *f) {
    int off = 0;
    while (off < f->buflen) {
        int w = sceIoWrite(f->fd, f->buf + off, f->buflen - off);
        if (w <= 0) { f->fail = w < 0 ? w : -1; return -1; }
        off += w;
    }
    f->buflen = 0;
    return 0;
}
static int file_sink(void *ctx, const unsigned char *data, int len) {
    FileSink *f = ctx;
    f->done += len;
    g_upd_dl_kb_done = (int)(f->done / 1024);
    if (f->expect > 0)
        g_upd_dl_percent = clampi((int)(f->done * 100 / f->expect), 0, 100);
    while (len > 0) {
        int room = (int)sizeof(f->buf) - f->buflen;
        int take = len < room ? len : room;
        memcpy(f->buf + f->buflen, data, take);
        f->buflen += take; data += take; len -= take;
        if (f->buflen == (int)sizeof(f->buf) &&
            file_sink_flush(f) < 0)
            return -1;
    }
    return 0;
}
static int update_download_worker(SceSize args, void *argp) {
    (void)args; (void)argp;
    long long dl_start = now_ms();
    boot_log("update download start asset=%s size=%d -> %s",
             g_upd_asset_name, g_upd_asset_size, UPDATE_VPK_PATH);
    sceIoMkdir("ux0:data", 0777);
    sceIoMkdir(DATA_DIR, 0777);
    sceIoRemove(UPDATE_PART_PATH);
    SceUID fd = sceIoOpen(UPDATE_PART_PATH,
                          SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (fd < 0) {
        g_upd_err = fd;
        boot_log("update download cannot open %s err=0x%08x",
                 UPDATE_PART_PATH, fd);
        update_finish(UPD_RES_DL_ERROR);
        return sceKernelExitDeleteThread(0);
    }
    static FileSink fs; /* 128KB buffer: keep off the thread stack */
    memset(&fs, 0, sizeof(fs));
    fs.fd = fd; fs.expect = g_upd_asset_size;
    g_upd_dl_kb_total = g_upd_asset_size / 1024;
    int status = 0, err = 0, ok = 0;
    long long total = 0, clen = 0;
    /* v01.58: resume instead of dying. Hardware v01.56->57 crawled
       ~16KB every 4-5s and eventually failed, losing everything.
       Now a stall/truncation retries with Range from the byte we
       already have (up to 5 attempts, backoff), so a bad patch of
       Wi-Fi or a CDN hiccup costs seconds, not the whole file. */
    for (int attempt = 0; attempt < 5 && !ok; attempt++) {
        if (attempt > 0) {
            if (file_sink_flush(&fs) < 0) break;
            boot_log("update download retry %d resume at %lld/%lld "
                     "err=%d status=%d", attempt, fs.done,
                     fs.expect, err, status);
            sceKernelDelayThread((unsigned int)attempt * 1000 * 1000);
        }
        long long offset = fs.done;
        g_https_range_from = offset;
        status = 0; err = 0; total = 0; clen = 0;
        int rc = https_fetch_mbed(g_upd_asset_url,
                                  "application/octet-stream",
                                  file_sink, &fs, &status, &total,
                                  &clen, &err);
        g_https_range_from = 0;
        if (file_sink_flush(&fs) < 0) break;
        if (err == -30) {
            /* Range ignored: truncate and restart from zero. */
            sceIoClose(fd);
            sceIoRemove(UPDATE_PART_PATH);
            fd = sceIoOpen(UPDATE_PART_PATH,
                           SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC,
                           0666);
            if (fd < 0) { fs.fail = fd; break; }
            fs.fd = fd; fs.done = 0; fs.buflen = 0;
            continue;
        }
        long long expect = g_upd_asset_size > 0 ? g_upd_asset_size
            : (status == 206 ? offset + clen : clen);
        if (expect > 0) fs.expect = expect;
        ok = (rc == 0 && (status == 200 || status == 206) &&
              !fs.fail && expect > 0 && fs.done == expect) ||
             (status == 416 && expect > 0 && fs.done == expect);
        boot_log("update download attempt %d rc=%d status=%d "
                 "err=%d done=%lld/%lld %lldms",
                 attempt, rc, status, err, fs.done, expect,
                 now_ms() - dl_start);
        if (fs.fail) break; /* local write error: retrying won't help */
    }
    if (!ok && fs.done == 0 && !fs.fail) {
        /* sceHttp fallback (Sony TLS / vitals / iTLS systems) */
        g_upd_mbed_err = err;
        boot_log("update download mbed failed stage=%s status=%d "
                 "err=%d, sceHttp fallback", g_upd_stage, status, err);
        int tmpl, conn, req;
        status = 0; err = 0;
        if (https_get_open_follow(g_upd_asset_url,
                                  "application/octet-stream", 30,
                                  &tmpl, &conn, &req, &status, &err) == 0 &&
            status == 200) {
            unsigned long long c2 = 0;
            if (sceHttpGetResponseContentLength(req, &c2) == 0 && c2)
                fs.expect = (long long)c2;
            static unsigned char chunk[32768];
            for (;;) {
                int n = sceHttpReadData(req, chunk, sizeof(chunk));
                if (n < 0) { fs.fail = n; break; }
                if (n == 0) break;
                if (file_sink(&fs, chunk, n) < 0) break;
            }
            if (file_sink_flush(&fs) < 0) { /* fs.fail set */ }
            total = fs.done;
            ok = !fs.fail && fs.expect > 0 && fs.done == fs.expect;
            https_close_ids(tmpl, conn, req);
        }
    }
    sceIoClose(fd);
    g_upd_http_status = status;
    long long expect = fs.expect > 0 ? fs.expect : g_upd_asset_size;
    int fail_err = fs.fail;
    if (!ok && !fail_err) fail_err = err ? err : -1;
    if (!fail_err && expect > 0 && fs.done != expect) fail_err = -2;
    if (!fail_err) { /* VPK is a zip: verify magic before offering it */
        unsigned char magic[4] = { 0, 0, 0, 0 };
        SceUID vf = sceIoOpen(UPDATE_PART_PATH, SCE_O_RDONLY, 0);
        if (vf < 0 || sceIoRead(vf, magic, 4) != 4 ||
            magic[0] != 'P' || magic[1] != 'K' ||
            magic[2] != 3 || magic[3] != 4)
            fail_err = -3;
        if (vf >= 0) sceIoClose(vf);
    }
    long long dl_ms = now_ms() - dl_start;
    boot_log("update download %s: %lld bytes in %lldms (%lld KB/s)",
             fail_err ? "failed" : "complete", fs.done, dl_ms,
             dl_ms > 0 ? fs.done / dl_ms : 0);
    if (fail_err) {
        g_upd_err = fail_err;
        sceIoRemove(UPDATE_PART_PATH);
        boot_log("update download failed err=%d after %lld bytes "
                 "(expected %lld), partial deleted",
                 fail_err, fs.done, expect);
        update_finish(UPD_RES_DL_ERROR);
        return sceKernelExitDeleteThread(0);
    }
    sceIoRemove(UPDATE_VPK_PATH);
    int rr = sceIoRename(UPDATE_PART_PATH, UPDATE_VPK_PATH);
    if (rr < 0) {
        g_upd_err = rr;
        boot_log("update download rename to %s failed 0x%08x",
                 UPDATE_VPK_PATH, rr);
        update_finish(UPD_RES_DL_ERROR);
        return sceKernelExitDeleteThread(0);
    }
    g_upd_dl_percent = 100;
    boot_log("update download complete: %lld bytes at %s",
             fs.done, UPDATE_VPK_PATH);
    update_finish(UPD_RES_DOWNLOADED);
    return sceKernelExitDeleteThread(0);
}
/* ---- in-app install: extract VPK + PromoteImport ----
 * A .vpk is a zip of the app folder. Extract to ux0:/temp/game
 * (the Content Manager import staging dir VitaShell also uses),
 * then scePromoterUtilityPromoteImport installs it over the
 * running title -- the same promoter path VitaShell uses after
 * unzipping. Entries are path-checked (no absolute, no ..),
 * eboot.bin + sce_sys/param.sfo must be present, and any failure
 * leaves the staged update.vpk for manual VitaShell install. */
static int mkdirs_for(const char *path) {
    /* Create every parent dir of path (path itself if it ends /).
       Vita paths are "ux0:ptmp/pkg/..." -- the first '/' is after
       the device, so components are ux0:ptmp, ux0:ptmp/pkg, ...
       Returns the last mkdir error that is not "already exists"
       so callers can log why extraction cannot proceed. */
    char tmp[512];
    copy_str(tmp, sizeof(tmp), path);
    int rc = 0;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            int r = sceIoMkdir(tmp, 0777);
            if (r < 0 && r != (int)0x80010011) rc = r; /* EEXIST ok */
            *p = '/';
        }
    }
    return rc;
}
static int ensure_dir(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s/", path);
    int rc = mkdirs_for(tmp);
    SceIoStat st;
    if (sceIoGetstat(path, &st) < 0) {
        boot_log("update install mkdir %s failed rc=0x%08x", path, rc);
        return rc < 0 ? rc : (int)0x80010002;
    }
    return 0;
}
static int remove_tree(const char *path) {
    SceUID d = sceIoDopen(path);
    if (d < 0) return sceIoRemove(path);
    SceIoDirent ent;
    while (sceIoDread(d, &ent) > 0) {
        if (!strcmp(ent.d_name, ".") || !strcmp(ent.d_name, ".."))
            continue;
        char child[512];
        snprintf(child, sizeof(child), "%s/%s", path, ent.d_name);
        if (SCE_S_ISDIR(ent.d_stat.st_mode)) remove_tree(child);
        else sceIoRemove(child);
    }
    sceIoDclose(d);
    return sceIoRmdir(path);
}
static unsigned int rd32le(const unsigned char *p) {
    return p[0] | (p[1] << 8) | ((unsigned int)p[2] << 16) |
           ((unsigned int)p[3] << 24);
}
static unsigned int rd16le(const unsigned char *p) {
    return p[0] | (p[1] << 8);
}
static int vpk_extract(const char *vpk, const char *dest) {
    SceUID fd = sceIoOpen(vpk, SCE_O_RDONLY, 0);
    if (fd < 0) return fd;
    long long fsize = sceIoLseek(fd, 0, SCE_SEEK_END);
    /* find End Of Central Directory (last <=64KB+22) */
    int tail_cap = fsize < 66000 ? (int)fsize : 66000;
    unsigned char *tail = malloc(tail_cap);
    if (!tail) { sceIoClose(fd); return -100; }
    sceIoLseek(fd, fsize - tail_cap, SCE_SEEK_SET);
    if (sceIoRead(fd, tail, tail_cap) != tail_cap) {
        free(tail); sceIoClose(fd); return -101;
    }
    int eocd = -1;
    for (int i = tail_cap - 22; i >= 0; i--) {
        if (rd32le(tail + i) == 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) { free(tail); sceIoClose(fd); return -102; }
    int nent = rd16le(tail + eocd + 10);
    unsigned int cd_off = rd32le(tail + eocd + 16);
    free(tail);
    remove_tree(dest);
    /* v01.31 hardware: extract failed 0x80010002 immediately.
       dest ux0:ptmp/pkg: parent ux0:ptmp may not exist and a
       sandboxed self cannot create it; old code mkdir'd the
       unrelated ux0:/temp and never checked dest creation, so
       the first file open died ENOENT. Create the full chain,
       verify it, and fail here with the real code logged. */
    int drc = ensure_dir(dest);
    if (drc < 0) { sceIoClose(fd); return drc; }
    int have_eboot = 0, have_sfo = 0, rc = 0;
    long long cd = cd_off;
    for (int i = 0; i < nent && rc == 0; i++) {
        unsigned char ch[46];
        sceIoLseek(fd, cd, SCE_SEEK_SET);
        if (sceIoRead(fd, ch, 46) != 46 || rd32le(ch) != 0x02014b50) {
            rc = -103; break;
        }
        int method = rd16le(ch + 10);
        unsigned int csize = rd32le(ch + 20);
        unsigned int usize = rd32le(ch + 24);
        int nlen = rd16le(ch + 28), elen = rd16le(ch + 30),
            clen2 = rd16le(ch + 32);
        unsigned int lho = rd32le(ch + 42);
        char name[256];
        if (nlen >= (int)sizeof(name)) { rc = -104; break; }
        if (sceIoRead(fd, name, nlen) != nlen) { rc = -105; break; }
        name[nlen] = 0;
        cd += 46 + nlen + elen + clen2;
        for (char *q = name; *q; q++) if (*q == '\\') *q = '/';
        char *nm = name;
        while (nm[0] == '.' && nm[1] == '/') nm += 2;
        if (nm != name) memmove(name, nm, strlen(nm) + 1);
        if (name[0] == '/' || strstr(name, "..")) { rc = -106; break; }
        int is_dir = nlen > 0 && name[nlen - 1] == '/';
        char out[512];
        snprintf(out, sizeof(out), "%s/%s", dest, name);
        if (is_dir) { mkdirs_for(out); sceIoMkdir(out, 0777); continue; }
        if (!strcmp(name, "eboot.bin")) have_eboot = 1;
        if (!strcmp(name, "sce_sys/param.sfo")) have_sfo = 1;
        /* local header: skip name+extra to reach data */
        unsigned char lh[30];
        sceIoLseek(fd, lho, SCE_SEEK_SET);
        if (sceIoRead(fd, lh, 30) != 30 || rd32le(lh) != 0x04034b50) {
            rc = -107; break;
        }
        long long data_off = (long long)lho + 30 + rd16le(lh + 26) +
                             rd16le(lh + 28);
        mkdirs_for(out);
        SceUID of = sceIoOpen(out, SCE_O_WRONLY | SCE_O_CREAT |
                              SCE_O_TRUNC, 0666);
        if (of < 0) {
            boot_log("update install extract open %s failed 0x%08x",
                     out, of);
            rc = of; break;
        }
        sceIoLseek(fd, data_off, SCE_SEEK_SET);
        if (method == 0) {
            unsigned int left = csize;
            unsigned char buf[16384];
            while (left && rc == 0) {
                int take = left < sizeof(buf) ? (int)left : (int)sizeof(buf);
                int n = sceIoRead(fd, buf, take);
                if (n <= 0 || sceIoWrite(of, buf, n) != n) rc = -108;
                else left -= n;
            }
        } else if (method == 8) {
            z_stream zs; memset(&zs, 0, sizeof(zs));
            if (inflateInit2(&zs, -15) != Z_OK) rc = -109;
            else {
                unsigned char inb[16384], outb[16384];
                unsigned int left = csize;
                long long produced = 0;
                int zr = Z_OK;
                while (zr == Z_OK && rc == 0) {
                    if (zs.avail_in == 0 && left) {
                        int take = left < sizeof(inb) ? (int)left
                                                      : (int)sizeof(inb);
                        int n = sceIoRead(fd, inb, take);
                        if (n <= 0) { rc = -110; break; }
                        left -= n;
                        zs.next_in = inb; zs.avail_in = n;
                    }
                    zs.next_out = outb; zs.avail_out = sizeof(outb);
                    zr = inflate(&zs, Z_NO_FLUSH);
                    int have = (int)sizeof(outb) - (int)zs.avail_out;
                    if (have && sceIoWrite(of, outb, have) != have)
                        rc = -111;
                    produced += have;
                    if (zr == Z_STREAM_END) break;
                    if (zr != Z_OK && zr != Z_BUF_ERROR) rc = -112;
                    if (zr == Z_BUF_ERROR && !left) rc = -113;
                }
                inflateEnd(&zs);
                if (!rc && produced != (long long)usize) rc = -114;
            }
        } else rc = -115;
        sceIoClose(of);
        boot_log("update install extract %s (%u bytes) rc=%d",
                 name, usize, rc);
    }
    sceIoClose(fd);
    if (!rc && (!have_eboot || !have_sfo)) rc = -116;
    return rc;
}
static int copy_file_simple(const char *src, const char *dst) {
    SceUID in = sceIoOpen(src, SCE_O_RDONLY, 0);
    if (in < 0) return in;
    mkdirs_for(dst);
    SceUID out = sceIoOpen(dst, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (out < 0) { sceIoClose(in); return out; }
    unsigned char buf[16384]; int n, rc = 0;
    while ((n = sceIoRead(in, buf, sizeof(buf))) > 0)
        if (sceIoWrite(out, buf, n) != n) { rc = -1; break; }
    if (n < 0) rc = n;
    sceIoClose(in); sceIoClose(out);
    return rc;
}
/* ---- head.bin generation (VitaShell makeHeadBin equivalent) ----
 * Copying the installed head.bin verbatim failed promote with
 * 0x80101114 on hardware (v01.32 -> v01.33): the promoter wants a
 * fake-package header whose content ID matches param.sfo and whose
 * three fpkg digests are computed over that header. We take our own
 * installed head.bin as the template (same layout VitaShell wrote),
 * patch the content ID from the extracted param.sfo, and recompute
 * all three digests. Template is stashed in DATA_DIR first so the
 * content-delete retry below can still regenerate it after the old
 * app directory is gone. */
static void fpkg_hmac(const unsigned char *data, unsigned int len,
                      unsigned char hmac[16]) {
    unsigned char sha1[20], buf[64];
    mbedtls_sha1_context ctx;
    mbedtls_sha1_init(&ctx);
    mbedtls_sha1_starts(&ctx);
    mbedtls_sha1_update(&ctx, data, len);
    mbedtls_sha1_finish(&ctx, sha1);
    mbedtls_sha1_free(&ctx);
    memset(buf, 0, sizeof(buf));
    memcpy(&buf[0], &sha1[4], 8);
    memcpy(&buf[8], &sha1[4], 8);
    memcpy(&buf[16], &sha1[12], 4);
    buf[20] = sha1[16]; buf[21] = sha1[1];
    buf[22] = sha1[2];  buf[23] = sha1[3];
    memcpy(&buf[24], &buf[16], 8);
    mbedtls_sha1_init(&ctx);
    mbedtls_sha1_starts(&ctx);
    mbedtls_sha1_update(&ctx, buf, sizeof(buf));
    mbedtls_sha1_finish(&ctx, sha1);
    mbedtls_sha1_free(&ctx);
    memcpy(hmac, sha1, 16);
}
static unsigned int rd32be(const unsigned char *p) {
    return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) |
           ((unsigned int)p[2] << 8) | p[3];
}
static unsigned char *read_file_alloc(const char *path, int *size_out) {
    SceUID fd = sceIoOpen(path, SCE_O_RDONLY, 0);
    if (fd < 0) return NULL;
    long long sz = sceIoLseek(fd, 0, SCE_SEEK_END);
    if (sz <= 0 || sz > 1024 * 1024) { sceIoClose(fd); return NULL; }
    unsigned char *buf = malloc((size_t)sz);
    if (!buf) { sceIoClose(fd); return NULL; }
    sceIoLseek(fd, 0, SCE_SEEK_SET);
    int got = 0;
    while (got < sz) {
        int n = sceIoRead(fd, buf + got, (int)(sz - got));
        if (n <= 0) { free(buf); sceIoClose(fd); return NULL; }
        got += n;
    }
    sceIoClose(fd);
    *size_out = (int)sz;
    return buf;
}
/* Minimal param.sfo string lookup (PSF format). */
static int sfo_get_string(const unsigned char *sfo, int size,
                          const char *key, char *out, int out_cap) {
    if (size < 20 || memcmp(sfo, "\0PSF", 4)) return -1;
    unsigned int key_off = rd32le(sfo + 8);
    unsigned int data_off = rd32le(sfo + 12);
    unsigned int count = rd32le(sfo + 16);
    for (unsigned int i = 0; i < count; i++) {
        const unsigned char *e = sfo + 20 + i * 16;
        if (e + 16 > sfo + size) return -1;
        const char *k = (const char *)sfo + key_off + rd16le(e);
        if (k >= (const char *)sfo + size || strcmp(k, key)) continue;
        unsigned int len = rd32le(e + 4);
        unsigned int off = data_off + rd32le(e + 12);
        if (off + len > (unsigned int)size) return -1;
        if (len >= (unsigned int)out_cap) len = out_cap - 1;
        memcpy(out, sfo + off, len);
        out[len] = 0;
        return 0;
    }
    return -1;
}
#define HEAD_TEMPLATE_PATH DATA_DIR "/head_template.bin"
static int make_head_bin(const char *pkg) {
    char sfo_path[256], head_path[256];
    snprintf(sfo_path, sizeof(sfo_path), "%s/sce_sys/param.sfo", pkg);
    snprintf(head_path, sizeof(head_path),
             "%s/sce_sys/package/head.bin", pkg);
    int sfo_size = 0;
    unsigned char *sfo = read_file_alloc(sfo_path, &sfo_size);
    if (!sfo) return -210;
    char titleid[16] = "", contentid[64] = "";
    sfo_get_string(sfo, sfo_size, "TITLE_ID", titleid, sizeof(titleid));
    sfo_get_string(sfo, sfo_size, "CONTENT_ID", contentid,
                   sizeof(contentid));
    free(sfo);
    if (strlen(titleid) != 9) return -211;
    if (!contentid[0])
        snprintf(contentid, sizeof(contentid),
                 "EP9000-%s_00-XXXXXXXXXXXXXXXX", titleid);
    int head_size = 0;
    unsigned char *head = read_file_alloc(HEAD_TEMPLATE_PATH, &head_size);
    if (!head) head = read_file_alloc("app0:sce_sys/package/head.bin",
                                      &head_size);
    if (!head) head = read_file_alloc(
        "ux0:app/CCMD00001/sce_sys/package/head.bin", &head_size);
    if (!head || head_size < 0xF0) { free(head); return -212; }
    memset(head + 0x30, 0, 48);
    strncpy((char *)head + 0x30, contentid, 48);
    unsigned char hmac[16];
    unsigned int len, off, out;
    len = rd32be(head + 0xD0);               /* pkg header digest */
    if (len + 16 > (unsigned int)head_size) { free(head); return -213; }
    fpkg_hmac(head, len, hmac);
    memcpy(head + len, hmac, 16);
    off = rd32be(head + 0x8);                /* pkg info digest */
    len = rd32be(head + 0x10);
    out = rd32be(head + 0xD4);
    if (off + len > (unsigned int)head_size || len < 64 ||
        out + 16 > (unsigned int)head_size) { free(head); return -214; }
    fpkg_hmac(head + off, len - 64, hmac);
    memcpy(head + out, hmac, 16);
    len = rd32be(head + 0xE8);               /* whole-header digest */
    if (len + 16 > (unsigned int)head_size) { free(head); return -215; }
    fpkg_hmac(head, len, hmac);
    memcpy(head + len, hmac, 16);
    mkdirs_for(head_path);
    sceIoRemove(head_path);
    SceUID fd = sceIoOpen(head_path, SCE_O_WRONLY | SCE_O_CREAT |
                          SCE_O_TRUNC, 0666);
    if (fd < 0) { free(head); return fd; }
    int wr = sceIoWrite(fd, head, head_size);
    sceIoClose(fd);
    boot_log("update install head.bin generated size=%d content=%s wr=%d",
             head_size, contentid, wr);
    free(head);
    return wr == head_size ? 0 : -216;
}
/* One promoter session: load ScePaf (VitaShell args) + promoter
 * module, init, run op (0=PromotePkg, 1=PromotePkgWithRif,
 * 2=DeletePkg), poll state, collect result. */
static int promoter_run(int op, const char *arg) {
    uint32_t ptr[0x100] = { 0 };
    ptr[1] = (uint32_t)&ptr[0];
    uint32_t paf_arg[] = { 0x400000, 0xEA60, 0x40000, 0, 0 };
    int pr = sceSysmoduleLoadModuleInternalWithArg(
        SCE_SYSMODULE_INTERNAL_PAF, sizeof(paf_arg), paf_arg,
        (const SceSysmoduleOpt *)ptr);
    boot_log("update install ScePaf load 0x%08x", pr);
    int r = sceSysmoduleLoadModuleInternal(
        SCE_SYSMODULE_INTERNAL_PROMOTER_UTIL);
    boot_log("update install promoter module load 0x%08x", r);
    if (r < 0) return r;
    r = scePromoterUtilityInit();
    boot_log("update install promoter init 0x%08x", r);
    if (r >= 0) {
        if (op == 0) r = scePromoterUtilityPromotePkg(arg, 0);
        else if (op == 1) r = scePromoterUtilityPromotePkgWithRif(arg, 0);
        else r = scePromoterUtilityDeletePkg(arg);
        boot_log("update install promoter op=%d arg=%s rc=0x%08x",
                 op, arg, r);
        if (r >= 0) {
            int state = 1, waited = 0;
            while (state && waited < 120000) {
                r = scePromoterUtilityGetState(&state);
                if (r < 0) break;
                sceKernelDelayThread(100 * 1000);
                waited += 100;
                if (waited % 5000 == 0)
                    boot_log("promoter still working %ds", waited/1000);
            }
            boot_log("update install promoter state=%d waited=%dms "
                     "r=0x%08x", state, waited, r);
            if (r >= 0 && !state) {
                int result = 0;
                r = scePromoterUtilityGetResult(&result);
                boot_log("update install promoter result=0x%08x r=0x%08x",
                         result, r);
                if (r >= 0)
                    r = (result == (int)0x80870005) ? 0 : result;
            } else if (r >= 0) r = -200;
        }
        /* v01.63: soft Exit only, never unload promoter/PAF in
           main (PSVitaAlive: aggressive unload after promote
           hangs on device; VitaShell unloads only in its
           helper, which exits right after). */
        scePromoterUtilityExit();
    }
    return r;
}
/* Helper-title self-update (v01.36). Hardware v01.34 -> v01.35
 * still failed promote 0x80101114 even with generated head.bin,
 * PromotePkgWithRif and delete-old-content retries: the promoter
 * flatly refuses to install over the RUNNING title (VitaShell
 * has the same limit installing itself). Proven pattern
 * (PSVitaAlive PSVAUPDT1, NFSU2 updater): install a tiny helper
 * bubble (CCMDUPD01, bundled as app0:updater.vpk), launch it,
 * EXIT, helper promotes update.vpk over CCMD00001 while it is
 * not running, relaunches Couch Commander; on that boot we read
 * update_result.txt and delete the helper bubble. */
#define HELPER_TITLEID "CCMDUPD01"
static void save_config_now(void); /* defined with config below */
static int update_install_worker(SceSize args, void *argp) {
    (void)args; (void)argp;
    boot_log("update install (helper) start from %s", UPDATE_VPK_PATH);
    int tr = copy_file_simple("app0:sce_sys/package/head.bin",
                              HEAD_TEMPLATE_PATH);
    if (tr < 0)
        tr = copy_file_simple(
            "ux0:app/CCMD00001/sce_sys/package/head.bin",
            HEAD_TEMPLATE_PATH);
    boot_log("update install head template stash 0x%08x", tr);
    /* Delete any stale helper bubble first (v01.52): promote-over-
       existing may keep the old app.db registration (pre-v01.48
       helper was CATEGORY=gd), so the shell still treated the
       launch as a game switch. Fresh promote registers the
       bundled gdc helper cleanly. Failure = not installed, fine. */
    upd_stage("clear old helper");
    int dr = promoter_run(2, HELPER_TITLEID);
    boot_log("helper delete stale bubble rc=0x%08x", dr);
    const char *pkg = "ux0:data/cc_helper_pkg";
    int r = -1;
    for (int attempt = 0; attempt < 2 && r < 0; attempt++) {
        upd_stage("extract helper");
        r = vpk_extract("app0:updater.vpk", pkg);
        if (r < 0 && attempt == 0) {
            boot_log("helper extract to %s failed 0x%08x, data dir",
                     pkg, r);
            pkg = "ux0:data/cc_helper_pkg2";
            r = vpk_extract("app0:updater.vpk", pkg);
        }
        if (r < 0) break;
        upd_stage("package head.bin");
        r = make_head_bin(pkg);
        if (r < 0) break;
        upd_stage("install helper");
        r = promoter_run(attempt == 0 ? 0 : 1, pkg);
        boot_log("helper promote attempt %d rc=0x%08x", attempt, r);
    }
    if (r < 0) {
        g_upd_err = r;
        boot_log("helper install failed err=0x%08x (staged VPK kept)", r);
        update_finish(UPD_RES_INSTALL_ERROR);
        return sceKernelExitDeleteThread(0);
    }
    /* v01.63 proven flow (VitaShell/VHBB/PSVitaAlive): verify the
       helper bubble really landed, then fully stage the NEW main
       (extract + head.bin + TITLE_ID check) BEFORE launching the
       helper. Helper then only DestroyOtherApp + sync
       PromotePkgWithRif + relaunch. Staging shallow on ux0:data
       like every proven app (ux0:data/pkg etc), not ux0:ptmp. */
    {
        SceIoStat hst;
        if (sceIoGetstat("ux0:app/" HELPER_TITLEID "/eboot.bin", &hst) < 0
            || hst.st_size <= 0) {
            g_upd_err = -320;
            boot_log("helper bubble verify FAILED after promote");
            update_finish(UPD_RES_INSTALL_ERROR);
            return sceKernelExitDeleteThread(0);
        }
        boot_log("helper bubble verified eboot=%lld bytes",
                 (long long)hst.st_size);
    }
    upd_stage("stage update");
    r = vpk_extract(UPDATE_VPK_PATH, "ux0:data/cc_pkg");
    if (r >= 0) r = make_head_bin("ux0:data/cc_pkg");
    if (r >= 0) {
        int sfo_size = 0;
        unsigned char *sfo = read_file_alloc(
            "ux0:data/cc_pkg/sce_sys/param.sfo", &sfo_size);
        char tid[16] = "";
        if (sfo) sfo_get_string(sfo, sfo_size, "TITLE_ID", tid, sizeof(tid));
        free(sfo);
        if (strcmp(tid, "CCMD00001")) r = -321;
        boot_log("staged new main TITLE_ID=%s rc=0x%08x", tid, r);
    }
    if (r < 0) {
        g_upd_err = r;
        boot_log("stage new main failed err=0x%08x (not exiting)", r);
        update_finish(UPD_RES_INSTALL_ERROR);
        return sceKernelExitDeleteThread(0);
    }
    /* Mark pending + clear any old result so next boot knows the
       helper ran (and can delete its bubble). */
    sceIoRemove(DATA_DIR "/update_result.txt");
    SceUID fd = sceIoOpen(DATA_DIR "/update_pending.txt",
                          SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (fd >= 0) { sceIoWrite(fd, "1\n", 2); sceIoClose(fd); }
    upd_stage("launch helper");
    save_config_now();
    /* Hands-off handoff v01.52: hardware v01.50->51 STILL showed
       SceShell "following application will close" on main->helper
       despite the gdc helper. Research vs PSVitaAlive (PSVAUPDT1,
       hardware-proven, helper is plain gd there): the differences
       were (1) launch flags 0xFFFFF, not 0x20000; (2) launch from
       the MAIN thread -- LaunchAppByUri from a worker thread is
       explicitly documented there as freezing/prompting on real
       hardware, and our launch ran on this worker; (3) no settle
       delay before launch; (4) plain PromotePkg for the helper,
       not PromotePkgWithRif. Mirror that shape exactly: worker
       only installs + marks pending, main loop (update_pump)
       launches by URI 0xFFFFF and ExitProcess immediately. */
    boot_log("helper ready - main thread must launch " HELPER_TITLEID);
    update_finish(UPD_RES_HELPER_READY);
    return sceKernelExitDeleteThread(0);
}
/* Post-update boot cleanup (v01.41 reopen fix). Hardware
 * v01.39 -> v01.40 still closed on reopening. That transition's
 * handoffs ran v01.39's old URI-launch code, but the reopened
 * v01.40 main still ran a cleanup THREAD 3s after boot that
 * loaded ScePaf + the promoter module into the live app and
 * DeletePkg'd the helper bubble -- the only post-reopen code
 * path that can take the whole process down with no crash
 * dialog, and it raced the shell still tearing the helper down.
 * Now: NO promoter/ScePaf on post-update boot at all. Read the
 * result synchronously on the main thread, show it, skip this
 * launch's auto-check (result OR pending file -- either proves
 * we just updated). The CC Updater bubble is deleted on the
 * NEXT normal launch (v01.43 helper_cleanup_worker), never on
 * this reopen boot. */
/* CC Updater bubble cleanup (v01.43, Justin: not needed on the
 * home screen). NEVER on the post-update reopen boot: that boot
 * loading ScePaf/promoter was the v01.41 reopen-close suspect,
 * racing shell teardown of the helper. Instead, on a later
 * NORMAL launch (no result/pending files), wait 20s, recheck
 * nothing update-related is in flight, then DeletePkg the
 * helper bubble. Also self-heals bubbles left by v01.41/v01.42.
 * Failure just retries next launch; next Install-now promotes a
 * fresh helper either way. */
static int helper_cleanup_worker(SceSize args, void *argp) {
    (void)args; (void)argp;
    sceKernelDelayThread(20 * 1000 * 1000);
    SceIoStat st;
    if (g_upd_busy ||
        sceIoGetstat(DATA_DIR "/update_result.txt", &st) >= 0 ||
        sceIoGetstat(DATA_DIR "/update_pending.txt", &st) >= 0 ||
        sceIoGetstat("ux0:app/" HELPER_TITLEID, &st) < 0) {
        boot_log("helper bubble cleanup skipped (busy/pending/gone)");
        return sceKernelExitDeleteThread(0);
    }
    int r = promoter_run(2, HELPER_TITLEID);
    boot_log("helper bubble DeletePkg rc=0x%08x", r);
    return sceKernelExitDeleteThread(0);
}
static int update_start_thread(int downloading);
static void update_cleanup_start(void) {
    /* v01.59: swap in a helper SELF staged by an in-place update.
       The helper could not overwrite updater.self while executing
       it, so it left updater.self.ccnew; main is not running it
       now, so the rename is safe. Do this before any update work
       so the next handoff LoadExecs the new helper. */
    {
        SceIoStat sst;
        if (sceIoGetstat("ux0:app/CCMD00001/updater.self.ccnew",
                         &sst) >= 0) {
            sceIoRemove("ux0:app/CCMD00001/updater.self");
            int sr = sceIoRename(
                "ux0:app/CCMD00001/updater.self.ccnew",
                "ux0:app/CCMD00001/updater.self");
            boot_log("staged updater.self swap rc=0x%08x", sr);
        }
    }
    SceIoStat st;
    int has_result =
        sceIoGetstat(DATA_DIR "/update_result.txt", &st) >= 0;
    int has_pending =
        sceIoGetstat(DATA_DIR "/update_pending.txt", &st) >= 0;
    if (!has_result && !has_pending) {
        if (sceIoGetstat("ux0:app/" HELPER_TITLEID, &st) >= 0) {
            SceUID thid = sceKernelCreateThread(
                "cc-helper-cleanup", helper_cleanup_worker,
                0x10000100, 256 * 1024, 0,
                SCE_KERNEL_CPU_MASK_USER_ALL, NULL);
            if (thid >= 0) sceKernelStartThread(thid, 0, NULL);
            boot_log("helper bubble cleanup scheduled (normal boot)");
        }
        return;
    }
    g_upd_auto_done = 1;
    boot_log("post-update boot: auto-check skipped this launch "
             "(result=%d pending=%d)", has_result, has_pending);
    if (has_result) {
        int sz = 0;
        unsigned char *res =
            read_file_alloc(DATA_DIR "/update_result.txt", &sz);
        char buf[256] = "";
        if (res && sz > 0) {
            int n = sz < (int)sizeof(buf) - 1 ? sz
                                              : (int)sizeof(buf) - 1;
            memcpy(buf, res, n); buf[n] = 0;
        }
        free(res);
        boot_log("post-update result: %s", buf);
        buf[strcspn(buf, "\r\n")] = 0;
        if (!strncmp(buf, "ok", 2))
            set_status("Update installed - now on v%s",
                       CC_VERSION_STR);
        else if (buf[0])
            set_status("Helper update failed [%s] now v%s - "
                       "VitaShell %s", buf, CC_VERSION_STR,
                       UPDATE_VPK_PATH);
    }
    sceIoRemove(DATA_DIR "/update_result.txt");
    sceIoRemove(DATA_DIR "/update_pending.txt");
    /* v01.56 resume: pending with NO result means the helper
       never ran/finished (hardware v01.54->55: LoadExec closed
       the app, helper never opened). If the staged VPK is still
       there, automatically retry the install handoff once per
       boot (max 3 boots, counter reset when a result lands) so
       reopening the app fully opens the updater by itself. */
    if (has_pending && !has_result &&
        sceIoGetstat(UPDATE_VPK_PATH, &st) >= 0) {
        int tries = 0, sz = 0;
        unsigned char *tb = read_file_alloc(
            DATA_DIR "/update_resume_tries.txt", &sz);
        if (tb && sz > 0) tries = atoi((char *)tb);
        free(tb);
        if (tries < 3) {
            char nb[8];
            int nn = snprintf(nb, sizeof(nb), "%d\n", tries + 1);
            SceUID fd = sceIoOpen(
                DATA_DIR "/update_resume_tries.txt",
                SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
            if (fd >= 0) { sceIoWrite(fd, nb, nn); sceIoClose(fd); }
            boot_log("pending without result - auto-resume "
                     "install (try %d)", tries + 1);
            set_status("Resuming update install...");
            update_start_thread(3);
        } else {
            boot_log("pending resume tries exhausted");
            sceIoRemove(DATA_DIR "/update_resume_tries.txt");
        }
    }
    if (has_result)
        sceIoRemove(DATA_DIR "/update_resume_tries.txt");
}
static int update_start_thread(int downloading) {
    if (g_upd_busy || g_upd_result_ready) return -1;
    g_upd_busy = downloading ? downloading : 1;
    g_upd_result = UPD_RES_NONE;
    g_upd_http_status = 0; g_upd_err = 0; g_upd_no_release = 0;
    g_upd_stage[0] = 0; g_upd_mbed_err = 0; g_upd_verify = 0;
    g_upd_dl_percent = -1; g_upd_dl_kb_done = 0; g_upd_dl_kb_total = 0;
    SceUID thid = sceKernelCreateThread(
        "cc-update",
        downloading == 3 ? update_install_worker :
        downloading ? update_download_worker : update_check_worker,
        /* 0x10000140 was INVALID (user priority range ends at
           0x100001BF encoded 64..191; 0x140=320) -- CreateThread
           failed 0x80028023 and no check ever ran (v01.23 photo).
           0x10000100 is the documented default priority. */
        0x10000100,
        512 * 1024, 0, SCE_KERNEL_CPU_MASK_USER_ALL, NULL);
    if (thid < 0) {
        boot_log("update thread create failed 0x%08x", thid);
        g_upd_busy = 0; g_upd_err = thid;
        return -1;
    }
    int r = sceKernelStartThread(thid, 0, NULL);
    if (r < 0) {
        boot_log("update thread start failed 0x%08x", r);
        sceKernelDeleteThread(thid);
        g_upd_busy = 0; g_upd_err = r;
        return -1;
    }
    return 0;
}
static void update_check_start(int manual) {
    if (g_upd_busy || g_upd_result_ready) {
        if (manual)
            set_status(g_upd_busy == 2 ? "Update download in progress..." :
                                         "Already checking for updates...");
        return;
    }
    g_upd_manual = manual;
    g_upd_auto_done = 1; /* a manual check satisfies the auto slot */
    if (update_start_thread(0) < 0) {
        if (manual)
            set_status("Update check could not start err 0x%08x", g_upd_err);
        return;
    }
    if (manual) set_status("Checking for updates...");
}
static void update_dialog_open(int mode) {
    int fresh = !g_upd_dialog_open;
    if (fresh) { g_input_swallow_release = 1;
                 g_input_swallow_until = now_ms() + 250; }
    if (fresh) g_upd_saved_focus = g_focus;
    g_upd_dialog_open = 1;
    g_upd_dialog_mode = mode;
    if ((mode == UPD_DLG_OPTIONS || mode == UPD_DLG_UPTODATE) && fresh) {
        update_notes_build(); /* latest + previous, pre-wrapped */
        g_upd_scroll = 0;
    }
    g_focus = (mode == UPD_DLG_OPTIONS || mode == UPD_DLG_DONE) ? 900 : 902;
}
static void update_dialog_close(void) {
    g_upd_dialog_open = 0;
    /* Never restore focus onto Settings' Exit app row (id 6, the
       bottom row): a stray Cross after dismissing would quit. */
    g_focus = (g_upd_saved_focus == 6) ? 9 : g_upd_saved_focus;
    g_input_swallow_release = 1;
    g_input_swallow_until = now_ms() + 350;
    boot_log("update dialog closed (Later/Close), focus=%d", g_focus);
}
static void update_download_start(void) {
    if (!g_upd_asset_url[0]) {
        set_status("This release has no .vpk asset - use View URL");
        boot_log("update download requested but release has no .vpk asset");
        return;
    }
    if (update_start_thread(1) < 0) {
        set_status("Download could not start err 0x%08x", g_upd_err);
        return;
    }
    update_dialog_open(UPD_DLG_PROGRESS);
}
/* Main-loop poll: consume worker results, fire the delayed
   auto-check. Never blocks; safe to call every frame. */
static void update_install_start(void) {
    if (update_start_thread(3) < 0) {
        set_status("Install could not start err 0x%08x", g_upd_err);
        return;
    }
    update_dialog_open(UPD_DLG_INSTALLING);
}
static void update_pump(void) {
    if (g_helper_launching) {
        long long now = now_ms();
        if (now >= g_helper_launch_poll_ms) {
            g_helper_launch_poll_ms = now + 100;
            SceUID hpid = 0;
            int gr = sceAppMgrGetIdByName(&hpid, HELPER_TITLEID);
            if (gr >= 0 && hpid > 0) {
                boot_log("helper confirmed running pid=0x%08x "
                         "after %d launch tr%s - exiting",
                         hpid, g_helper_launch_tries,
                         g_helper_launch_tries == 1 ? "y" : "ies");
                sceKernelExitProcess(0);
            }
        }
        if (now >= g_helper_launch_next_ms) {
            if (g_helper_launch_tries >= 8) {
                g_helper_launching = 0;
                g_upd_busy = 0;
                g_upd_err = -322;
                upd_stage("opening updater");
                boot_log("helper launch FAILED after 8 tries - "
                         "staying in app (pending kept)");
                set_status("Updater didn't open - tap Install "
                           "now to retry");
                if (g_upd_dialog_open)
                    update_dialog_open(UPD_DLG_DONE);
            } else {
                int t = g_helper_launch_tries++;
                int lr;
                if (t == 2 || t == 5) {
                    lr = sceAppMgrLaunchAppByName(
                        0x60000, HELPER_TITLEID, NULL);
                    boot_log("helper launch try %d by-name "
                             "rc=0x%08x", t + 1, lr);
                } else {
                    lr = sceAppMgrLaunchAppByUri(
                        0xFFFFF, "psgm:play?titleid=" HELPER_TITLEID);
                    boot_log("helper launch try %d by-uri "
                             "0xFFFFF rc=0x%08x", t + 1, lr);
                }
                char stg[64];
                snprintf(stg, sizeof(stg),
                         "opening updater (try %d)", t + 1);
                upd_stage(stg);
                g_helper_launch_next_ms = now + 2000;
            }
        }
    }
    if (g_upd_result_ready && !g_ime_active) {
        __sync_synchronize();
        int result = g_upd_result;
        g_upd_result_ready = 0;
        g_upd_busy = 0;
        if (result == UPD_RES_UPTODATE || result == UPD_RES_NEWER ||
            result == UPD_RES_ERROR) {
            long long now = (long long)time(NULL);
            if (now > 0) g_last_update_check = now;
            save_config();
        }
        switch (result) {
        case UPD_RES_NEWER:
            update_dialog_open(UPD_DLG_OPTIONS);
            break;
        case UPD_RES_UPTODATE:
            /* Show "You're up to date" once per launch only
               (v01.32): first manual check opens the notes panel;
               repeat checks (manual or auto) never reopen it --
               just a status line. Auto-check stays quiet and
               fires at most once per launch (g_upd_auto_done). */
            if (g_upd_manual && !g_upd_uptodate_shown) {
                g_upd_uptodate_shown = 1;
                update_dialog_open(UPD_DLG_UPTODATE);
            } else if (g_upd_manual) {
                set_status("You're up to date: v%s", CC_VERSION_STR);
            }
            break;
        case UPD_RES_ERROR:
            if (g_upd_manual) {
                if (g_upd_no_release)
                    set_status("No releases published yet for %s",
                               CC_GITHUB_REPO);
                else if (g_upd_http_status == 404)
                    set_status("Update check failed: no release found "
                               "(HTTP 404)");
                else if (g_upd_http_status)
                    set_status("Update check failed (HTTP %d)",
                               g_upd_http_status);
                else
                    set_status("Update failed at %s (mbed %d, "
                               "Sony 0x%08x) - see boot.log",
                               g_upd_stage[0] ? g_upd_stage : "network",
                               g_upd_mbed_err, g_upd_err);
            } /* auto-check errors stay silent */
            break;
        case UPD_RES_DOWNLOADED:
            if (g_upd_dialog_open) update_dialog_open(UPD_DLG_DONE);
            else set_status("Update downloaded - Settings > Check for "
                            "updates to install");
            break;
        case UPD_RES_HELPER_READY:
            /* Hands-off handoff v01.54: hardware v01.52->53 STILL
               showed SceShell "following application will close"
               with main-thread LaunchAppByUri 0xFFFFF (PSVitaAlive
               shape; only its updater->client direction is proven
               hands-off, same as ours). Any SceShell launch of a
               second title from a running gd title prompts. So do
               not ask SceShell at all: sceAppMgrLoadExec replaces
               THIS process image with the helper eboot in the same
               slot (RetroArch core-swap / vita_loader self-restart
               pattern) -- no game switch, no dialog. URI/by-name
               remain fallbacks if LoadExec errors. */
            /* v01.56: hardware v01.54->55 LoadExec of
               ux0:app/CCMDUPD01/eboot.bin just closed the app --
               helper never opened; reopening relaunched the
               updater. LoadExec only reliably execs SELFs inside
               the caller's own app0: mount (RetroArch cores,
               vita_loader self-restart); another title's eboot
               under ux0:app is rejected (INVALID_SELF_PATH /
               NOEXEC class) and the immediate ExitProcess after
               the URI fallback killed the handoff before the
               shell could act. Fix: helper SELF is now bundled
               in the main VPK as app0:updater.self and LoadExec'd
               from app0 with a real argv marking from-main, so
               the helper knows app0:eboot.bin is Couch Commander
               for the return trip. Fallbacks (only if LoadExec
               returns an error): URI then by-name, with a settle
               delay before ExitProcess so the shell launch is
               not torn down with us. */
            /* v01.59: helper in the main slot installs in-place
               first (promote there is 0x80101114 -- title still
               running); if that fails it launches the helper
               bubble and exits this slot, and the bubble waits
               for CCMD00001 to close before promoting. */
            /* v01.61 REDESIGN: no LoadExec, ever. Hardware
               v01.59->v01.60 STILL failed "helper
               rename+promote" 0x80101114 after a ~25s hang.
               Root causes, finally pinned:
               (1) A running Vita app may not write its own
                   directory (0x8001000d) -- the LoadExec'd
                   helper occupied CCMD00001, so its in-place
                   copy over ux0:app/CCMD00001 was doomed no
                   matter which file it skipped first.
               (2) In that same slot the promoter refuses over
                   the running title (0x80101114), rename or
                   not, because app0: is mounted from there.
               (3) The bubble it then launched spent ~24s in
                   wait_main_closed (8s poll + destroy + 15s
                   poll + settle) before its own promote
                   escalations also hit 0x80101114.
               PSVitaAlive (PSVAUPDT1) never does any of this:
               client installs the updater BUBBLE, launches it
               updater-style from the main thread
               (LaunchAppByUri 0xFFFFF) and ExitProcess
               immediately; the bubble -- a different title --
               promotes while the client is not running.
               Mirror that exactly. No settle delay. The
               helper now also installs in-place FIRST from
               the bubble (writing another title's dir is
               allowed) and shows a verbose stage log. */
            /* v01.66: hardware v01.63->v01.64 closed to
               LiveArea on the first attempt; reopening
               auto-resumed and the same launch then worked.
               LaunchAppByUri returned, we ExitProcess'd
               immediately, and the shell launch request died
               with us (freshly-promoted bubble registration
               lag makes the first launch the fragile one).
               Never exit blind again: stay in-app with the
               Installing dialog up, launch, then VERIFY the
               helper process exists (sceAppMgrGetIdByName)
               before exiting; retry the launch in-app for
               ~16s. The helper's DestroyOtherApp may kill us
               first -- that is the intended handoff, user
               sees CC Updater, never LiveArea. If every try
               fails we stay open with a retryable error. */
            boot_log("helper launch: verified handoff (v01.66)");
            g_helper_launching = 1;
            g_helper_launch_tries = 0;
            g_helper_launch_next_ms = 0;
            g_helper_launch_poll_ms = 0;
            g_upd_busy = 3;
            upd_stage("opening updater");
            if (!g_upd_dialog_open)
                update_dialog_open(UPD_DLG_INSTALLING);
            set_status("Opening updater...");
            break;
        case UPD_RES_INSTALLED:
            if (g_upd_dialog_open) update_dialog_open(UPD_DLG_INSTALLED);
            else set_status("Update installed - relaunch Couch Commander");
            break;
        case UPD_RES_INSTALL_ERROR:
            if (g_upd_dialog_open) update_dialog_open(UPD_DLG_DONE);
            set_status("Auto-install failed at %s err 0x%08x - "
                       "install %s in VitaShell",
                       g_upd_stage[0] ? g_upd_stage : "install",
                       g_upd_err, UPDATE_VPK_PATH);
            break;
        case UPD_RES_DL_ERROR:
            if (g_upd_dialog_open)
                update_dialog_open(UPD_DLG_OPTIONS);
            if (g_upd_http_status && g_upd_http_status != 200)
                set_status("Download failed (HTTP %d) - try again",
                           g_upd_http_status);
            else
                set_status("Download failed at %s err %d - "
                           "try again (see boot.log)",
                           g_upd_stage[0] ? g_upd_stage : "network",
                           g_upd_err);
            break;
        default: break;
        }
    }
    if (g_auto_update && !g_upd_auto_done && g_launch_ms &&
        !g_upd_busy && !g_upd_result_ready && !g_ime_active &&
        !g_upd_dialog_open &&
        now_ms() - g_launch_ms >= UPDATE_AUTO_DELAY_MS) {
        boot_log("update auto-check firing (%ds after launch)",
                 UPDATE_AUTO_DELAY_MS / 1000);
        update_check_start(0);
    }
}
/* "never" or local "YYYY-MM-DD HH:MM" for the Settings row. */
static void update_last_checked_str(char *out, int cap) {
    if (g_last_update_check <= 0) {
        copy_str(out, cap, "never");
        return;
    }
    time_t t = (time_t)g_last_update_check;
    struct tm *tmv = localtime(&t);
    if (!tmv || !strftime(out, cap, "%Y-%m-%d %H:%M", tmv))
        copy_str(out, cap, "unknown");
}

/* ---- cloud scenes (dynamic lightScene + DIY diyScene) ---- */
#define MAX_CLOUD_SCENES 64
typedef struct {
    char name[64];
    char instance[16];   /* lightScene | diyScene */
    char value[96];      /* {"id":..,"paramId":..} or plain id */
} CloudScene;
static CloudScene g_scenes[MAX_CLOUD_SCENES];
static int g_nscenes = 0;
static char g_scenes_note[160] = "";
static int g_scenes_dev = -1;
/* Parse one scenes response (Android parseCloudScenes, tolerant):
   "name":"X" ... "value":{...}|123 within ~220 chars. */
static void parse_cloud_scenes(const char *json, const char *instance) {
    const char *p = json;
    while (p && *p && g_nscenes < MAX_CLOUD_SCENES) {
        const char *np = strstr(p, "\"name\"");
        const char *sp = strstr(p, "\"sceneName\"");
        const char *hit = NULL;
        if (np && sp) hit = np < sp ? np : sp;
        else hit = np ? np : sp;
        if (!hit) break;
        char name[64];
        /* json_str needs the key at the hit; try both spellings */
        if (!json_str(hit, "name", name, sizeof(name)) &&
            !json_str(hit, "sceneName", name, sizeof(name))) {
            p = hit + 6;
            continue;
        }
        /* find value/sceneId within the next 220 chars, no [ or ] */
        const char *vp = NULL, *vkey = NULL;
        const char *cand1 = strstr(hit, "\"value\"");
        const char *cand2 = strstr(hit, "\"sceneId\"");
        if (cand1 && cand1 - hit < 220) { vp = cand1; vkey = "\"value\""; }
        if (cand2 && cand2 - hit < 220 && (!vp || cand2 < vp)) {
            vp = cand2; vkey = "\"sceneId\"";
        }
        p = hit + 6;
        if (!vp) continue;
        int bad = 0;
        for (const char *q = hit; q < vp; q++)
            if (*q == '[' || *q == ']') bad = 1;
        if (bad || !name[0] || !strcmp(name, instance)) continue;
        const char *v = strchr(vp + strlen(vkey), ':');
        if (!v) continue;
        v++;
        while (*v == ' ' || *v == '\t') v++;
        char value[96];
        if (*v == '{') {
            const char *e = strchr(v, '}');
            if (!e || e - v > 90) continue;
            snprintf(value, sizeof(value), "%.*s", (int)(e - v + 1), v);
            if (!strstr(value, "\"id\"")) continue;
        } else {
            char *end = NULL;
            long id = strtol(v, &end, 10);
            if (end == v) continue;
            snprintf(value, sizeof(value), "%ld", id);
        }
        int dup = 0;
        for (int i = 0; i < g_nscenes; i++)
            if (!strcmp(g_scenes[i].name, name) &&
                !strcmp(g_scenes[i].value, value) &&
                !strcmp(g_scenes[i].instance, instance)) dup = 1;
        if (dup) continue;
        CloudScene *sc = &g_scenes[g_nscenes++];
        copy_str(sc->name, sizeof(sc->name), name);
        copy_str(sc->instance, sizeof(sc->instance), instance);
        copy_str(sc->value, sizeof(sc->value), value);
    }
}
/* Load dynamic + DIY scenes for a Govee device. 0 ok (note set). */
static int govee_load_scenes(int idx) {
    g_nscenes = 0;
    g_scenes_dev = idx;
    g_scenes_note[0] = 0;
    if (!g_govee_key[0]) {
        copy_str(g_scenes_note, sizeof(g_scenes_note),
                 "Add a Govee API key in Settings to load cloud scenes. "
                 "Themes work over LAN with no key.");
        return -1;
    }
    if (govee_cloud_match(idx) < 0) {
        copy_str(g_scenes_note, sizeof(g_scenes_note),
                 "Couldn't match this light on your Govee account - "
                 "check the key (Settings > Test) and SKU in Edit.");
        return -1;
    }
    Device *d = &g_devs[idx];
    char sku[80], dev[200], req[32], body[512];
    json_esc(d->extra, sku, sizeof(sku));
    json_esc(d->token, dev, sizeof(dev));
    govee_req_id(req, sizeof(req));
    snprintf(body, sizeof(body),
        "{\"requestId\":\"%s\",\"payload\":{\"sku\":\"%s\",\"device\":\"%s\"}}",
        req, sku, dev);
    static char resp[65536];
    int st = 0;
    int n = govee_cloud_request("POST", "/router/api/v1/device/scenes",
                                body, resp, sizeof(resp), &st);
    if (n < 0 || st >= 400) {
        snprintf(g_scenes_note, sizeof(g_scenes_note),
                 "Couldn't load scenes (HTTP %d err 0x%08x). LAN themes "
                 "still work - see boot.log.", st, g_cloud_last_err);
        boot_log("cloud scenes load failed st=%d err=0x%08x",
                 st, g_cloud_last_err);
        return -1;
    }
    parse_cloud_scenes(resp, "lightScene");
    int dyn = g_nscenes;
    n = govee_cloud_request("POST", "/router/api/v1/device/diy-scenes",
                            body, resp, sizeof(resp), &st);
    if (n >= 0 && st < 400) parse_cloud_scenes(resp, "diyScene");
    else boot_log("cloud diy-scenes failed st=%d (dynamic kept)", st);
    boot_log("cloud scenes loaded dynamic=%d total=%d", dyn, g_nscenes);
    if (g_nscenes == 0)
        copy_str(g_scenes_note, sizeof(g_scenes_note),
                 "Govee returned no scenes for this light.");
    return 0;
}
static void govee_apply_scene(int idx, int scene_idx) {
    if (scene_idx < 0 || scene_idx >= g_nscenes) return;
    CloudScene *sc = &g_scenes[scene_idx];
    Device *d = &g_devs[idx];
    set_status("Applying %s...", sc->name);
    d->assumed_on = 1;
    if (govee_cloud_simple(idx, 0) < 0) {
        /* LAN fallback: at least turn it on locally */
        if (d->ip[0]) light_apply(idx, 0);
        set_status("Scene failed - cloud unreachable, LAN power sent");
        return;
    }
    char sku[80], dev[200], req[32], body[768];
    json_esc(d->extra, sku, sizeof(sku));
    json_esc(d->token, dev, sizeof(dev));
    govee_req_id(req, sizeof(req));
    snprintf(body, sizeof(body),
        "{\"requestId\":\"%s\",\"payload\":{\"sku\":\"%s\",\"device\":\"%s\","
        "\"capability\":{\"type\":\"devices.capabilities.dynamic_scene\","
        "\"instance\":\"%s\",\"value\":%s}}}",
        req, sku, dev, sc->instance, sc->value);
    if (govee_cloud_control_body(body) < 0) {
        set_status("Scene failed: %s (see boot.log)", sc->name);
        return;
    }
    save_config();
    set_status("%s applied", sc->name);
}

/* ---------------- light actions (ported protocol builders) ---------------- */
static int lifx_packet(unsigned char *p, int type, const unsigned char *target,
                       const unsigned char *payload, int plen, int res_req) {
    int size = 36 + plen;
    memset(p, 0, size);
    p[0] = size & 0xFF; p[1] = (size >> 8) & 0xFF;
    int frame = 1024 | (1 << 12) | (target ? 0 : (1 << 13));
    p[2] = frame & 0xFF; p[3] = (frame >> 8) & 0xFF;
    unsigned int src = 0x434F5543; /* "COUC" */
    memcpy(p + 4, &src, 4);
    if (target) memcpy(p + 8, target, 6);
    p[22] = res_req ? 1 : 0;
    p[23] = 1;
    p[32] = type & 0xFF; p[33] = (type >> 8) & 0xFF;
    if (payload && plen) memcpy(p + 36, payload, plen);
    return size;
}
static int hex_bytes(const char *hex, unsigned char *out, int max) {
    int n = 0;
    while (hex[0] && hex[1] && n < max) {
        char tmp[3] = { hex[0], hex[1], 0 };
        out[n++] = (unsigned char)strtol(tmp, NULL, 16);
        hex += 2;
    }
    return n;
}
/* Exit Govee razer/DreamView streaming mode. A theme leaves the
   light in razer mode, where it ignores manual turn/brightness/
   colorwc commands (Android sends lanRazerDisable before color;
   we send it before every manual op so control always works,
   even after an app restart mid-theme). */
static void govee_razer_disable(Device *d) {
    if (!d->ip[0]) return;
    unsigned char dis[] = {0xBB, 0, 1, 0xB1, 0, 0x0B};
    char b64[32], body[128];
    b64_encode(dis, 6, b64);
    snprintf(body, sizeof(body),
             "{\"msg\":{\"cmd\":\"razer\",\"data\":{\"pt\":\"%s\"}}}",
             b64);
    udp_send(d->ip, 4003, body, strlen(body), 0);
}
/* op: 0=power(on), 1=brightness(pct), 2=color(r,g,b + current brightness) */
static void light_apply(int idx, int op) {
    Device *d = &g_devs[idx];
    char body[512], path[512], buf[2048];
    int st = 0;
    switch (d->platform) {
    case PL_GOVEE: {
        if (op == 0)
            snprintf(body, sizeof(body),
                "{\"msg\":{\"cmd\":\"turn\",\"data\":{\"value\":%d}}}", d->assumed_on ? 1 : 0);
        else if (op == 1)
            snprintf(body, sizeof(body),
                "{\"msg\":{\"cmd\":\"brightness\",\"data\":{\"value\":%d}}}",
                clampi(d->brightness, 1, 100));
        else
            snprintf(body, sizeof(body),
                "{\"msg\":{\"cmd\":\"colorwc\",\"data\":{\"color\":{\"r\":%d,\"g\":%d,\"b\":%d},"
                "\"colorTemInKelvin\":0}}}", d->r, d->g, d->b);
        int lan_ok = 0;
        if (d->ip[0]) {
            govee_razer_disable(d);
            sceKernelDelayThread(50 * 1000);
            lan_ok = udp_send(d->ip, 4003, body, strlen(body), 0) == 0;
            if (!lan_ok && (g_net_last_err == 64 || g_net_last_err == 65 ||
                            g_net_last_err == 51 || g_net_last_err == 50)) {
                /* EHOSTDOWN(64)/EHOSTUNREACH(65): stored IP is stale
                   (DHCP moved the light) or host is off Wi-Fi.
                   Rediscover by device id/sku and retry at the
                   light's current IP before giving up on LAN. */
                boot_log("govee manual host-down err=%d ip=%s - rediscovering",
                         g_net_last_err, d->ip);
                if (govee_rediscover(idx) >= 0) {
                    govee_razer_disable(d);
                    sceKernelDelayThread(50 * 1000);
                    lan_ok = udp_send(d->ip, 4003, body, strlen(body), 0) == 0;
                }
                if (!lan_ok && govee_broadcast_send(body) == 0) {
                    lan_ok = 1;
                    boot_log("govee manual via broadcast fallback");
                }
            }
            if (lan_ok) { /* UDP: repeat once for reliability */
                sceKernelDelayThread(40 * 1000);
                udp_send(d->ip, 4003, body, strlen(body), 0);
            }
            boot_log("govee manual op=%d ip=%s lan_ok=%d stage=%d err=0x%08x",
                     op, d->ip, lan_ok, g_net_last_stage, g_net_last_err);
        }
        if (!lan_ok) {
            /* LAN first (Android order); cloud API key as fallback */
            if (govee_cloud_simple(idx, op) == 0)
                set_status("Govee via cloud (LAN unreachable)");
            else if (d->ip[0])
                set_status("Govee send failed err 0x%08x (LAN Control on?)",
                           g_net_last_err);
            else
                set_status("Govee needs LAN IP or API key (Settings)");
        }
        break;
    }
    case PL_WIZ: {
        if (op == 0)
            snprintf(body, sizeof(body),
                "{\"id\":1,\"method\":\"setPilot\",\"params\":{\"state\":%s}}",
                d->assumed_on ? "true" : "false");
        else if (op == 1)
            snprintf(body, sizeof(body),
                "{\"id\":1,\"method\":\"setPilot\",\"params\":{\"state\":true,\"dimming\":%d}}",
                clampi(d->brightness, 10, 100));
        else
            snprintf(body, sizeof(body),
                "{\"id\":1,\"method\":\"setPilot\",\"params\":{\"state\":true,\"r\":%d,\"g\":%d,"
                "\"b\":%d,\"c\":0,\"w\":0,\"dimming\":%d}}",
                d->r, d->g, d->b, clampi(d->brightness, 10, 100));
        if (udp_send(d->ip, 38899, body, strlen(body), 0) < 0)
            set_status("WiZ send failed err 0x%08x", g_net_last_err);
        break;
    }
    case PL_HUE: {
        if (!d->token[0]) { set_status("Hue not paired - Triangle > Pair (press bridge button)"); return; }
        const char *lid = d->extra[0] ? d->extra : "1";
        snprintf(path, sizeof(path), "/api/%s/lights/%s/state", d->token, lid);
        if (op == 0) snprintf(body, sizeof(body), "{\"on\":%s}", d->assumed_on ? "true" : "false");
        else if (op == 1)
            snprintf(body, sizeof(body), "{\"on\":true,\"bri\":%d}",
                     clampi(d->brightness * 254 / 100, 1, 254));
        else {
            int h, s, v; rgb_to_hsv(d->r, d->g, d->b, &h, &s, &v);
            snprintf(body, sizeof(body),
                "{\"on\":true,\"bri\":%d,\"hue\":%d,\"sat\":%d}",
                clampi(d->brightness * 254 / 100, 1, 254),
                h * 65535 / 360, s * 254 / 100);
        }
        if (http_request(d->ip, 80, "PUT", path, body, buf, sizeof(buf), &st) < 0)
            set_status("Hue unreachable at %s (stage %d err 0x%08x)", d->ip, g_net_last_stage, g_net_last_err);
        break;
    }
    case PL_YEELIGHT: {
        if (op == 0)
            snprintf(body, sizeof(body),
                "{\"id\":1,\"method\":\"set_power\",\"params\":[\"%s\",\"smooth\",300]}\r\n",
                d->assumed_on ? "on" : "off");
        else if (op == 1)
            snprintf(body, sizeof(body),
                "{\"id\":1,\"method\":\"set_bright\",\"params\":[%d,\"smooth\",300]}\r\n",
                clampi(d->brightness, 1, 100));
        else
            snprintf(body, sizeof(body),
                "{\"id\":1,\"method\":\"set_rgb\",\"params\":[%d,\"smooth\",300]}\r\n",
                (d->r << 16) | (d->g << 8) | d->b);
        int s = tcp_connect(d->ip, 55443, 2500);
        if (s < 0) { set_status("Yeelight unreachable at %s err 0x%08x (LAN Control on?)", d->ip, g_net_last_err); break; }
        if (send_all(s, body, strlen(body)) < 0)
            set_status("Yeelight send failed err 0x%08x", net_errno());
        sceNetSocketClose(s);
        break;
    }
    case PL_NANOLEAF: {
        if (!d->token[0]) { set_status("Nanoleaf not paired - hold power 5-7s, Triangle > Pair"); return; }
        snprintf(path, sizeof(path), "/api/v1/%s/state", d->token);
        if (op == 0) snprintf(body, sizeof(body), "{\"on\":{\"value\":%s}}",
                              d->assumed_on ? "true" : "false");
        else if (op == 1) snprintf(body, sizeof(body), "{\"brightness\":{\"value\":%d}}",
                                   clampi(d->brightness, 0, 100));
        else {
            int h, s, v; rgb_to_hsv(d->r, d->g, d->b, &h, &s, &v);
            snprintf(body, sizeof(body),
                "{\"hue\":{\"value\":%d},\"sat\":{\"value\":%d},\"brightness\":{\"value\":%d}}",
                h, s, clampi(d->brightness, 0, 100));
        }
        if (http_request(d->ip, 16021, "PUT", path, body, buf, sizeof(buf), &st) < 0)
            set_status("Nanoleaf unreachable at %s (stage %d err 0x%08x)", d->ip, g_net_last_stage, g_net_last_err);
        break;
    }
    case PL_LIFX: {
        unsigned char target[6], pkt[64];
        int have = hex_bytes(d->extra, target, 6) == 6;
        int n;
        if (op == 0) {
            unsigned char pl[6] = {0};
            unsigned short lvl = d->assumed_on ? 65535 : 0;
            memcpy(pl, &lvl, 2);
            unsigned int dur = 300; memcpy(pl + 2, &dur, 4);
            n = lifx_packet(pkt, 117, have ? target : NULL, pl, 6, 0);
        } else {
            int h, s, v; rgb_to_hsv(d->r, d->g, d->b, &h, &s, &v);
            unsigned char pl[13] = {0};
            unsigned short hh = h * 65535 / 360, ss = s * 65535 / 100,
                           bb = clampi(d->brightness, 0, 100) * 65535 / 100, kk = 3500;
            memcpy(pl + 1, &hh, 2); memcpy(pl + 3, &ss, 2);
            memcpy(pl + 5, &bb, 2); memcpy(pl + 7, &kk, 2);
            unsigned int dur = 300; memcpy(pl + 9, &dur, 4);
            n = lifx_packet(pkt, 102, have ? target : NULL, pl, 13, 0);
        }
        if (udp_send(d->ip, 56700, pkt, n, have ? 0 : 1) < 0)
            set_status("LIFX send failed err 0x%08x", g_net_last_err);
        break;
    }
    default: break;
    }
}
/* ---------------- animated themes (Android ThemeProtocol port) ----
 * All 14 built-ins, same palettes + animation math (tick ~8/sec at
 * Normal speed). Govee RGBIC: segment frames over LAN razer
 * streaming (H619A = 20 segments, Android knownLanSegments), or
 * cloud segmentedColorRgb grouped by color when there's no LAN IP
 * (slow + rate-limited, like Android). Other lights: single-color
 * cycling. Cross plays; Circle just goes back and the theme KEEPS
 * PLAYING (pump runs globally in the main loop + discovery loops).
 * Stop: Triangle / Stop button (freeze colors), power toggle,
 * manual color/brightness, or applying a cloud scene. */
enum ThemeAnim { TA_STATIC, TA_FLOW, TA_CHASE, TA_PULSE, TA_TWINKLE, TA_ALTERNATE };
typedef struct {
    const char *name;
    int anim;
    int palette[6];
    int npal;
} CcTheme;
static const CcTheme CC_THEMES[] = {
    { "Christmas",    TA_ALTERNATE, {0xE02020,0x18B048,0xFFD23C,0xFFFFFF}, 4 },
    { "Halloween",    TA_TWINKLE,   {0xFF6A00,0x7A1FD0,0x1AFF5A,0x200030}, 4 },
    { "July 4th",     TA_CHASE,     {0xE02030,0xFFFFFF,0x2040E0}, 3 },
    { "Valentine",    TA_PULSE,     {0xFF2A6A,0xFF7AB0,0xC00040}, 3 },
    { "Rainbow Flow", TA_FLOW,      {0xFF0000,0xFF8000,0xFFD800,0x20D040,0x2080FF,0x8020FF}, 6 },
    { "Ocean Waves",  TA_FLOW,      {0x0030A0,0x0080D0,0x20D0C8,0x80F0E0}, 4 },
    { "Sunset Glow",  TA_STATIC,    {0xFF5A20,0xFF9040,0xFFC860,0xB03080}, 4 },
    { "Aurora",       TA_FLOW,      {0x00E080,0x00B0A0,0x4060E0,0xA040E0}, 4 },
    { "Party",        TA_CHASE,     {0xFF2080,0xFFD000,0x00E0FF,0x40FF40}, 4 },
    { "Game Room",    TA_FLOW,      {0x30FF60,0x8020FF,0x102040}, 3 },
    { "Fireplace",    TA_TWINKLE,   {0xFF4000,0xFF8000,0xFFC040,0x801000}, 4 },
    { "Movie Night",  TA_STATIC,    {0x302050,0x483070,0x201838}, 3 },
    { "Candy",        TA_ALTERNATE, {0xFF60B0,0x60E0FF,0xFFE060,0x90FF90}, 4 },
    { "Ice",          TA_PULSE,     {0xA0E8FF,0x4080FF,0xE0FFFF}, 3 },
};
#define N_CC_THEMES 14
static const char *theme_anim_name(int anim) {
    switch (anim) {
    case TA_FLOW: return "Flow";
    case TA_CHASE: return "Chase";
    case TA_PULSE: return "Pulse";
    case TA_TWINKLE: return "Twinkle";
    case TA_ALTERNATE: return "Alternate";
    default: return "Static";
    }
}
static int theme_lerp(int a, int b, double t) {
    int r = (int)lround(((a >> 16) & 255) + (((b >> 16) & 255) - ((a >> 16) & 255)) * t);
    int g = (int)lround(((a >> 8) & 255) + (((b >> 8) & 255) - ((a >> 8) & 255)) * t);
    int bl = (int)lround((a & 255) + ((b & 255) - (a & 255)) * t);
    return (r << 16) | (g << 8) | bl;
}
static int theme_scale(int c, double f) {
    if (f < 0) f = 0; if (f > 1) f = 1;
    return ((int)(((c >> 16) & 255) * f) << 16) |
           ((int)(((c >> 8) & 255) * f) << 8) | (int)((c & 255) * f);
}
static int theme_gradient_at(const CcTheme *t, double pos, int wrap) {
    if (t->npal == 1) return t->palette[0] & 0xFFFFFF;
    double p = wrap ? fmod(fmod(pos, 1.0) + 1.0, 1.0)
                    : (pos < 0 ? 0 : (pos > 1 ? 1 : pos));
    double x = p * (wrap ? t->npal : t->npal - 1);
    int i = (int)floor(x);
    double f = x - i;
    if (!wrap && i >= t->npal - 1) return t->palette[t->npal - 1] & 0xFFFFFF;
    return theme_lerp(t->palette[i % t->npal],
                      t->palette[(i + 1) % t->npal], f);
}
/* Segment colors for a theme at tick (exact Android frame()). */
static void theme_frame(const CcTheme *t, int count, int tick, int *out) {
    if (count <= 0) return;
    for (int i = 0; i < count; i++) {
        double pos = count == 1 ? 0 : (double)i / (count - 1);
        switch (t->anim) {
        case TA_FLOW:
            out[i] = theme_gradient_at(t, (double)i / count + tick * 0.02, 1);
            break;
        case TA_CHASE: {
            if (count == 1) { /* single light: cycle the palette */
                out[i] = t->palette[(tick / 4) % t->npal] & 0xFFFFFF;
                break;
            }
            int base = t->palette[i % t->npal];
            int head = ((tick % count) + count) % count;
            int dist = abs(i - head);
            if (count - dist < dist) dist = count - dist;
            out[i] = theme_scale(base, dist == 0 ? 1.0 : dist == 1 ? 0.55 : 0.22);
            break;
        }
        case TA_PULSE: {
            double f = 0.45 + 0.55 * (0.5 + 0.5 * sin(tick * 0.35));
            out[i] = theme_scale(theme_gradient_at(t, pos, 0), f);
            break;
        }
        case TA_TWINKLE: {
            int base = t->palette[i % t->npal];
            long long h = (long long)(i + 1) * 2654435761LL ^
                          (long long)(tick / 2) * 40503LL;
            double f = 0.25 + 0.75 * (((h >> 16) & 0xFF) / 255.0);
            out[i] = theme_scale(base, f);
            break;
        }
        case TA_ALTERNATE: {
            int shift = (tick / 6) % t->npal;
            out[i] = t->palette[(i + shift) % t->npal] & 0xFFFFFF;
            break;
        }
        default:
            out[i] = theme_gradient_at(t, pos, 0);
            break;
        }
    }
}
static int govee_seg_count(Device *d) {
    if (!strcasecmp(d->extra, "H619A") || !strcasecmp(d->extra, "H70B1"))
        return 20;
    if (!strcasecmp(d->extra, "H619D")) return 15;
    return 15; /* unknown RGBIC: Android LAN default sections */
}
/* One razer streaming frame (Android lanRazerFrame). */
static int govee_razer_send_dest(int idx, const int *colors, int n, int first,
                                 const char *dest) {
    Device *d = &g_devs[idx];
    if (!dest) dest = d->ip;
    char b64[512], body[1024];
    if (first) {
        unsigned char turn[] = {0};
        (void)turn;
        snprintf(body, sizeof(body),
                 "{\"msg\":{\"cmd\":\"turn\",\"data\":{\"value\":1}}}");
        udp_send(dest, 4003, body, strlen(body), 0);
        sceKernelDelayThread(100 * 1000);
        unsigned char en[] = {0xBB, 0, 1, 0xB1, 1, 0x0A};
        b64_encode(en, 6, b64);
        snprintf(body, sizeof(body),
                 "{\"msg\":{\"cmd\":\"razer\",\"data\":{\"pt\":\"%s\"}}}", b64);
        udp_send(dest, 4003, body, strlen(body), 0);
        sceKernelDelayThread(60 * 1000);
    }
    unsigned char pkt[7 + 3 * 32];
    if (n > 32) n = 32;
    int len = 2 + 3 * n;
    pkt[0] = 0xBB; pkt[1] = (len >> 8) & 0xFF; pkt[2] = len & 0xFF;
    pkt[3] = 0xB0; pkt[4] = 1; pkt[5] = (unsigned char)n;
    for (int i = 0; i < n; i++) {
        pkt[6 + 3 * i] = (colors[i] >> 16) & 0xFF;
        pkt[7 + 3 * i] = (colors[i] >> 8) & 0xFF;
        pkt[8 + 3 * i] = colors[i] & 0xFF;
    }
    int xr = 0;
    for (int i = 0; i < 6 + 3 * n; i++) xr ^= pkt[i];
    pkt[6 + 3 * n] = (unsigned char)xr;
    b64_encode(pkt, 7 + 3 * n, b64);
    snprintf(body, sizeof(body),
             "{\"msg\":{\"cmd\":\"razer\",\"data\":{\"pt\":\"%s\"}}}", b64);
    return udp_send(dest, 4003, body, strlen(body), 0);
}
static int govee_razer_send(int idx, const int *colors, int n, int first) {
    return govee_razer_send_dest(idx, colors, n, first, NULL);
}
/* Cloud segmented frame, grouped by color (Android goveeSegmentSend
   cloud path). Slow: one rate-limited POST per distinct color. */
static int govee_cloud_frame(int idx, const int *colors, int n, int first) {
    Device *d = &g_devs[idx];
    if (govee_cloud_match(idx) < 0) return -1;
    if (first) {
        d->assumed_on = 1;
        if (govee_cloud_simple(idx, 0) < 0) return -1;
    }
    char sku[80], dev[200];
    json_esc(d->extra, sku, sizeof(sku));
    json_esc(d->token, dev, sizeof(dev));
    int sent_any = 0;
    for (int i = 0; i < n; i++) {
        int c = colors[i] & 0xFFFFFF;
        int seen = 0;
        for (int j = 0; j < i; j++)
            if ((colors[j] & 0xFFFFFF) == c) seen = 1;
        if (seen) continue;
        char segs[160] = "";
        int o = 0;
        for (int j = 0; j < n; j++) {
            if ((colors[j] & 0xFFFFFF) != c) continue;
            o += snprintf(segs + o, sizeof(segs) - o, "%s%d",
                          o ? "," : "", j);
            if (o > (int)sizeof(segs) - 8) break;
        }
        char req[32], body[768];
        govee_req_id(req, sizeof(req));
        snprintf(body, sizeof(body),
            "{\"requestId\":\"%s\",\"payload\":{\"sku\":\"%s\","
            "\"device\":\"%s\",\"capability\":{\"type\":"
            "\"devices.capabilities.segment_color_setting\",\"instance\":"
            "\"segmentedColorRgb\",\"value\":{\"segment\":[%s],\"rgb\":%d}}}}",
            req, sku, dev, segs, c);
        if (govee_cloud_control_body(body) == 0) sent_any = 1;
        else return sent_any ? 0 : -1;
    }
    return sent_any ? 0 : -1;
}
/* Animation state: one playing theme at a time (Android token). */
static int g_anim_dev = -1;
static int g_anim_theme = -1;
static int g_anim_tick = 0;
static long long g_anim_next_ms = 0;
static int g_anim_cloud = 0; /* LAN host-down: frames via cloud API */
static int g_anim_bcast = 0; /* LAN host-down: frames via broadcast */
/* Last frame actually sent, so stopping can freeze on it. */
static int g_anim_last_colors[32];
static int g_anim_last_n = 0;
static int g_anim_last_valid = 0;
static int g_theme_starting = 0; /* pump must not fire mid-start (rediscover) */
static int theme_interval_ms(Device *d) {
    static const int speeds[3] = { 280, 140, 70 }; /* Android: 140 */
    int ms = speeds[clampi(g_theme_speed, 0, 2)];
    if (d->platform == PL_GOVEE && (!d->ip[0] || g_anim_cloud)) return 1500; /* cloud */
    if (d->platform == PL_HUE || d->platform == PL_NANOLEAF)
        return ms < 500 ? 500 : ms;
    if (d->platform == PL_YEELIGHT) return ms < 300 ? 300 : ms;
    return ms;
}
/* Freeze the light on the theme's last frame.
   Do NOT send razer-disable here: exiting DreamView/razer mode makes
   the strip revert to whatever static color it had before the theme
   started (Justin's Circle-stop bug). Android's Stop likewise just
   stops sending frames and leaves the sections as they are. So we
   re-send the final segment frame (twice, UDP has no ack) and leave
   the light in razer mode holding it. The next manual power/color/
   brightness command still works: light_apply() sends razer-disable
   immediately before its own command. Cloud segmentedColorRgb and
   single-color lights already persist their last state, so they
   need no freeze packet. */
static void theme_freeze_last(void) {
    if (!g_anim_last_valid || g_anim_dev < 0 || g_anim_dev >= g_ndevs)
        return;
    Device *d = &g_devs[g_anim_dev];
    if (d->platform != PL_GOVEE || g_anim_cloud || !d->ip[0]) return;
    char dest[48];
    copy_str(dest, sizeof(dest), d->ip);
    if (g_anim_bcast) {
        char *dot = strrchr(dest, '.');
        if (dot) strcpy(dot + 1, "255");
    }
    for (int i = 0; i < 2; i++) {
        govee_razer_send_dest(g_anim_dev, g_anim_last_colors,
                              g_anim_last_n, 0, dest);
        if (i == 0) sceKernelDelayThread(60 * 1000);
    }
    boot_log("theme freeze dev=%d segs=%d dest=%s (no razer-disable)",
             g_anim_dev, g_anim_last_n, dest);
}
static void theme_stop(int announce) {
    if (g_anim_theme < 0) return;
    /* User-facing stop (Triangle / Stop button) freezes on the last
       frame. Internal stops (manual color/power/brightness, scene,
       new theme) skip the freeze packet because the command that
       follows immediately replaces the light's state anyway -- but
       they must not razer-disable either, or the strip flashes back
       to its pre-theme color first. */
    if (announce) theme_freeze_last();
    boot_log("theme stop dev=%d theme=%s tick=%d freeze=%d", g_anim_dev,
             CC_THEMES[g_anim_theme].name, g_anim_tick, announce);
    if (announce)
        set_status("%s stopped - colors frozen",
                   CC_THEMES[g_anim_theme].name);
    g_anim_theme = -1;
    g_anim_dev = -1;
    g_anim_cloud = 0;
    g_anim_bcast = 0;
    g_anim_last_valid = 0;
    g_anim_last_n = 0;
}
static int theme_send_frame(int first) {
    Device *d = &g_devs[g_anim_dev];
    const CcTheme *t = &CC_THEMES[g_anim_theme];
    if (d->platform == PL_GOVEE) {
        int n = govee_seg_count(d);
        int colors[32];
        theme_frame(t, n, g_anim_tick, colors);
        int rc;
        if (g_anim_cloud) {
            rc = govee_cloud_frame(g_anim_dev, colors, n, first);
        } else if (g_anim_bcast) {
            char bcast[48];
            /* subnet broadcast of the stored IP */
            copy_str(bcast, sizeof(bcast), d->ip);
            char *dot = strrchr(bcast, '.');
            if (dot) strcpy(dot + 1, "255");
            rc = govee_razer_send_dest(g_anim_dev, colors, n, first, bcast);
        } else if (d->ip[0]) {
            rc = govee_razer_send(g_anim_dev, colors, n, first);
        } else {
            rc = govee_cloud_frame(g_anim_dev, colors, n, first);
        }
        if (rc == 0) {
            memcpy(g_anim_last_colors, colors, sizeof(int) * n);
            g_anim_last_n = n;
            g_anim_last_valid = 1;
        }
        return rc;
    }
    int c = 0;
    theme_frame(t, 1, g_anim_tick, &c);
    g_anim_last_colors[0] = c;
    g_anim_last_n = 1;
    g_anim_last_valid = 1;
    d->r = (c >> 16) & 255; d->g = (c >> 8) & 255; d->b = c & 255;
    d->assumed_on = 1;
    light_apply(g_anim_dev, 2);
    return 0;
}
static void theme_start(int idx, int theme_idx) {
    if (idx < 0 || idx >= g_ndevs || theme_idx < 0 ||
        theme_idx >= N_CC_THEMES) return;
    theme_stop(0);
    g_theme_starting = 1;
    g_anim_dev = idx;
    g_anim_theme = theme_idx;
    g_anim_tick = 0;
    Device *d = &g_devs[idx];
    d->assumed_on = 1;
    const CcTheme *t = &CC_THEMES[theme_idx];
    boot_log("theme start dev=%d %s anim=%s platform=%s ip=%s",
             idx, t->name, theme_anim_name(t->anim),
             PLATFORM_NAMES[d->platform], d->ip[0] ? d->ip : "(cloud)");
    g_anim_cloud = 0;
    g_anim_bcast = 0;
    g_anim_last_valid = 0;
    g_anim_last_n = 0;
    int frame_rc = theme_send_frame(1);
    if (frame_rc < 0 && d->platform == PL_GOVEE && d->ip[0] &&
        (g_net_last_err == 64 || g_net_last_err == 65 ||
         g_net_last_err == 51 || g_net_last_err == 50)) {
        /* EHOSTDOWN: stale IP. Rediscover, retry; then broadcast;
           then cloud API. Previously themes never fell back at all
           when an IP was stored, so neither LAN nor API worked. */
        boot_log("theme host-down err=%d ip=%s - rediscovering",
                 g_net_last_err, d->ip);
        if (govee_rediscover(idx) >= 0)
            frame_rc = theme_send_frame(1);
        if (frame_rc < 0) {
            g_anim_bcast = 1;
            frame_rc = theme_send_frame(1);
            if (frame_rc < 0) g_anim_bcast = 0;
            else boot_log("theme via broadcast fallback");
        }
        if (frame_rc < 0 && g_govee_key[0]) {
            g_anim_cloud = 1;
            frame_rc = theme_send_frame(1);
            if (frame_rc < 0) g_anim_cloud = 0;
            else boot_log("theme via cloud fallback");
        }
    }
    if (frame_rc < 0) {
        boot_log("theme start FAILED %s ip=%s stage=%d err=0x%08x net_ready=%d",
                 t->name, d->ip, g_net_last_stage, g_net_last_err,
                 g_net_ready);
        set_status("%s failed - %s (stage %d err 0x%08x)", t->name,
                   d->platform == PL_GOVEE && !d->ip[0]
                       ? "cloud unreachable (key? boot.log)"
                       : "light unreachable",
                   g_net_last_stage, g_net_last_err);
        g_anim_theme = -1; g_anim_dev = -1;
        g_anim_cloud = 0; g_anim_bcast = 0;
        g_anim_last_valid = 0; g_anim_last_n = 0;
        g_theme_starting = 0;
        return;
    }
    save_config();
    if (t->anim == TA_STATIC) {
        set_status("%s applied", t->name);
        g_anim_theme = -1; g_anim_dev = -1;
        g_anim_cloud = 0; g_anim_bcast = 0;
        g_anim_last_valid = 0; g_anim_last_n = 0;
        g_theme_starting = 0;
        return;
    }
    g_theme_starting = 0;
    g_anim_tick = 1;
    g_anim_next_ms = now_ms() + theme_interval_ms(d);
    set_status("Playing %s%s - Triangle stops, Circle back keeps playing", t->name,
               g_anim_cloud ? " (cloud, slow)" :
               g_anim_bcast ? " (broadcast)" : "");
}
/* Called every main-loop frame (any screen) and inside the blocking
   discovery/rediscover/subnet loops, so a theme keeps playing while
   navigating home, TVs, settings, add/search, etc. Only Triangle /
   Stop, manual override, power, scene, or repeated send failure
   stops it. */
static void theme_anim_pump(void) {
    if (g_anim_theme < 0 || g_theme_starting) return;
    if (g_anim_dev < 0 || g_anim_dev >= g_ndevs ||
        g_devs[g_anim_dev].kind != KIND_LIGHT) {
        theme_stop(0);
        return;
    }
    long long t = now_ms();
    if (t < g_anim_next_ms) return;
    if (theme_send_frame(0) < 0) {
        static int strikes = 0;
        if (++strikes < 3) {
            g_anim_next_ms = now_ms() + 300;
            return;
        }
        strikes = 0;
        set_status("%s stopped - light unreachable (err 0x%08x)",
                   CC_THEMES[g_anim_theme].name, g_net_last_err);
        theme_stop(0);
        return;
    }
    g_anim_tick++;
    g_anim_next_ms = now_ms() + theme_interval_ms(&g_devs[g_anim_dev]);
}
static void light_power_toggle(int idx) {
    if (g_anim_dev == idx) theme_stop(0);
    Device *d = &g_devs[idx];
    d->assumed_on = !d->assumed_on;
    light_apply(idx, 0);
    d->power_state = PWR_CHECKING; d->power_known = 0;
    d->power_retries = 0; d->power_next_try_ms = now_ms() + 800;
    copy_str(d->power_diag, sizeof(d->power_diag),
             "toggle sent, verifying over network");
    set_status("%s %s", d->name, d->assumed_on ? "on" : "off");
    save_config();
}


/* ---------------- real power-state fetch (v01.20) ----------------
 * Android parity: fetch IMMEDIATELY on open / Home / resume,
 * ALL devices in PARALLEL (one nonblocking probe slot each),
 * network-only truth: Checking (grey) -> On (green) / Off (red)
 * from the device's actual reply, or No reply (amber) after
 * retries. Stored state is never shown as fact.
 *   Roku device-info power-mode | Samsung /api/v2/ PowerState
 *   LG getPowerState over live session (else No reply)
 *   Fire/Android signature-only ADB connect (never Allow prompt)
 *     + dumpsys mWakefulness
 *   Govee devStatus | WiZ getPilot | LIFX GetPower | Yeelight
 *   get_prop | Hue state.on | Nanoleaf state/on
 * Aggressive wake (below): rediscover, repeated WoL, Roku
 * PowerOn+Home, Fire ADB wake, 15s probe loop, stage diagnostics
 * in Settings > Power diagnostics + boot.log. */
static int g_screen; /* fwd: defined with UI state; SCR_HOME=0 */
static int udp_listen_socket(int port, int broadcast); /* discovery, below */
static void wake_start(int idx);
static void roku_learn_mac(Device *d, const char *body);
typedef struct {
    int active, sock, epoll, stage, udp;
    long long deadline;
    char req[1024]; int req_len, sent;
    unsigned char buf[8192]; int len;
    char roku_pm[32]; int roku_active_app; /* verifying PowerOn */
} PwrSlot;
static PwrSlot g_pwr[MAX_DEVICES];
static long long g_pwr_last_sweep = 0;
static int g_pwr_sweeping = 0;
static void power_refresh_all(void);
static int pwr_open(int idx, int kind);
static void pwr_set_state(int idx, int state, const char *diag) {
    if (idx < 0 || idx >= g_ndevs) return;
    Device *d = &g_devs[idx];
    d->power_state = state;
    d->power_known = (state == PWR_ON || state == PWR_OFF);
    if (state == PWR_ON) d->assumed_on = 1;
    if (state == PWR_OFF) d->assumed_on = 0;
    if (diag) copy_str(d->power_diag, sizeof(d->power_diag), diag);
    d->power_checked_ms = now_ms();
}
static void pwr_slot_close(int idx) {
    PwrSlot *s = &g_pwr[idx];
    if (s->epoll >= 0) sceNetEpollDestroy(s->epoll);
    if (s->sock >= 0) sceNetSocketClose(s->sock);
    memset(s, 0, sizeof(*s)); s->sock = s->epoll = -1;
}
static void pwr_finish(int idx, int known, int on, const char *diag) {
    pwr_slot_close(idx);
    if (idx < 0 || idx >= g_ndevs) return;
    Device *d = &g_devs[idx];
    if (known) {
        d->power_retries = 0;
        pwr_set_state(idx, on ? PWR_ON : PWR_OFF, diag);
        boot_log("power %s (%s) = %s [%s]", d->name,
                 PLATFORM_NAMES[d->platform], on ? "ON" : "OFF",
                 diag ? diag : "");
        return;
    }
    /* retry with backoff, then amber No reply. Fire/Android
       (ADB) gets up to 8 tries, Checking until verified: adbd wake latency
       made it settle No reply on home open while TV was on. */
    int max_retries = platform_is_adb(d->platform) ? 8 : 2;
    if (d->power_retries < max_retries) {
        d->power_retries++;
        d->power_next_try_ms = now_ms() +
            (platform_is_adb(d->platform)
                 ? 1000 * d->power_retries
                 : (d->power_retries == 1 ? 600 : 1200));
        pwr_set_state(idx, PWR_CHECKING, diag);
        boot_log("power %s no answer, retry %d [%s]", d->name,
                 d->power_retries, diag ? diag : "");
    } else {
        pwr_set_state(idx, PWR_NO_REPLY, diag);
        boot_log("power %s (%s) = NO REPLY [%s]", d->name,
                 PLATFORM_NAMES[d->platform], diag ? diag : "");
    }
}
static void power_refresh_all(void) {
    if (g_ndevs == 0) return;
    g_pwr_sweeping = 1;
    g_pwr_last_sweep = now_ms();
    for (int i = 0; i < g_ndevs; i++) {
        if (g_pwr[i].active) continue;
        g_devs[i].power_retries = 0;
        g_devs[i].power_next_try_ms = 0;
        pwr_set_state(i, PWR_CHECKING, "checking (network fetch)");
    }
    boot_log("power sweep: %d devices, parallel, immediate", g_ndevs);
}
static void power_refresh_one(int idx) {
    if (idx < 0 || idx >= g_ndevs || g_pwr[idx].active) return;
    g_pwr_sweeping = 1;
    g_devs[idx].power_retries = 0;
    g_devs[idx].power_next_try_ms = 0;
    pwr_set_state(idx, PWR_CHECKING, "checking (network fetch)");
}
static int pwr_build(int idx, PwrSlot *s) {
    Device *d = &g_devs[idx];
    s->len = 0; s->sent = 0; s->stage = 0; s->roku_active_app = 0; s->roku_pm[0] = 0;
    switch (d->platform) {
    case PL_ROKU:
        s->req_len = snprintf(s->req, sizeof(s->req),
            "GET /query/device-info HTTP/1.0\r\nHost: %s:8060\r\n"
            "Connection: close\r\n\r\n", d->ip);
        return 1;
    case PL_SAMSUNG:
        s->req_len = snprintf(s->req, sizeof(s->req),
            "GET /api/v2/ HTTP/1.0\r\nHost: %s:8001\r\n"
            "Connection: close\r\n\r\n", d->ip);
        return 1;
    case PL_HUE: {
        if (!d->token[0]) return 0;
        const char *lid = d->extra[0] ? d->extra : "1";
        s->req_len = snprintf(s->req, sizeof(s->req),
            "GET /api/%s/lights/%s HTTP/1.0\r\nHost: %s:80\r\n"
            "Connection: close\r\n\r\n", d->token, lid, d->ip);
        return 1;
    }
    case PL_NANOLEAF:
        if (!d->token[0]) return 0;
        s->req_len = snprintf(s->req, sizeof(s->req),
            "GET /api/v1/%s/state HTTP/1.0\r\nHost: %s:16021\r\n"
            "Connection: close\r\n\r\n", d->token, d->ip);
        return 1;
    case PL_YEELIGHT:
        s->req_len = snprintf(s->req, sizeof(s->req),
            "{\"id\":9,\"method\":\"get_prop\",\"params\":"
            "[\"power\",\"bright\"]}\r\n");
        return 1;
    case PL_GOVEE: {
        const char *m = "{\"msg\":{\"cmd\":\"devStatus\",\"data\":{}}}";
        s->req_len = (int)strlen(m);
        memcpy(s->req, m, s->req_len);
        return 2;
    }
    case PL_WIZ: {
        const char *m = "{\"id\":9,\"method\":\"getPilot\",\"params\":{}}";
        s->req_len = (int)strlen(m);
        memcpy(s->req, m, s->req_len);
        return 2;
    }
    case PL_LIFX: {
        unsigned char target[6];
        int have = hex_bytes(d->extra, target, 6) == 6;
        s->req_len = lifx_packet((unsigned char *)s->req, 101,
                                 have ? target : NULL, NULL, 0, 1);
        return 2;
    }
    default: return 0;
    }
}
static int pwr_port(Device *d) {
    switch (d->platform) {
    case PL_ROKU: return 8060;
    case PL_SAMSUNG: return 8001;
    case PL_HUE: return 80;
    case PL_NANOLEAF: return 16021;
    case PL_YEELIGHT: return 55443;
    case PL_GOVEE: return 4003;
    case PL_WIZ: return 38899;
    case PL_LIFX: return 56700;
    default: return 0;
    }
}
/* Fire/Android signature-only probe: connects with signature only
 * (aborts before public key, so Allow can NEVER appear), then
 * dumpsys. Socket kept for reuse. Never over a live shell/queue. */
/* v01.67 HOME FREEZE FIX. Hardware Dec 24: home screen froze
   (photo: Livingroom On, Gameroom/Lucas Off, Google Home pill).
   Cause: this probe ran SYNCHRONOUSLY in power_pump() on the
   main thread -- sig-only adb_connect is 4 attempts (3.5s TCP /
   6s handshake each) + subnet rediscovery + delays, retried up
   to 8x, and the whole sweep repeats every 30s. With Lucas's
   Fire TV off/unreachable the UI froze for tens of seconds at
   a time, over and over. Now: ONE worker thread, main thread
   only polls the result in power_pump(). State still comes
   only from the network answer, exactly as before. */
static volatile int g_adb_probe_done = 0;
static volatile int g_adb_probe_idx = -1;
static volatile int g_adb_probe_known = 0, g_adb_probe_on = 0;
static char g_adb_probe_diag[112] = "";
static int adb_probe_worker(SceSize args, void *argp) {
    (void)args; (void)argp;
    int idx = g_adb_probe_idx;
    int known = 0, on = 0;
    char diag[112] = "ADB probe";
    g_adb_sig_only = 1;
    int ok = adb_connect(idx);
    g_adb_sig_only = 0;
    if (ok < 0) {
        snprintf(diag, sizeof(diag),
                 "ADB sig-only connect failed (stage %d err 0x%08x)",
                 g_net_last_stage, g_net_last_err);
    } else {
        char out[2048];
        if (adb_shell_once(idx, "dumpsys power | grep mWakefulness",
                           out, sizeof(out)) == 0) {
            if (strstr(out, "Awake")) {
                known = 1; on = 1;
                snprintf(diag, sizeof(diag),
                         "ADB dumpsys mWakefulness=Awake");
            } else if (strstr(out, "Asleep") ||
                       strstr(out, "Dozing")) {
                known = 1; on = 0;
                snprintf(diag, sizeof(diag),
                         "ADB dumpsys mWakefulness=Asleep");
            } else snprintf(diag, sizeof(diag),
                            "ADB dumpsys: no mWakefulness");
        } else snprintf(diag, sizeof(diag), "ADB dumpsys failed");
    }
    g_adb_probe_known = known; g_adb_probe_on = on;
    copy_str(g_adb_probe_diag, sizeof(g_adb_probe_diag), diag);
    __sync_synchronize();
    g_adb_probe_done = 1;
    return sceKernelExitDeleteThread(0);
}
static void pwr_probe_adb(int idx) {
    if (g_adb_dev == idx && g_adb_sock >= 0 &&
        (g_adb_shell_remote || g_adb_keyq_n > 0)) {
        pwr_finish(idx, 0, 0, "ADB busy (keys queued)");
        return;
    }
    if (g_adb_probe_busy) {
        /* one probe at a time; stay Checking, retry shortly */
        g_devs[idx].power_next_try_ms = now_ms() + 1000;
        return;
    }
    g_adb_probe_busy = 1; g_adb_probe_done = 0;
    g_adb_probe_idx = idx;
    SceUID thid = sceKernelCreateThread(
        "cc-adb-probe", adb_probe_worker, 0x10000100,
        256 * 1024, 0, SCE_KERNEL_CPU_MASK_USER_ALL, NULL);
    if (thid < 0 || sceKernelStartThread(thid, 0, NULL) < 0) {
        if (thid >= 0) sceKernelDeleteThread(thid);
        g_adb_probe_busy = 0;
        pwr_finish(idx, 0, 0, "ADB probe thread failed");
        return;
    }
    g_adb_probe_thid = thid;
    g_devs[idx].power_next_try_ms = now_ms() + 1000;
}
static int pwr_start(int idx) {
    Device *d = &g_devs[idx];
    PwrSlot *s = &g_pwr[idx];
    if (s->active) return 1;
    if (!g_net_ready) { pwr_finish(idx, 0, 0, "Wi-Fi not ready"); return 0; }
    if (!d->ip[0]) { pwr_finish(idx, 0, 0, "no IP saved"); return 0; }
    if (d->platform == PL_LG) {
        if (g_session_dev == idx && g_ws.sock >= 0 && g_session_ready) {
            ws_send_text(&g_ws,
                "{\"type\":\"request\",\"id\":\"pwr\",\"uri\":"
                "\"ssap://com.webos.service.tvpower/power/getPowerState\"}");
            /* reply in session_pump sets state; timeout via retries:
               mark next try so a silent LG ends No reply, not stuck */
            d->power_next_try_ms = now_ms() + 2000;
            copy_str(d->power_diag, sizeof(d->power_diag),
                     "LG getPowerState sent, awaiting reply");
        } else pwr_finish(idx, 0, 0, "LG: no live session (open pad once)");
        return 0;
    }
    if (platform_is_adb(d->platform)) { pwr_probe_adb(idx); return 0; }
    int kind = pwr_build(idx, s);
    if (!kind) { pwr_finish(idx, 0, 0, "not paired (no token)"); return 0; }
    return pwr_open(idx, kind);
}
static int pwr_open(int idx, int kind) {
    Device *d = &g_devs[idx];
    PwrSlot *s = &g_pwr[idx];
    s->udp = (kind == 2);
    int sock = sceNetSocket("cc-pwr", SCE_NET_AF_INET,
        s->udp ? SCE_NET_SOCK_DGRAM : SCE_NET_SOCK_STREAM,
        s->udp ? SCE_NET_IPPROTO_UDP : SCE_NET_IPPROTO_TCP);
    if (sock < 0) { pwr_finish(idx, 0, 0, "socket failed"); return 0; }
    int one = 1;
    sceNetSetsockopt(sock, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, &one, sizeof(one));
    sceNetSetsockopt(sock, SCE_NET_SOL_SOCKET, SCE_NET_SO_BROADCAST, &one, sizeof(one));
    s->sock = sock; s->active = 1;
    s->deadline = now_ms() + 1800;
    SceNetSockaddrIn a;
    if (fill_addr(&a, d->ip, pwr_port(d)) < 0) {
        char diag[112]; snprintf(diag, sizeof(diag), "bad IP %s", d->ip);
        pwr_finish(idx, 0, 0, diag); return 0;
    }
    if (s->udp) {
        if (d->platform == PL_GOVEE) {
            SceNetSockaddrIn ba;
            if (fill_addr(&ba, "0.0.0.0", 4002) == 0)
                sceNetBind(sock, (SceNetSockaddr *)&ba, sizeof(ba));
        }
        sceNetSendto(sock, s->req, s->req_len, 0,
                     (SceNetSockaddr *)&a, sizeof(a));
        s->stage = 2;
    } else {
        sceNetConnect(sock, (SceNetSockaddr *)&a, sizeof(a));
        s->stage = 0;
    }
    s->epoll = sceNetEpollCreate("cc-pwr", 0);
    if (s->epoll >= 0) {
        SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
        ev.events = SCE_NET_EPOLLIN | SCE_NET_EPOLLOUT |
                    SCE_NET_EPOLLERR | SCE_NET_EPOLLHUP;
        ev.data.fd = sock;
        sceNetEpollControl(s->epoll, SCE_NET_EPOLL_CTL_ADD, sock, &ev);
    }
    return 1;
}
static void pwr_parse(int idx) {
    Device *d = &g_devs[idx];
    PwrSlot *s = &g_pwr[idx];
    s->buf[s->len < (int)sizeof(s->buf) ? s->len
           : (int)sizeof(s->buf) - 1] = 0;
    const char *b = (const char *)s->buf;
    int known = 0, on = 0, num;
    char diag[112];
    snprintf(diag, sizeof(diag), "%s %s: %d bytes reply",
             PLATFORM_NAMES[d->platform], d->ip, s->len);
    switch (d->platform) {
    case PL_ROKU:
        if (s->roku_active_app) {
            /* active-app reply. Some Hisense/Roku TVs report
               power-mode=PowerOn with a dark panel (screensaver /
               blank). That is OFF/wakeable, not On. A real app,
               Home, or TV input on screen is On. */
            char app[64] = "", ss[64] = "";
            const char *a = strstr(b, "<app");
            if (a) { const char *gt = strchr(a, '>');
                if (gt) snprintf(app, sizeof(app), "%.48s", gt + 1);
                char *e = strchr(app, '<'); if (e) *e = 0; }
            const char *v = strstr(b, "<screensaver");
            if (v) { const char *gt = strchr(v, '>');
                if (gt) snprintf(ss, sizeof(ss), "%.48s", gt + 1);
                char *e = strchr(ss, '<'); if (e) *e = 0; }
            /* v01.48 Justin rule (video Dec 24): Livingroom
               screen off showed false On under v01.46 any-reply,
               Bedroom screensaver visible is On. So: PowerOn +
               screensaver element/name = On (visible), PowerOn +
               real app/Home = On, PowerOn + blank/power-saver
               active-app = Off (dark panel). Ready/DisplayOff
               never reach here (handled below as Off). */
            int saver = ss[0] || strcasestr(app, "screensaver");
            int blank = !saver && (!app[0] ||
                strcasestr(app, "power saver") ||
                strcasestr(app, "blank"));
            known = 1; on = !blank;
            snprintf(diag, sizeof(diag),
                     "Roku %s power-mode=%s active-app=%s%s%s%s",
                     d->ip, s->roku_pm[0] ? s->roku_pm : "PowerOn",
                     app[0] ? app : "(none)",
                     ss[0] ? " screensaver=" : "", ss,
                     blank ? " (dark panel = Off)" : saver ? " (screensaver visible = On)" : "");
            break;
        }
        /* power-mode values (Roku ECP): PowerOn = panel on,
           Ready = standby/fast-start (still answers TCP),
           DisplayOff = panel off, Headless/PowerOff = off.
           Only PowerOn can be On; every other mode is Off
           even though the TV replies (Livingroom false-On
           Dec 24 was this). PowerOn then verifies active-app
           for blank/dark vs screensaver/real app. */
        char pmode[32] = "";
        const char *pp = strstr(b, "<power-mode>");
        if (pp) { snprintf(pmode, sizeof(pmode), "%.24s", pp + 12);
                  char *e2 = strchr(pmode, '<'); if (e2) *e2 = 0; }
        if (pmode[0]) { known = 1; on = !strcmp(pmode, "PowerOn"); }
        if (known) {
            char pm[48] = "";
            const char *p = strstr(b, "<power-mode>");
            if (p) snprintf(pm, sizeof(pm), "%.32s", p + 12);
            char *e = strchr(pm, '<'); if (e) *e = 0;
            snprintf(diag, sizeof(diag), "Roku %s power-mode=%s",
                     d->ip, pm);
            roku_learn_mac(d, b);
            if (on) {
                /* PowerOn alone can lie (dark panel): verify what
                   is actually on screen before calling it On. */
                char pm_keep[32]; copy_str(pm_keep, sizeof(pm_keep), pm);
                pwr_slot_close(idx);
                copy_str(s->roku_pm, sizeof(s->roku_pm), pm_keep);
                s->req_len = snprintf(s->req, sizeof(s->req),
                    "GET /query/active-app HTTP/1.0\r\n"
                    "Host: %s:8060\r\nConnection: close\r\n\r\n",
                    d->ip);
                s->len = 0; s->sent = 0;
                if (pwr_open(idx, 1)) { s->roku_active_app = 1; return; }
                /* active-app unreachable: keep PowerOn verdict */
                known = 1; on = 1;
            }
        }
        break;
    case PL_SAMSUNG: {
        char ps[32];
        if (json_str(b, "PowerState", ps, sizeof(ps))) {
            known = 1; on = !strcasecmp(ps, "on");
            snprintf(diag, sizeof(diag), "Samsung %s PowerState=%s",
                     d->ip, ps);
        } else if (strstr(b, "Samsung") || strstr(b, "samsung")) {
            known = 1; on = 1;
        }
        if (known && !d->mac[0] && find_mac(b, d->mac, sizeof(d->mac)))
            save_config();
        break;
    }
    case PL_HUE:
        if (strstr(b, "\"on\":true")) { known = 1; on = 1; }
        else if (strstr(b, "\"on\":false")) { known = 1; on = 0; }
        if (json_num(b, "bri", &num) && num > 0)
            d->brightness = clampi(num * 100 / 254, 1, 100);
        break;
    case PL_NANOLEAF: {
        const char *p = strstr(b, "\"on\"");
        if (p && strstr(p, "true") &&
            (!strstr(p, "false") || strstr(p, "true") < strstr(p, "false")))
            { known = 1; on = 1; }
        else if (p && strstr(p, "false")) { known = 1; on = 0; }
        const char *br = strstr(b, "\"brightness\"");
        if (br && json_num(br, "value", &num))
            d->brightness = clampi(num, 1, 100);
        break;
    }
    case PL_YEELIGHT:
        if (strstr(b, "\"on\"")) { known = 1; on = 1; }
        else if (strstr(b, "\"off\"")) { known = 1; on = 0; }
        break;
    case PL_GOVEE:
        if (json_num(b, "onOff", &num)) { known = 1; on = num != 0; }
        if (json_num(b, "brightness", &num) && num > 0)
            d->brightness = clampi(num, 1, 100);
        break;
    case PL_WIZ:
        if (strstr(b, "\"state\":true")) { known = 1; on = 1; }
        else if (strstr(b, "\"state\":false")) { known = 1; on = 0; }
        if (json_num(b, "dimming", &num) && num > 0)
            d->brightness = clampi(num, 1, 100);
        break;
    case PL_LIFX:
        if (s->len >= 38 && (s->buf[32] | (s->buf[33] << 8)) == 107) {
            unsigned short lvl;
            memcpy(&lvl, s->buf + 36, 2);
            known = 1; on = lvl > 0;
        }
        break;
    default: break;
    }
    if (!known)
        snprintf(diag, sizeof(diag), "%s %s: reply, no state field",
                 PLATFORM_NAMES[d->platform], d->ip);
    pwr_finish(idx, known, on, diag);
}
/* ---- aggressive wake (v01.20, Android v7.7/v7.8 parity) ---- */
static int g_wake_idx = -1;
static long long g_wake_start = 0, g_wake_next = 0;
static int g_wake_stage = 0;
/* ---- verified Roku power OFF (v01.23) ----
 * Mirror of aggressive wake for the OFF direction. Attempt ladder:
 *   1: ECP PowerOff        2: ECP PowerOff (retry)
 *   3: ECP Power (toggle fallback, only if a fresh verify probe
 *      still shows the TV On -- never blind, or it would turn a
 *      TV that did go off back on)
 * Each attempt is followed by a verify probe (device-info
 * power-mode, plus active-app when power-mode claims PowerOn, so
 * a dark-panel/screensaver verdict counts as Off exactly like
 * v01.22 state fetch). Success = probe verdict flips to Off.
 * No-reply after an attempt is NOT claimed as Off: the ladder
 * continues and the final diag says so honestly. */
static int g_off_idx = -1;
static long long g_off_start = 0, g_off_verify_at = 0;
static int g_off_attempt = 0; /* 1 PowerOff, 2 PowerOff retry, 3 Power */
static char g_off_before[80] = ""; /* fresh-probe verdict, for diag */
static void stage_diag(int idx, const char *fmt, ...) {
    char buf[112];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    copy_str(g_devs[idx].power_diag, sizeof(g_devs[idx].power_diag), buf);
    boot_log("power-stage %s: %s", g_devs[idx].name, buf);
}
/* v01.69: learn the MAC of the interface the TV is actually on.
   find_mac took the FIRST MAC in device-info (often ethernet);
   WoL to that MAC never wakes a Wi-Fi TV and vice versa.
   device-info carries <network-type>wifi|ethernet</...> plus
   <wifi-mac>/<ethernet-mac>; pick the matching one. */
static void roku_learn_mac(Device *d, const char *body) {
    const char *tag = strstr(body, "<network-type>ethernet")
        ? "<ethernet-mac>" : "<wifi-mac>";
    const char *p = strstr(body, tag);
    char mac[24] = "";
    if (p) find_mac(p, mac, sizeof(mac));
    if (!mac[0]) find_mac(body, mac, sizeof(mac));
    if (mac[0] && strcmp(mac, d->mac)) {
        copy_str(d->mac, sizeof(d->mac), mac);
        save_config();
    }
}
/* SSDP rediscovery for Roku: refresh IP/MAC if DHCP moved it. */
static void wake_rediscover_roku(int idx) {
    Device *d = &g_devs[idx];
    int s = udp_listen_socket(0, 1);
    if (s < 0) { stage_diag(idx, "rediscover: socket failed"); return; }
    const char *m =
        "M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\n"
        "Man: \"ssdp:discover\"\r\nMX: 1\r\nST: roku:ecp\r\n\r\n";
    SceNetSockaddrIn a;
    if (fill_addr(&a, "239.255.255.250", 1900) == 0)
        for (int i = 0; i < 3; i++)
            sceNetSendto(s, m, strlen(m), 0, (SceNetSockaddr *)&a, sizeof(a));
    long long deadline = now_ms() + 1200;
    int found = 0;
    while (now_ms() < deadline) {
        char buf[2048];
        SceNetSockaddrIn from; unsigned int fl = sizeof(from);
        int r = sceNetRecvfrom(s, buf, sizeof(buf) - 1, 0,
                               (SceNetSockaddr *)&from, &fl);
        if (r <= 0) { sceKernelDelayThread(30 * 1000); continue; }
        buf[r] = 0;
        char ip[48] = "";
        sceNetInetNtop(SCE_NET_AF_INET, &from.sin_addr, ip, sizeof(ip));
        if (!ip[0]) continue;
        found++;
        /* verify + learn MAC/name from device-info */
        char resp[4096]; int st = 0;
        if (http_request(ip, 8060, "GET", "/query/device-info", "",
                         resp, sizeof(resp), &st) > 0) {
            char mac[24] = "";
            find_mac(http_body(resp), mac, sizeof(mac));
            /* v01.69: NEVER adopt the first Roku that answers.
               With two Rokus on the LAN (Livingroom .212 +
               Bedroom .156) found==1 adopted whichever replied
               first, overwrote this device's IP, and wake keys
               went to the WRONG TV while this one stayed Ready.
               Only same IP or same MAC is this TV. */
            if (!strcmp(ip, d->ip) ||
                (d->mac[0] && mac[0] && !strcasecmp(mac, d->mac))) {
                if (strcmp(ip, d->ip)) {
                    stage_diag(idx, "rediscover: IP %s -> %s", d->ip, ip);
                    copy_str(d->ip, sizeof(d->ip), ip);
                }
                roku_learn_mac(d, http_body(resp));
                save_config();
                stage_diag(idx, "rediscover: Roku at %s MAC %s",
                          d->ip, d->mac[0] ? d->mac : "(unknown)");
                break;
            }
        }
    }
    if (!found) stage_diag(idx, "rediscover: no Roku answered SSDP");
    sceNetSocketClose(s);
}
static int roku_probe_sync(int idx, char *pm, int pm_cap,
                           char *app, int app_cap,
                           char *ss, int ss_cap);
static int g_wake_last_http = 0;
static void wake_send_round(int idx) {
    Device *d = &g_devs[idx];
    if (d->mac[0]) {
        wol_send_ip(d->mac, d->ip); /* bcast+subnet+unicast v01.69 */
        stage_diag(idx, "stage %d: WoL x2 ports to %s",
                  g_wake_stage, d->mac);
    } else stage_diag(idx, "stage %d: no MAC for WoL (Edit > MAC)",
                     g_wake_stage);
    char buf[512]; int st = 0;
    if (d->platform == PL_ROKU) {
        /* Always Home + PowerOn only, even if the TV claims
           PowerOn: a dark-panel/screensaver Hisense ignores a
           bare PowerOn but Home wakes the panel. Never launch an
           input/app here -- waking must not switch the TV to
           HDMI 1 (Android v7.13 removed launch/tvinput.hdmi1;
           Vita never sent it, and now matches Home/PowerOn). */
        http_request(d->ip, 8060, "POST", "/keypress/Home", "",
                     buf, sizeof(buf), &st);
        stage_diag(idx, "stage %d: Roku Home -> HTTP %d",
                  g_wake_stage, st);
        http_request(d->ip, 8060, "POST", "/keypress/PowerOn", "",
                     buf, sizeof(buf), &st);
        g_wake_last_http = st;
        stage_diag(idx, "stage %d: Roku PowerOn -> HTTP %d",
                  g_wake_stage, st);
        /* v01.69 (Justin diag photo Dec 24: Livingroom Roku
           power-mode=Ready, wake over network did nothing):
           some Roku TVs ignore discrete PowerOn in Ready and
           only answer the Power toggle -- Android wake has
           sent it from round 2 (confirmed not PowerOn) since
           v7.8, Vita never did. From the second round, fresh-
           probe and toggle ONLY if confirmed Off/dark (probe
           0 = Ready/DisplayOff/blank); never toggle a PowerOn/
           screensaver set (that would turn it off), never
           toggle on no-reply (unknown). */
        if (g_wake_stage >= 1) {
            char pm[32], app[64], ss[64];
            if (roku_probe_sync(idx, pm, sizeof(pm), app,
                                sizeof(app), ss, sizeof(ss)) == 0) {
                http_request(d->ip, 8060, "POST",
                             "/keypress/Power", "",
                             buf, sizeof(buf), &st);
                g_wake_last_http = st;
                stage_diag(idx, "stage %d: Roku Power toggle %s HTTP %d",
                           g_wake_stage,
                           pm[0] ? pm : "dark", st);
            }
        }
        /* Wake confirmation is the power probe: power-mode=PowerOn
           plus /query/active-app reporting a real app (wake_pump /
           PWR_ON). No launch, no input switch. */
    } else if (platform_is_adb(d->platform)) {
        g_adb_sig_only = 1;
        int ok = adb_connect(idx);
        g_adb_sig_only = 0;
        if (ok == 0) {
            char out[256];
            adb_shell_once(idx, "input keyevent 224", out, sizeof(out));
            stage_diag(idx, "stage %d: ADB WAKEUP sent", g_wake_stage);
        } else stage_diag(idx, "stage %d: ADB unreachable (deep sleep?)",
                         g_wake_stage);
    } else if (d->platform == PL_SAMSUNG) {
        http_request(d->ip, 8001, "GET", "/api/v2/", "",
                     buf, sizeof(buf), &st);
        stage_diag(idx, "stage %d: Samsung WoL + api ping HTTP %d",
                  g_wake_stage, st);
    } else if (d->platform == PL_LG) {
        stage_diag(idx, "stage %d: LG WoL only (no network power-on)",
                  g_wake_stage);
    }
}
static void wake_start(int idx) {
    Device *d = &g_devs[idx];
    if (g_off_idx == idx) g_off_idx = -1; /* wake supersedes off */
    g_wake_idx = idx; g_wake_stage = 0;
    g_wake_start = now_ms(); g_wake_next = 0;
    pwr_set_state(idx, PWR_CHECKING, "waking...");
    set_status("Waking %s...", d->name);
    draw_screen();
    if (d->platform == PL_ROKU) {
        /* v01.69 Android parity: rediscover only when the saved
           IP does not answer. A Ready reply proves IP+identity;
           SSDP then only risks adopting the other Roku. */
        char pm[32], app[64], ss[64];
        if (roku_probe_sync(idx, pm, sizeof(pm), app, sizeof(app),
                            ss, sizeof(ss)) < 0)
            wake_rediscover_roku(idx);
        else boot_log("wake: saved IP replies %s", pm);
    }
    wake_send_round(idx);
    g_wake_stage = 1;
    g_wake_next = now_ms() + 2500;
    power_refresh_one(idx);
}
static void wake_pump(void) {
    if (g_wake_idx < 0) return;
    int idx = g_wake_idx;
    Device *d = &g_devs[idx];
    if (d->power_state == PWR_ON) {
        stage_diag(idx, "awake after %llds (stage %d)",
                  (now_ms() - g_wake_start) / 1000, g_wake_stage);
        set_status("%s is on", d->name);
        g_wake_idx = -1;
        return;
    }
    if (now_ms() - g_wake_start > 15000) {
        stage_diag(idx, "wake failed 15s HTTP %d MAC %s FastStart/Permissive?",
                  g_wake_last_http,
                  d->mac[0] ? d->mac : "missing");
        set_status("%s didn't wake - see Settings > Power diagnostics",
                   d->name);
        g_wake_idx = -1;
        /* v01.69: keep the failure diag readable in Power
           diagnostics instead of instantly overwriting it with
           Checking/Ready (Justin's photo showed only Ready, so
           the HTTP stage evidence was lost). Recheck in 8s. */
        pwr_set_state(idx, PWR_CHECKING, NULL);
        d->power_retries = 0;
        d->power_next_try_ms = now_ms() + 8000;
        g_pwr_sweeping = 1;
        return;
    }
    if (now_ms() >= g_wake_next) {
        wake_send_round(idx);
        g_wake_stage++;
        g_wake_next = now_ms() + 3000;
        power_refresh_one(idx);
    }
}

/* Synchronous fresh Roku probe: device-info power-mode, and when it
   claims PowerOn also active-app (dark panel = Off, v01.22 rule).
   Returns 1 = definitely On, 0 = definitely Off/dark, -1 = no
   usable reply. Fills pm/app/ss (may be "") for diagnostics. */
static int roku_probe_sync(int idx, char *pm, int pm_cap,
                           char *app, int app_cap,
                           char *ss, int ss_cap) {
    Device *d = &g_devs[idx];
    char buf[4096]; int st = 0;
    pm[0] = app[0] = ss[0] = 0;
    if (http_request(d->ip, 8060, "GET", "/query/device-info", "",
                     buf, sizeof(buf), &st) <= 0)
        return -1;
    const char *b = http_body(buf);
    const char *p = strstr(b, "<power-mode>");
    if (!p) return -1;
    snprintf(pm, pm_cap, "%.24s", p + 12);
    char *e = strchr(pm, '<'); if (e) *e = 0;
    roku_learn_mac(d, b);
    if (strcmp(pm, "PowerOn") != 0) return 0; /* Standby etc: Off */
    if (http_request(d->ip, 8060, "GET", "/query/active-app", "",
                     buf, sizeof(buf), &st) <= 0)
        return 1; /* PowerOn + no active-app answer: trust PowerOn */
    b = http_body(buf);
    const char *tags[2] = { "<app", "<screensaver" };
    char *outs[2] = { app, ss };
    for (int i = 0; i < 2; i++) {
        const char *a = strstr(b, tags[i]);
        const char *gt = a ? strchr(a, '>') : NULL;
        if (gt) snprintf(outs[i], app_cap, "%.40s", gt + 1);
        e = strchr(outs[i], '<'); if (e) *e = 0;
    }
    /* Same v01.48 mapping as display: screensaver visible
       = On (so power tap sends PowerOff), blank/power-saver
       = Off/dark (power tap wakes). Non-PowerOn modes
       returned 0 above. */
    int saver = ss[0] || strcasestr(app, "screensaver");
    int blank = !saver && (!app[0] ||
        strcasestr(app, "power saver") ||
        strcasestr(app, "blank"));
    return blank ? 0 : 1;
}
static void roku_off_send(int idx) {
    Device *d = &g_devs[idx];
    const char *key = g_off_attempt >= 3 ? "Power" : "PowerOff";
    char path[64], buf[512]; int st = 0;
    snprintf(path, sizeof(path), "/keypress/%s", key);
    int r = http_request(d->ip, 8060, "POST", path, "",
                         buf, sizeof(buf), &st);
    stage_diag(idx, "off stage %d: %s HTTP %d%s, verifying",
             g_off_attempt, key, st,
             g_off_attempt == 2 ? " retry" :
             g_off_attempt >= 3 ? " toggle" : "");
    if (r < 0)
        boot_log("power-stage %s: %s send fail stage %d err 0x%08x",
                 d->name, key, g_net_last_stage, g_net_last_err);
    /* Verify shortly: panel/standby transition is not instant, and
       an immediate probe can still read the pre-off app. */
    pwr_set_state(idx, PWR_CHECKING, NULL); /* keep stage diag */
    d->power_retries = 0;
    d->power_next_try_ms = now_ms() + 1200;
    g_off_verify_at = now_ms() + 1200;
    g_pwr_sweeping = 1; /* power_pump starts the probe when due */
}
static void roku_off_start(int idx) {
    Device *d = &g_devs[idx];
    if (g_wake_idx == idx) g_wake_idx = -1; /* off supersedes wake */
    g_off_idx = idx; g_off_attempt = 0;
    g_off_start = now_ms();
    if (g_pwr[idx].active) pwr_slot_close(idx); /* no stale verdict */
    pwr_set_state(idx, PWR_CHECKING, "off: fresh probe...");
    set_status("Turning %s off...", d->name);
    draw_screen();
    /* Stage 0: fresh probe -- never trust the cached On that got
       us here (it can be up to a sweep old, and the toggle
       fallback below is only safe against a fresh On). */
    char pm[32], app[48], ss[48];
    int verdict = roku_probe_sync(idx, pm, sizeof(pm), app,
                                  sizeof(app), ss, sizeof(ss));
    snprintf(g_off_before, sizeof(g_off_before),
             "power-mode=%s active-app=%s%s%s",
             pm[0] ? pm : "?", app[0] ? app : "(none)",
             ss[0] ? " screensaver=" : "", ss);
    if (verdict == 0) {
        stage_diag(idx, "off stage 0: already Off (%s)",
                 g_off_before);
        pwr_set_state(idx, PWR_OFF, NULL); /* keep stage diag */
        set_status("%s is already off", d->name);
        g_off_idx = -1;
        save_config();
        return;
    }
    stage_diag(idx, "off stage 0: probe %s (%s)",
             verdict == 1 ? "On" : "no reply, sending",
             verdict == 1 ? g_off_before : d->ip);
    g_off_attempt = 1;
    roku_off_send(idx);
    save_config();
}
static void roku_off_pump(void) {
    if (g_off_idx < 0) return;
    int idx = g_off_idx;
    Device *d = &g_devs[idx];
    if (d->power_state == PWR_OFF) {
        stage_diag(idx, "off confirmed %llds attempt %d (was %s)",
                 (now_ms() - g_off_start) / 1000, g_off_attempt,
                 g_off_before);
        set_status("%s is off", d->name);
        g_off_idx = -1;
        return;
    }
    int still_on = d->power_state == PWR_ON;
    int no_reply = d->power_state == PWR_NO_REPLY;
    if (!still_on && !no_reply) {
        /* Verify probe still in flight; hard cap so a wedged
           sequence cannot sit in Checking forever. */
        if (now_ms() - g_off_start > 20000) {
            stage_diag(idx, "off verify timeout attempt %d", g_off_attempt);
            set_status("%s off not confirmed - see Power diagnostics",
                       d->name);
            g_off_idx = -1;
            power_refresh_one(idx);
        }
        return;
    }
    if (now_ms() < g_off_verify_at) return;
    /* Verify verdict is in: still On (or silent) after this attempt. */
    stage_diag(idx, "off stage %d verify: still %s [%s]", g_off_attempt,
             still_on ? "On" : "no reply", d->power_diag);
    if (g_off_attempt < 3) {
        g_off_attempt++;
        /* Toggle fallback (attempt 3) only against a fresh On:
           if the TV went silent it may already be off, and a
           blind Power toggle would turn it back on. */
        if (g_off_attempt == 3 && !still_on) {
            stage_diag(idx, "off: no reply after PowerOff x2, likely off, no blind toggle");
            set_status("%s not replying after power off", d->name);
            g_off_idx = -1;
            return;
        }
        roku_off_send(idx);
        return;
    }
    stage_diag(idx, "off FAILED PowerOff x2 + Power (still %s)",
             still_on ? "On" : "no reply");
    set_status("%s didn't turn off - see Settings > Power diagnostics",
               d->name);
    g_off_idx = -1;
    power_refresh_one(idx);
}
/* Main-loop pump: start every due probe in parallel, advance all. */
static void power_pump(void) {
    if (g_adb_probe_done) {
        __sync_synchronize();
        int idx = g_adb_probe_idx;
        g_adb_probe_done = 0; g_adb_probe_busy = 0;
        g_adb_probe_thid = 0;
        if (idx >= 0 && idx < g_ndevs)
            pwr_finish(idx, g_adb_probe_known, g_adb_probe_on,
                       g_adb_probe_diag);
    }
    wake_pump();
    roku_off_pump();
    if (!g_net_ready) return;
    long long t = now_ms();
    if (g_screen == 0 && !g_pwr_sweeping && g_ndevs > 0 &&
        t - g_pwr_last_sweep > 30000)
        power_refresh_all();
    int any = 0;
    for (int i = 0; i < g_ndevs; i++) {
        Device *d = &g_devs[i];
        if (d->power_state != PWR_CHECKING) continue;
        any = 1;
        if (g_pwr[i].active) continue;
        if (t < d->power_next_try_ms) continue;
        /* LG awaiting session reply: next_try is its timeout */
        if (d->platform == PL_LG && d->power_next_try_ms &&
            strstr(d->power_diag, "awaiting")) {
            pwr_finish(i, 0, 0, "LG getPowerState: no reply");
            continue;
        }
        pwr_start(i);
    }
    for (int i = 0; i < g_ndevs; i++) {
        PwrSlot *s = &g_pwr[i];
        if (!s->active) continue;
        any = 1;
        if (t > s->deadline) {
            if (s->len > 0) pwr_parse(i);
            else {
                char diag[112];
                snprintf(diag, sizeof(diag), "%s %s:%d timeout",
                         PLATFORM_NAMES[g_devs[i].platform],
                         g_devs[i].ip, pwr_port(&g_devs[i]));
                pwr_finish(i, 0, 0, diag);
            }
            continue;
        }
        SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
        int n = s->epoll >= 0 ? sceNetEpollWait(s->epoll, &ev, 1, 0) : 0;
        if (s->stage == 0) {
            if (n <= 0) continue;
            int soerr = 0; unsigned int el = sizeof(soerr);
            sceNetGetsockopt(s->sock, SCE_NET_SOL_SOCKET,
                             SCE_NET_SO_ERROR, &soerr, &el);
            if (soerr) {
                char diag[112];
                snprintf(diag, sizeof(diag), "connect err 0x%08x", soerr);
                pwr_finish(i, 0, 0, diag);
                continue;
            }
            if (ev.events & SCE_NET_EPOLLOUT) s->stage = 1;
            continue;
        }
        if (s->stage == 1) {
            int r = sceNetSend(s->sock, s->req + s->sent,
                               s->req_len - s->sent, 0);
            if (r > 0) {
                s->sent += r;
                if (s->sent >= s->req_len) s->stage = 2;
            } else if (r < 0 && net_errno() != SCE_NET_EAGAIN &&
                       net_errno() != SCE_NET_EWOULDBLOCK) {
                pwr_finish(i, 0, 0, "send failed");
            }
            continue;
        }
        int r = sceNetRecv(s->sock, s->buf + s->len,
                           sizeof(s->buf) - 1 - s->len, 0);
        if (r > 0) {
            s->len += r;
            if (s->udp) { pwr_parse(i); continue; }
            if (g_devs[i].platform == PL_YEELIGHT &&
                memchr(s->buf, '\n', s->len)) { pwr_parse(i); continue; }
            if (s->len >= (int)sizeof(s->buf) - 1) pwr_parse(i);
            continue;
        }
        if (r == 0) {
            if (s->len > 0) pwr_parse(i);
            else pwr_finish(i, 0, 0, "closed, no data");
            continue;
        }
        int e = net_errno();
        if (e != SCE_NET_EAGAIN && e != SCE_NET_EWOULDBLOCK &&
            e != SCE_NET_EINPROGRESS) {
            if (s->len > 0) pwr_parse(i);
            else pwr_finish(i, 0, 0, "recv error");
        }
    }
    if (!any) g_pwr_sweeping = 0;
}
/* ---------------- pairing helpers ---------------- */
static void pair_device(int idx) {
    Device *d = &g_devs[idx];
    char buf[4096]; int st = 0;
    if (d->platform == PL_HUE) {
        if (http_request(d->ip, 80, "POST", "/api",
                         "{\"devicetype\":\"couchcommander#vita\"}",
                         buf, sizeof(buf), &st) < 0) {
            set_status("Hue unreachable at %s (stage %d err 0x%08x)", d->ip, g_net_last_stage, g_net_last_err);
            return;
        }
        char user[160];
        if (json_str(http_body(buf), "username", user, sizeof(user))) {
            copy_str(d->token, sizeof(d->token), user);
            save_config();
            set_status("Hue paired! Add lights via Discover or set light id in Edit");
        } else {
            set_status("Press the bridge link button, then Pair again within 30s");
        }
    } else if (d->platform == PL_NANOLEAF) {
        if (http_request(d->ip, 16021, "POST", "/api/v1/new", "",
                         buf, sizeof(buf), &st) < 0) {
            set_status("Nanoleaf unreachable at %s (stage %d err 0x%08x)", d->ip, g_net_last_stage, g_net_last_err);
            return;
        }
        char tok[160];
        if (json_str(http_body(buf), "auth_token", tok, sizeof(tok))) {
            copy_str(d->token, sizeof(d->token), tok);
            save_config();
            set_status("Nanoleaf paired!");
        } else {
            set_status("Hold Nanoleaf power 5-7s until LED flashes, then Pair");
        }
    } else if (platform_is_adb(d->platform)) {
        adb_close();
        set_status(d->platform == PL_FIRE
            ? "Fire TV: ADB debugging ON, then tick Always allow + Allow"
            : "Android TV: ADB debugging ON, then tick Always allow + Allow");
        draw_screen();
        if (adb_connect(idx) == 0)
            set_status("Paired with %s - key %s", d->name,
                       g_adb_fingerprint);
        /* failure status already set by adb_connect */
    } else if (d->platform == PL_LG || d->platform == PL_SAMSUNG) {
        session_close();
        d->token[0] = 0;
        save_config();
        session_open(idx);
        set_status("Pairing reset - approve on TV");
    } else {
        set_status("No pairing needed for %s", PLATFORM_NAMES[d->platform]);
    }
}

/* ---------------- discovery ---------------- */
typedef struct {
    char name[96];      /* actual device name when the device tells us */
    char detail[64];    /* model / platform detail for the list row */
    char ip[48];
    int platform;
    char extra[64];
    char token[160];
    char location[192]; /* SSDP LOCATION description URL, if any */
} Found;
static Found g_found[MAX_FOUND];
static int g_nfound = 0;

static int found_name_is_generic(const char *name) {
    if (!name || !*name) return 1;
    static const char *generic[] = {
        "Roku", "Roku TV", "LG", "LG TV", "LG webOS", "Samsung", "Samsung TV",
        "Fire TV", "Fire TV (ADB)", "Android TV", "Android / Fire TV (ADB)",
        "Chromecast / Google TV", "Govee light", "WiZ light", "Hue Bridge",
        "Philips Hue", "Yeelight", "Nanoleaf", "LIFX light", "LIFX", NULL
    };
    for (int i = 0; generic[i]; i++)
        if (!strcmp(name, generic[i])) return 1;
    if (strstr(name, "(ADB)")) return 1;
    /* "Govee H619A" / "Yeelight <model>" are model labels, not names */
    if (!strncmp(name, "Govee ", 6) || !strncmp(name, "Yeelight ", 9)) return 1;
    return 0;
}
static void found_add(const char *name, const char *ip, int platform,
                      const char *extra, const char *token) {
    if (!ip || !*ip) return;
    for (int i = 0; i < g_nfound; i++)
        if (!strcmp(g_found[i].ip, ip) && g_found[i].platform == platform
            && !strcmp(g_found[i].extra, extra ? extra : "")) {
            if (name && *name && found_name_is_generic(g_found[i].name) &&
                !found_name_is_generic(name))
                copy_str(g_found[i].name, sizeof(g_found[i].name), name);
            if (token && *token && !g_found[i].token[0])
                copy_str(g_found[i].token, sizeof(g_found[i].token), token);
            return;
        }
    if (g_nfound >= MAX_FOUND) return;
    Found *f = &g_found[g_nfound++];
    memset(f, 0, sizeof(*f));
    copy_str(f->name, sizeof(f->name), name && *name ? name : PLATFORM_NAMES[platform]);
    copy_str(f->ip, sizeof(f->ip), ip);
    f->platform = platform;
    copy_str(f->extra, sizeof(f->extra), extra ? extra : "");
    copy_str(f->token, sizeof(f->token), token ? token : "");
}
static long long now_ms(void) {
    return (long long)(sceKernelGetSystemTimeWide() / 1000);
}
static int net_errno(void) {
    int *e = sceNetErrnoLoc();
    return e ? *e : 0;
}
static int udp_listen_socket(int port, int broadcast) {
    if (!g_net_ready) return -1;
    int s = sceNetSocket("cc-disc", SCE_NET_AF_INET, SCE_NET_SOCK_DGRAM, SCE_NET_IPPROTO_UDP);
    if (s < 0) {
        boot_log("discovery socket failed rc=%d errno=0x%08x", s, net_errno());
        return -1;
    }
    int one = 1;
    /* Android sets reuse+broadcast on Govee and broadcast on the rest.
       SO_NBIO is the important Vita difference: never let recvfrom park
       the UI thread waiting for a reply that may not come. */
    sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_REUSEADDR, &one, sizeof(one));
    sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_REUSEPORT, &one, sizeof(one));
    if (broadcast)
        sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_BROADCAST, &one, sizeof(one));
    int nb = sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, &one, sizeof(one));
    SceNetSockaddrIn a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = SCE_NET_AF_INET;
    a.sin_port = sceNetHtons((unsigned short)port);
    a.sin_addr.s_addr = 0; /* INADDR_ANY */
    int br = sceNetBind(s, (SceNetSockaddr *)&a, sizeof(a));
    boot_log("discovery socket=%d bind port=%d rc=%d errno=0x%08x nbio rc=%d",
             s, port, br, net_errno(), nb);
    if (br < 0 && port != 0) {
        /* A fixed reply port (Govee 4002 / mDNS 5353) is part of the
           protocol; continuing unbound would silently miss replies. */
        sceNetSocketClose(s);
        return -1;
    }
    return s;
}
static int join_multicast(int s, const char *group) {
    if (s < 0 || !g_net_ready) return -1;
    SceNetIpMreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    sceNetInetPton(SCE_NET_AF_INET, group, &mreq.imr_multiaddr);
    /* Prefer the Wi-Fi interface explicitly; INADDR_ANY can pick a
       dead interface on Vita and multicast then goes nowhere. */
    if (g_local_ip[0])
        sceNetInetPton(SCE_NET_AF_INET, g_local_ip, &mreq.imr_interface);
    else
        mreq.imr_interface.s_addr = 0;
    int r = sceNetSetsockopt(s, SCE_NET_IPPROTO_IP, SCE_NET_IP_ADD_MEMBERSHIP,
                             &mreq, sizeof(mreq));
    boot_log("discovery join %s via %s rc=%d errno=0x%08x", group,
             g_local_ip[0] ? g_local_ip : "0.0.0.0", r, net_errno());
    return r;
}
static int disc_send(int sock, const char *ip, int port, const void *data, int len,
                     const char *what) {
    if (sock < 0) return -1;
    SceNetSockaddrIn a; fill_addr(&a, ip, port);
    int r = sceNetSendto(sock, data, len, 0, (SceNetSockaddr *)&a, sizeof(a));
    boot_log("discovery send %s -> %s:%d len=%d rc=%d errno=0x%08x",
             what, ip, port, len, r, net_errno());
    return r;
}
static void subnet_broadcast(char *out, int cap) {
    copy_str(out, cap, "255.255.255.255");
    if (g_local_ip[0]) {
        copy_str(out, cap, g_local_ip);
        char *dot = strrchr(out, '.');
        if (dot) strcpy(dot + 1, "255");
    }
}
/* One row per IP. A real device name always beats a generic platform
   label; a specific platform beats the generic "(ADB)" subnet guess. */
static void found_merge_tv_ex(const char *name, const char *ip, int platform,
                              const char *location) {
    for (int i = 0; i < g_nfound; i++) {
        if (!strcmp(g_found[i].ip, ip)) {
            int old_generic = found_name_is_generic(g_found[i].name);
            int new_generic = found_name_is_generic(name);
            if ((!new_generic && old_generic) ||
                (old_generic == new_generic &&
                 strlen(name) > strlen(g_found[i].name))) {
                copy_str(g_found[i].name, sizeof(g_found[i].name), name);
                g_found[i].platform = platform;
            }
            if (location && *location && !g_found[i].location[0])
                copy_str(g_found[i].location, sizeof(g_found[i].location), location);
            return;
        }
    }
    found_add(name, ip, platform, "", "");
    if (location && *location && g_nfound > 0 &&
        !strcmp(g_found[g_nfound - 1].ip, ip))
        copy_str(g_found[g_nfound - 1].location,
                 sizeof(g_found[g_nfound - 1].location), location);
}
static void found_merge_tv(const char *name, const char *ip, int platform) {
    found_merge_tv_ex(name, ip, platform, NULL);
}
/* Strict platform filter: searching Roku shows Roku only (the photo
   bug: Chromecasts listed under "Found Roku devices"). Fire and
   Android are distinct picks too; each is labelled as itself. */
static int tv_want_matches(int want, int got) { return want == got; }
static void ssdp_header(const char *resp, const char *hdr, char *out, int cap) {
    out[0] = 0;
    const char *p = resp;
    int hl = (int)strlen(hdr);
    while ((p = strcasestr(p, hdr)) != NULL) {
        if ((p == resp || p[-1] == '\n') && p[hl] == ':') {
            p += hl + 1;
            while (*p == ' ' || *p == '\t') p++;
            int i = 0;
            while (p[i] && p[i] != '\r' && p[i] != '\n' && i < cap - 1) {
                out[i] = p[i]; i++;
            }
            out[i] = 0;
            return;
        }
        p += hl;
    }
}
/* Parse SSDP reply. TV classification/order ported from Android
   discoverSsdp(); Hue/Nanoleaf/Yeelight parsing from SmartLightProtocol. */
static void ssdp_handle(int want_platform, const char *resp, const char *sender_ip) {
    char low[4096];
    snprintf(low, sizeof(low), "%s", resp);
    for (char *p = low; *p; p++) *p = tolower((unsigned char)*p);
    if (platform_is_tv(want_platform)) {
        int got = -1; const char *label = NULL;
        if (strstr(low, "roku")) { got = PL_ROKU; label = "Roku TV"; }
        else if (strstr(low, "samsung")) { got = PL_SAMSUNG; label = "Samsung TV"; }
        else if (strstr(low, "webos") || strstr(low, "lge")) { got = PL_LG; label = "LG TV"; }
        else if (strstr(low, "fire tv") || strstr(low, "amazon") ||
                 strstr(low, "insignia")) { got = PL_FIRE; label = "Fire TV"; }
        else if (strstr(low, "android") || strstr(low, "google")) {
            got = PL_ANDROID; label = "Android TV";
        }
        if (got >= 0 && tv_want_matches(want_platform, got)) {
            char loc[192]; ssdp_header(resp, "LOCATION", loc, sizeof(loc));
            found_merge_tv_ex(label, sender_ip, got, loc);
        }
        return;
    }
    switch (want_platform) {
    case PL_HUE:
        if (strstr(low, "hue") || strstr(low, "ipbridge"))
            found_add("Hue Bridge", sender_ip, PL_HUE, "1", "");
        break;
    case PL_NANOLEAF:
        if (strstr(low, "nanoleaf"))
            found_add("Nanoleaf", sender_ip, PL_NANOLEAF, "", "");
        break;
    case PL_YEELIGHT: {
        const char *p = strstr(resp, "yeelight://");
        if (p) {
            char ip[48] = "", model[64] = "", id[64] = "", name[64] = "";
            scan_field(ip, sizeof(ip), p + 11, 0);
            const char *h;
            if ((h = strcasestr(resp, "\nmodel:"))) scan_field(model, sizeof(model), h + 7, 1);
            if ((h = strcasestr(resp, "\nid:"))) scan_field(id, sizeof(id), h + 4, 1);
            if ((h = strcasestr(resp, "\nname:"))) scan_field(name, sizeof(name), h + 6, 1);
            char label[64];
            snprintf(label, sizeof(label), "%s", name[0] ? name :
                     (model[0] ? model : "Yeelight"));
            if (!name[0] && model[0]) {
                char tmp[64]; snprintf(tmp, sizeof(tmp), "Yeelight %s", model);
                copy_str(label, sizeof(label), tmp);
            }
            found_add(label, ip[0] ? ip : sender_ip, PL_YEELIGHT, model, id);
        }
        break;
    }
    default: break;
    }
}
/* mDNS PTR query + classification ported from Android StreamingProtocol. */
static int mdns_query_type(const char *service, unsigned char *out,
                           int cap, int qtype) {
    int o = 0;
    if (cap < 32) return 0;
    memset(out, 0, 12); o = 12;
    out[5] = 1; /* QDCOUNT */
    const char *p = service;
    while (*p) {
        const char *dot = strchr(p, '.');
        int len = dot ? (int)(dot - p) : (int)strlen(p);
        if (o + 1 + len + 5 > cap) return 0;
        out[o++] = (unsigned char)len;
        memcpy(out + o, p, len); o += len;
        if (!dot) break;
        p = dot + 1;
    }
    out[o++] = 0;
    out[o++] = 0; out[o++] = (unsigned char)qtype;
    out[o++] = 0; out[o++] = 1;  /* IN */
    return o;
}
static int mdns_query(const char *service, unsigned char *out, int cap) {
    return mdns_query_type(service, out, cap, 12); /* PTR */
}
/* --- mDNS name parsing (v01.21): real instance names, not generics.
   PTR target = "<Device Name>._googlecast._tcp.local"; TXT fn= is the
   Chromecast friendly name; androidtvremote instance is the TV name;
   amzn-wplay instance is usually a UUID, so Fire keeps its label until
   enrichment. Names may carry \032-style escapes. --- */
static int dns_name(const unsigned char *buf, int len, int off,
                    char *out, int cap) {
    int o = 0, jumped = 0, next = -1, guard = 0;
    if (cap > 0) out[0] = 0;
    while (off >= 0 && off < len && guard++ < 32) {
        unsigned char c = buf[off];
        if (c == 0) { if (!jumped) next = off + 1; break; }
        if ((c & 0xC0) == 0xC0) {
            if (off + 1 >= len) return -1;
            if (!jumped) next = off + 2;
            off = ((c & 0x3F) << 8) | buf[off + 1];
            jumped = 1;
            continue;
        }
        if (c > 63 || off + 1 + c > len) return -1;
        if (o > 0 && o < cap - 1) out[o++] = '.';
        for (int i = 0; i < c && o < cap - 1; i++) out[o++] = (char)buf[off + 1 + i];
        out[o] = 0;
        off += 1 + c;
    }
    return next;
}
static void mdns_unescape(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (*r == '\\' && isdigit((unsigned char)r[1]) &&
            isdigit((unsigned char)r[2]) && isdigit((unsigned char)r[3])) {
            *w++ = (char)((r[1] - '0') * 100 + (r[2] - '0') * 10 + (r[3] - '0'));
            r += 4;
        } else if (*r == '\\' && r[1]) { *w++ = r[1]; r += 2; }
        else *w++ = *r++;
    }
    *w = 0;
}
static int mdns_looks_like_uuid(const char *s) {
    int hex = 0, dash = 0;
    for (; *s; s++) {
        if (isxdigit((unsigned char)*s)) hex++;
        else if (*s == '-') dash++;
        else return 0;
    }
    return hex >= 24 && dash >= 3;
}
static void mdns_handle(int want_platform, const unsigned char *buf, int len,
                        const char *sender_ip) {
    if (len < 12) return;
    int qd = (buf[4] << 8) | buf[5];
    int an = (buf[6] << 8) | buf[7];
    int ns = (buf[8] << 8) | buf[9];
    int ar = (buf[10] << 8) | buf[11];
    int off = 12;
    char tmp[256];
    for (int i = 0; i < qd; i++) {
        off = dns_name(buf, len, off, tmp, sizeof(tmp));
        if (off < 0 || off + 4 > len) return;
        off += 4;
    }
    char instance[128] = "", txt_fn[96] = "", txt_md[64] = "", service[64] = "";
    for (int i = 0; i < an + ns + ar; i++) {
        char owner[256] = "";
        off = dns_name(buf, len, off, owner, sizeof(owner));
        if (off < 0 || off + 10 > len) break;
        int type = (buf[off] << 8) | buf[off + 1];
        int rdlen = (buf[off + 8] << 8) | buf[off + 9];
        int rdata = off + 10;
        if (rdata + rdlen > len) break;
        if (type == 12) { /* PTR */
            char target[256] = "";
            dns_name(buf, len, rdata, target, sizeof(target));
            /* service = owner itself ("_googlecast._tcp.local") */
            if (owner[0] == '_') copy_str(service, sizeof(service), owner);
            else {
                const char *svc = strstr(owner, "._");
                if (svc) copy_str(service, sizeof(service), svc + 1);
            }
            char *dot = strstr(target, "._");
            if (dot) *dot = 0;
            if (target[0] && !instance[0])
                copy_str(instance, sizeof(instance), target);
            if (!service[0] && dot) copy_str(service, sizeof(service), dot + 2);
        } else if (type == 16) { /* TXT */
            int p = rdata, end = rdata + rdlen;
            while (p < end) {
                int tl = buf[p++];
                if (p + tl > end) break;
                char kv[160]; int n = tl < (int)sizeof(kv) - 1 ? tl : (int)sizeof(kv) - 1;
                memcpy(kv, buf + p, n); kv[n] = 0;
                if (!strncmp(kv, "fn=", 3)) copy_str(txt_fn, sizeof(txt_fn), kv + 3);
                else if (!strncmp(kv, "md=", 3)) copy_str(txt_md, sizeof(txt_md), kv + 3);
                else if (!strncmp(kv, "name=", 5) && !txt_fn[0])
                    copy_str(txt_fn, sizeof(txt_fn), kv + 5);
                p += tl;
            }
            /* TXT owner is the instance name too */
            if (!instance[0]) {
                char *dot = strstr(owner, "._");
                if (dot) { *dot = 0; copy_str(instance, sizeof(instance), owner); }
            }
            if (!service[0]) {
                const char *svc = strstr(owner, "._");
                if (svc) copy_str(service, sizeof(service), svc + 1);
                else if (owner[0] == '_') copy_str(service, sizeof(service), owner);
            }
        } else if (type == 33) { /* SRV owner = instance */
            if (!instance[0]) {
                char *dot = strstr(owner, "._");
                if (dot) { *dot = 0; copy_str(instance, sizeof(instance), owner); }
            }
            if (!service[0]) {
                const char *svc = strstr(owner, "._");
                if (svc) copy_str(service, sizeof(service), svc + 1);
                else if (owner[0] == '_') copy_str(service, sizeof(service), owner);
            }
        }
        off = rdata + rdlen;
    }
    char svc_low[64]; snprintf(svc_low, sizeof(svc_low), "%s", service);
    for (char *p = svc_low; *p; p++) *p = tolower((unsigned char)*p);
    mdns_unescape(instance); mdns_unescape(txt_fn); mdns_unescape(txt_md);
    int got = -1; const char *generic = NULL;
    if (strstr(svc_low, "_amzn-wplay")) { got = PL_FIRE; generic = "Fire TV"; }
    else if (strstr(svc_low, "_androidtvremote")) { got = PL_ANDROID; generic = "Android TV"; }
    else if (strstr(svc_low, "_googlecast")) { got = PL_ANDROID; generic = "Chromecast / Google TV"; }
    else if (strstr(svc_low, "_roku")) { got = PL_ROKU; generic = "Roku TV"; }
    else if (strstr(svc_low, "_nanoleafapi")) { got = PL_NANOLEAF; generic = "Nanoleaf"; }
    else if (strstr(svc_low, "_hue")) { got = PL_HUE; generic = "Hue Bridge"; }
    if (got < 0) return;
    if (platform_is_tv(want_platform) && !tv_want_matches(want_platform, got)) return;
    if (!platform_is_tv(want_platform) && got != want_platform) return;
    const char *name = generic;
    if (txt_fn[0] && !mdns_looks_like_uuid(txt_fn)) name = txt_fn;
    else if (instance[0] && !mdns_looks_like_uuid(instance) &&
             strcmp(instance, generic)) name = instance;
    boot_log("mdns %s svc=%s instance='%s' fn='%s' md='%s' -> %s '%s'",
             sender_ip, service, instance, txt_fn, txt_md,
             PLATFORM_NAMES[got], name);
    if (platform_is_tv(got)) {
        found_merge_tv(name, sender_ip, got);
        if (txt_md[0])
            for (int i = 0; i < g_nfound; i++)
                if (!strcmp(g_found[i].ip, sender_ip) && !g_found[i].detail[0])
                    copy_str(g_found[i].detail, sizeof(g_found[i].detail), txt_md);
    } else {
        found_add(name, sender_ip, got, got == PL_HUE ? "1" : "", "");
    }
}
static void draw_scanning(const char *label, float frac, int found);
static int scan_cancel_poll(void); /* fwd: defined with subnet scan */
/* Short nonblocking HTTP identity probe (Android httpProbe timeouts). */
static int http_probe_nb(const char *ip, int port, const char *path,
                         char *buf, int cap, int timeout_ms) {
    buf[0] = 0;
    if (!g_net_ready) return -1;
    int s = sceNetSocket("cc-probe", SCE_NET_AF_INET, SCE_NET_SOCK_STREAM, SCE_NET_IPPROTO_TCP);
    if (s < 0) return -1;
    int one = 1;
    sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, &one, sizeof(one));
    SceNetSockaddrIn a;
    if (fill_addr(&a, ip, port) < 0) {
        g_net_last_stage = 2;
        boot_log("tcp bad ip '%s':%d", ip ? ip : "(null)", port);
        sceNetSocketClose(s);
        return -1;
    }
    long long deadline = now_ms() + timeout_ms;
    int cr = sceNetConnect(s, (SceNetSockaddr *)&a, sizeof(a));
    int eid = sceNetEpollCreate("cc-probe", 0);
    if (eid >= 0) {
        SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
        ev.events = SCE_NET_EPOLLOUT | SCE_NET_EPOLLERR | SCE_NET_EPOLLHUP;
        ev.data.fd = s;
        sceNetEpollControl(eid, SCE_NET_EPOLL_CTL_ADD, s, &ev);
    }
    while (cr < 0 && now_ms() < deadline && !scan_cancel_poll()) {
        if (eid >= 0) {
            SceNetEpollEvent ev;
            if (sceNetEpollWait(eid, &ev, 1, 50) > 0) break;
        } else sceKernelDelayThread(10 * 1000);
        int err = 0; unsigned int elen = sizeof(err);
        if (sceNetGetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_ERROR, &err, &elen) >= 0 && err)
            break;
    }
    int err = 0; unsigned int elen = sizeof(err);
    sceNetGetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_ERROR, &err, &elen);
    if (cr < 0 && err != 0) {
        if (eid >= 0) sceNetEpollDestroy(eid);
        sceNetSocketClose(s);
        return -1;
    }
    char req[512];
    int rn = snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path, ip);
    int sent = 0, total = 0;
    while (now_ms() < deadline && total < cap - 1 && !scan_cancel_poll()) {
        if (sent < rn) {
            int r = sceNetSend(s, req + sent, rn - sent, SCE_NET_MSG_DONTWAIT);
            if (r > 0) sent += r;
        } else {
            int r = sceNetRecv(s, buf + total, cap - 1 - total, SCE_NET_MSG_DONTWAIT);
            if (r > 0) { total += r; buf[total] = 0; continue; }
            if (r == 0) break;
        }
        if (eid >= 0) {
            SceNetEpollEvent ev;
            sceNetEpollWait(eid, &ev, 1, 50);
        } else sceKernelDelayThread(10 * 1000);
    }
    buf[total] = 0;
    if (eid >= 0) sceNetEpollDestroy(eid);
    sceNetSocketClose(s);
    return total;
}
/* Discovery cancel: Circle OR front touch tap, polled in every
   phase (UDP window, subnet batches, name enrichment). Edge-based
   so the press that opened discovery cannot cancel it. v01.44:
   enrichment previously never polled, so with 32 false finds the
   search appeared to ignore Circle for ~30s. */
static int g_scan_cancelled = 0, g_scan_circle_was = 0, g_scan_touch_was = 0;
static void scan_cancel_reset(void) {
    SceCtrlData pad; memset(&pad, 0, sizeof(pad));
    sceCtrlPeekBufferPositive(0, &pad, 1);
    SceTouchData t; memset(&t, 0, sizeof(t));
    sceTouchPeek(SCE_TOUCH_PORT_FRONT, &t, 1);
    g_scan_circle_was = (pad.buttons & SCE_CTRL_CIRCLE) != 0;
    g_scan_touch_was = t.reportNum > 0;
    g_scan_cancelled = 0;
}
static int scan_cancel_poll(void) {
    if (g_scan_cancelled) return 1;
    SceCtrlData pad; memset(&pad, 0, sizeof(pad));
    sceCtrlPeekBufferPositive(0, &pad, 1);
    SceTouchData t; memset(&t, 0, sizeof(t));
    sceTouchPeek(SCE_TOUCH_PORT_FRONT, &t, 1);
    int c = (pad.buttons & SCE_CTRL_CIRCLE) != 0;
    int td = t.reportNum > 0;
    if ((c && !g_scan_circle_was) || (td && !g_scan_touch_was))
        g_scan_cancelled = 1;
    g_scan_circle_was = c; g_scan_touch_was = td;
    return g_scan_cancelled;
}
/* ADB identity verify for subnet candidates: send CNXN banner and
   require an AUTH or CNXN packet back. We never answer AUTH (no
   signature, no public key), so no Allow prompt can appear on an
   unknown TV; disconnecting after the header is harmless. */
static int adb_identity_verify(const char *ip) {
    int s = sceNetSocket("cc-adbid", SCE_NET_AF_INET, SCE_NET_SOCK_STREAM, SCE_NET_IPPROTO_TCP);
    if (s < 0) return 0;
    int one = 1;
    sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, &one, sizeof(one));
    SceNetSockaddrIn a;
    if (fill_addr(&a, ip, ADB_PORT) < 0) { sceNetSocketClose(s); return 0; }
    sceNetConnect(s, (SceNetSockaddr *)&a, sizeof(a));
    int eid = sceNetEpollCreate("cc-adbid", 0);
    if (eid >= 0) {
        SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
        ev.events = SCE_NET_EPOLLOUT | SCE_NET_EPOLLIN | SCE_NET_EPOLLERR | SCE_NET_EPOLLHUP;
        ev.data.fd = s;
        sceNetEpollControl(eid, SCE_NET_EPOLL_CTL_ADD, s, &ev);
    }
    long long deadline = now_ms() + 900;
    int connected = 0;
    while (now_ms() < deadline && !scan_cancel_poll()) {
        if (eid >= 0) { SceNetEpollEvent ev; sceNetEpollWait(eid, &ev, 1, 50); }
        else sceKernelDelayThread(10 * 1000);
        int err = 0; unsigned int el = sizeof(err);
        if (sceNetGetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_ERROR, &err, &el) >= 0) {
            if (err) break;
            /* Writable + no error alone is not proof (pending connects
               report err=0 on Vita); require peer name. */
            SceNetSockaddrIn peer; unsigned int pl = sizeof(peer);
            if (sceNetGetpeername(s, (SceNetSockaddr *)&peer, &pl) >= 0) { connected = 1; break; }
        }
    }
    int ok = 0;
    if (connected) {
        static const char banner[] = "host::couchcommander-discovery";
        unsigned char pkt[24 + sizeof(banner)];
        unsigned int sum = 0;
        for (size_t i = 0; i < sizeof(banner); i++) sum += (unsigned char)banner[i];
        put_le32(pkt, ADB_CMD_CNXN); put_le32(pkt + 4, 0x01000000u);
        put_le32(pkt + 8, 4096); put_le32(pkt + 12, sizeof(banner));
        put_le32(pkt + 16, sum); put_le32(pkt + 20, ADB_CMD_CNXN ^ 0xFFFFFFFFu);
        memcpy(pkt + 24, banner, sizeof(banner));
        int sent = 0, total = (int)sizeof(pkt);
        while (sent < total && now_ms() < deadline) {
            int r = sceNetSend(s, pkt + sent, total - sent, SCE_NET_MSG_DONTWAIT);
            if (r > 0) sent += r;
            else sceKernelDelayThread(10 * 1000);
        }
        unsigned char hdr[24]; int got = 0;
        while (sent == total && got < 24 && now_ms() < deadline && !scan_cancel_poll()) {
            int r = sceNetRecv(s, hdr + got, 24 - got, SCE_NET_MSG_DONTWAIT);
            if (r > 0) { got += r; continue; }
            if (r == 0) break;
            if (eid >= 0) { SceNetEpollEvent ev; sceNetEpollWait(eid, &ev, 1, 50); }
            else sceKernelDelayThread(10 * 1000);
        }
        if (got == 24) {
            unsigned int cmd = get_le32(hdr);
            ok = (cmd == ADB_CMD_AUTH || cmd == ADB_CMD_CNXN) &&
                 get_le32(hdr + 20) == (cmd ^ 0xFFFFFFFFu);
        }
    }
    if (eid >= 0) sceNetEpollDestroy(eid);
    sceNetSocketClose(s);
    boot_log("discovery adb identity %s -> %s", ip, ok ? "verified" : "rejected");
    return ok;
}
/* Android discoverSubnet() fallback, Vita-sized: batches of nonblocking
   TCP connects (250ms, as Android portOpen) to the preferred TV port,
   then the same HTTP identity probes. Only runs if UDP found nothing,
   so the common case stays at Android's 3.5s SSDP window. */
static int subnet_scan_tv(int platform, int *cancelled) {
    if (!g_local_ip[0]) return 0;
    char prefix[48]; copy_str(prefix, sizeof(prefix), g_local_ip);
    char *dot = strrchr(prefix, '.');
    if (!dot) return 0;
    *dot = 0;
    int port = platform == PL_ROKU ? 8060 :
               platform == PL_SAMSUNG ? 8001 :
               platform_is_adb(platform) ? ADB_PORT : 3000;
    boot_log("discovery subnet scan %s.0/24 port=%d", prefix, port);
    for (int base = 1; base <= 254 && !*cancelled; base += 32) {
        int socks[32]; char ips[32][48]; int ns = 0; int completed[32] = {0};
        int eid = sceNetEpollCreate("cc-subnet", 0);
        for (int i = 0; i < 32 && base + i <= 254; i++) {
            snprintf(ips[ns], sizeof(ips[ns]), "%s.%d", prefix, base + i);
            if (!strcmp(ips[ns], g_local_ip)) continue;
            int s = sceNetSocket("cc-scan", SCE_NET_AF_INET, SCE_NET_SOCK_STREAM,
                                 SCE_NET_IPPROTO_TCP);
            if (s < 0) continue;
            int one = 1;
            sceNetSetsockopt(s, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, &one, sizeof(one));
            SceNetSockaddrIn a; fill_addr(&a, ips[ns], port);
            sceNetConnect(s, (SceNetSockaddr *)&a, sizeof(a));
            if (eid >= 0) {
                SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
                ev.events = SCE_NET_EPOLLOUT | SCE_NET_EPOLLERR | SCE_NET_EPOLLHUP;
                ev.data.fd = s;
                sceNetEpollControl(eid, SCE_NET_EPOLL_CTL_ADD, s, &ev);
            }
            socks[ns++] = s;
        }
        long long deadline = now_ms() + 250;
        while (now_ms() < deadline) {
            if (scan_cancel_poll()) { *cancelled = 1; break; }
            char label[96];
            snprintf(label, sizeof(label), "Checking TV ports on %s.0/24...", prefix);
            theme_anim_pump();
            draw_scanning(label, (base - 1) / 254.0f, g_nfound);
            if (eid >= 0) {
                SceNetEpollEvent evs[32];
                int nev = sceNetEpollWait(eid, evs, 32, 50);
                for (int e = 0; e < nev; e++)
                    for (int i = 0; i < ns; i++)
                        if (evs[e].data.fd == socks[i] &&
                            (evs[e].events & (SCE_NET_EPOLLOUT | SCE_NET_EPOLLERR | SCE_NET_EPOLLHUP)))
                            completed[i] = 1;
            } else sceKernelDelayThread(20 * 1000);
        }
        for (int i = 0; i < ns; i++) {
            int err = 1; unsigned int elen = sizeof(err);
            sceNetGetsockopt(socks[i], SCE_NET_SOL_SOCKET, SCE_NET_SO_ERROR, &err, &elen);
            /* v01.44 false positives: pending nonblocking connects
               report SO_ERROR=0 on Vita, so every IP in the first
               batch counted as found (32 Fire TVs 192.168.1.1-4...).
               Require epoll completion AND a peer name. */
            SceNetSockaddrIn peer; unsigned int plen = sizeof(peer);
            int has_peer = sceNetGetpeername(socks[i], (SceNetSockaddr *)&peer, &plen) >= 0;
            sceNetSocketClose(socks[i]);
            if (scan_cancel_poll()) *cancelled = 1;
            if (*cancelled || err != 0 || !completed[i] || !has_peer) continue;
            char body[8192];
            if (platform == PL_ROKU) {
                int n = http_probe_nb(ips[i], 8060, "/query/device-info",
                                      body, sizeof(body), 700);
                char low[8192]; snprintf(low, sizeof(low), "%s", body);
                for (char *p = low; *p; p++) *p = tolower((unsigned char)*p);
                if (n > 0 && (strstr(low, "device-info") || strstr(low, "roku"))) {
                    char name[64] = "";
                    const char *t = strstr(body, "<user-device-name>");
                    if (t) scan_field(name, sizeof(name), t + 18, 2);
                    if (!name[0]) {
                        const char *t2 = strstr(body, "<friendly-device-name>");
                        if (t2) scan_field(name, sizeof(name), t2 + 22, 2);
                    }
                    char label[96];
                    snprintf(label, sizeof(label), "%s", name[0] ? name : "Roku TV");
                    found_merge_tv(label, ips[i], PL_ROKU);
                    boot_log("discovery subnet hit %s %s", ips[i], label);
                }
            } else if (platform == PL_SAMSUNG) {
                int n = http_probe_nb(ips[i], 8001, "/api/v2/", body, sizeof(body), 700);
                char low[8192]; snprintf(low, sizeof(low), "%s", body);
                for (char *p = low; *p; p++) *p = tolower((unsigned char)*p);
                if (n > 0 && (strstr(low, "samsung") || strstr(low, "tizen")
                              || strstr(body, "\"device\""))) {
                    char name[64] = ""; json_str(body, "name", name, sizeof(name));
                    char label[96];
                    snprintf(label, sizeof(label), "%s", name[0] ? name : "Samsung TV");
                    found_merge_tv(label, ips[i], PL_SAMSUNG);
                    boot_log("discovery subnet hit %s %s", ips[i], label);
                }
            } else if (platform_is_adb(platform)) {
                /* Open 5555 alone is not a TV. Verify ADB identity
                   (CNXN banner -> AUTH/CNXN reply; never answer AUTH,
                   so no Allow prompt) before counting it. */
                if (!adb_identity_verify(ips[i])) continue;
                const char *label = platform == PL_FIRE
                    ? "Fire TV (ADB)" : "Android / Fire TV (ADB)";
                found_merge_tv(label, ips[i], platform);
                boot_log("discovery subnet hit %s %s (adb verified)", ips[i], label);
            } else if (platform == PL_LG) {
                int n = http_probe_nb(ips[i], 3000, "/", body, sizeof(body), 700);
                char low[8192]; snprintf(low, sizeof(low), "%s", body);
                for (char *p = low; *p; p++) *p = tolower((unsigned char)*p);
                if (n >= 0 && (strstr(low, "webos") || strstr(low, "lg") || n == 0)) {
                    found_merge_tv("LG TV", ips[i], PL_LG);
                    boot_log("discovery subnet hit %s LG TV", ips[i]);
                }
            }
        }
        if (eid >= 0) sceNetEpollDestroy(eid);
    }
    boot_log("discovery subnet done found=%d cancelled=%d", g_nfound, *cancelled);
    return g_nfound;
}

/* ---- v01.21 name enrichment: ask each found device who it is ---- */
static int xml_tag_text(const char *body, const char *tag, char *out, int cap) {
    char open[64]; snprintf(open, sizeof(open), "<%s>", tag);
    const char *p = strstr(body, open);
    if (!p) {
        char pat[64]; snprintf(pat, sizeof(pat), ":%s>", tag);
        p = strstr(body, pat);
        if (!p) return 0;
        p += strlen(pat);
    } else p += strlen(open);
    int i = 0;
    while (p[i] && p[i] != '<' && i < cap - 1) { out[i] = p[i]; i++; }
    out[i] = 0;
    while (i > 0 && (out[i-1] == ' ' || out[i-1] == '\r' || out[i-1] == '\n'))
        out[--i] = 0;
    xml_entity_decode(out);
    return out[0] != 0;
}
static void found_set_name(Found *f, const char *name, const char *detail) {
    if (name && *name && !found_name_is_generic(name))
        copy_str(f->name, sizeof(f->name), name);
    if (detail && *detail && !f->detail[0])
        copy_str(f->detail, sizeof(f->detail), detail);
}
static void found_enrich_one(Found *f) {
    char body[8192]; char name[96] = "", detail[64] = "";
    switch (f->platform) {
    case PL_ROKU:
        if (http_probe_nb(f->ip, 8060, "/query/device-info", body, sizeof(body), 900) > 0) {
            if (!xml_tag_text(body, "user-device-name", name, sizeof(name)))
                xml_tag_text(body, "friendly-device-name", name, sizeof(name));
            char vendor[48] = "", model[48] = "";
            xml_tag_text(body, "vendor-name", vendor, sizeof(vendor));
            xml_tag_text(body, "model-name", model, sizeof(model));
            snprintf(detail, sizeof(detail), "%s%s%s", vendor,
                     vendor[0] && model[0] ? " " : "", model);
            found_set_name(f, name, detail[0] ? detail : "Roku");
        }
        break;
    case PL_SAMSUNG:
        if (http_probe_nb(f->ip, 8001, "/api/v2/", body, sizeof(body), 900) > 0) {
            json_str(body, "name", name, sizeof(name));
            json_str(body, "modelName", detail, sizeof(detail));
            found_set_name(f, name, detail[0] ? detail : "Samsung");
        }
        break;
    case PL_ANDROID: case PL_FIRE:
        if (found_name_is_generic(f->name) &&
            http_probe_nb(f->ip, 8008, "/setup/eureka_info?options=detail",
                          body, sizeof(body), 900) > 0) {
            json_str(body, "name", name, sizeof(name));
            found_set_name(f, name, NULL);
        }
        break;
    case PL_HUE:
        if (http_probe_nb(f->ip, 80, "/api/0/config", body, sizeof(body), 900) > 0) {
            json_str(body, "name", name, sizeof(name));
            json_str(body, "modelid", detail, sizeof(detail));
            found_set_name(f, name, detail[0] ? detail : "Hue Bridge");
        }
        break;
    case PL_WIZ:
        if (f->token[0]) {
            int n = (int)strlen(f->token);
            snprintf(detail, sizeof(detail), "WiZ %s", n >= 4 ? f->token + n - 4 : f->token);
            copy_str(f->detail, sizeof(f->detail), detail);
        }
        break;
    default: break;
    }
    if (f->location[0] && found_name_is_generic(f->name)) {
        char host[64] = "", path[160] = "/"; int port = 80;
        const char *p = strstr(f->location, "://");
        p = p ? p + 3 : f->location;
        const char *slash = strchr(p, '/');
        const char *colon = strchr(p, ':');
        if (colon && (!slash || colon < slash)) {
            int hl = (int)(colon - p); if (hl > 63) hl = 63;
            memcpy(host, p, hl); host[hl] = 0;
            port = atoi(colon + 1);
        } else {
            int hl = slash ? (int)(slash - p) : (int)strlen(p);
            if (hl > 63) hl = 63;
            memcpy(host, p, hl); host[hl] = 0;
        }
        if (slash) copy_str(path, sizeof(path), slash);
        if (host[0] && http_probe_nb(host, port, path, body, sizeof(body), 900) > 0) {
            name[0] = 0; detail[0] = 0;
            xml_tag_text(body, "friendlyName", name, sizeof(name));
            xml_tag_text(body, "modelName", detail, sizeof(detail));
            found_set_name(f, name, detail);
        }
    }
    boot_log("discovery enrich %s -> '%s' detail='%s'", f->ip, f->name, f->detail);
}
static void found_enrich_and_filter(int want_platform, int *cancelled) {
    int any_govee = 0;
    for (int i = 0; i < g_nfound; i++)
        if (g_found[i].platform == PL_GOVEE) any_govee = 1;
    if (any_govee && g_govee_key[0]) {
        static char cbuf[32768]; int status = 0;
        if (govee_cloud_request("GET", "/router/api/v1/user/devices", NULL,
                                cbuf, sizeof(cbuf), &status) > 0) {
            for (int i = 0; i < g_nfound; i++) {
                if (g_found[i].platform != PL_GOVEE || !g_found[i].token[0]) continue;
                const char *p = cbuf;
                while ((p = strstr(p, g_found[i].token)) != NULL) {
                    const char *obj = p;
                    while (obj > cbuf && *obj != '{') obj--;
                    char chunk[1024];
                    int n = (int)strlen(obj); if (n > 1023) n = 1023;
                    memcpy(chunk, obj, n); chunk[n] = 0;
                    char nm[96] = "";
                    if (json_str(chunk, "deviceName", nm, sizeof(nm)) && nm[0]) {
                        found_set_name(&g_found[i], nm, g_found[i].extra);
                        break;
                    }
                    p += strlen(g_found[i].token);
                }
            }
        }
    }
    for (int i = 0; i < g_nfound; i++) {
        if (scan_cancel_poll()) { *cancelled = 1; break; }
        draw_scanning("Getting device names...", (float)(i + 1) / (float)g_nfound, g_nfound);
        found_enrich_one(&g_found[i]);
        if (scan_cancel_poll()) { *cancelled = 1; break; }
    }
    int w = 0;
    for (int i = 0; i < g_nfound; i++) {
        if (platform_is_tv(want_platform) &&
            !tv_want_matches(want_platform, g_found[i].platform)) continue;
        if (!platform_is_tv(want_platform) &&
            g_found[i].platform != want_platform) continue;
        int dup = 0;
        for (int j = 0; j < w; j++)
            if (!strcmp(g_found[j].ip, g_found[i].ip) &&
                !strcmp(g_found[j].extra, g_found[i].extra)) dup = 1;
        if (!dup) g_found[w++] = g_found[i];
    }
    g_nfound = w;
}
/* Discovery ported from Android: same probes, ports, payloads, parse
   rules and 3.5s window (mDNS 4s), adapted to Vita nonblocking sockets
   + sceNetEpollWait so the UI never parks in recvfrom. */
static int discover(int platform) {
    g_nfound = 0;
    boot_log("discovery start platform=%s net_ready=%d",
             PLATFORM_NAMES[platform], g_net_ready);
    if (!g_net_ready) return 0;
    net_refresh_ip();
    char bcast[48]; subnet_broadcast(bcast, sizeof(bcast));
    boot_log("discovery local_ip=%s subnet_bcast=%s",
             g_local_ip[0] ? g_local_ip : "(none)", bcast);
    int is_tv = platform_is_tv(platform);
    int sock = -1, mdns_sock = -1;
    if (platform == PL_GOVEE) sock = udp_listen_socket(4002, 1);
    else sock = udp_listen_socket(0, 1);
    if (sock < 0) return 0;
    if (platform == PL_GOVEE) join_multicast(sock, "239.255.255.250");
    if (is_tv || platform == PL_NANOLEAF || platform == PL_HUE) {
        mdns_sock = udp_listen_socket(5353, 1);
        if (mdns_sock >= 0) join_multicast(mdns_sock, "224.0.0.251");
    }
    int eid = sceNetEpollCreate("cc-disc", 0);
    boot_log("discovery epoll=%d errno=0x%08x", eid, net_errno());
    if (eid >= 0) {
        SceNetEpollEvent ev; memset(&ev, 0, sizeof(ev));
        ev.events = SCE_NET_EPOLLIN | SCE_NET_EPOLLERR | SCE_NET_EPOLLHUP;
        ev.data.fd = sock;
        boot_log("discovery epoll add main rc=%d",
                 sceNetEpollControl(eid, SCE_NET_EPOLL_CTL_ADD, sock, &ev));
        if (mdns_sock >= 0) {
            ev.data.fd = mdns_sock;
            boot_log("discovery epoll add mdns rc=%d",
                     sceNetEpollControl(eid, SCE_NET_EPOLL_CTL_ADD, mdns_sock, &ev));
        }
    }
    /* Probe payloads, exactly as Android builds them. */
    char msg[1024];
    unsigned char lifx_pkt[36]; int lifx_len = 0;
    if (platform == PL_LIFX) lifx_len = lifx_packet(lifx_pkt, 2, NULL, NULL, 0, 0);
    long long start = now_ms();
    long long deadline = start + (is_tv ? 4000 : 3500); /* Android windows */
    int sends = 0;
    long long next_send = start;
    int cancelled = 0, replies = 0;
    scan_cancel_reset();
    char label[96];
    snprintf(label, sizeof(label), "Searching for %s...", PLATFORM_NAMES[platform]);
    while (now_ms() < deadline && !cancelled) {
        long long now = now_ms();
        /* Android resends light probes up to 3x inside the window;
           SSDP/mDNS get a second burst halfway for packet loss. */
        int want_sends = is_tv ? 2 : 3;
        if (sends < want_sends && now >= next_send) {
            if (platform == PL_GOVEE) {
                const char *scan = "{\"msg\":{\"cmd\":\"scan\",\"data\":{\"account_topic\":\"reserve\"}}}";
                disc_send(sock, "239.255.255.250", 4001, scan, strlen(scan), "govee-scan");
                disc_send(sock, "255.255.255.255", 4001, scan, strlen(scan), "govee-scan-bcast");
            } else if (platform == PL_WIZ) {
                const char *q = "{\"id\":1,\"method\":\"getPilot\",\"params\":{}}";
                disc_send(sock, "255.255.255.255", 38899, q, strlen(q), "wiz-getPilot");
                if (strcmp(bcast, "255.255.255.255"))
                    disc_send(sock, bcast, 38899, q, strlen(q), "wiz-getPilot-subnet");
            } else if (platform == PL_LIFX) {
                disc_send(sock, "255.255.255.255", 56700, lifx_pkt, lifx_len, "lifx-GetService");
                if (strcmp(bcast, "255.255.255.255"))
                    disc_send(sock, bcast, 56700, lifx_pkt, lifx_len, "lifx-GetService-subnet");
            } else if (platform == PL_YEELIGHT) {
                const char *q = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1982\r\n"
                                "MAN: \"ssdp:discover\"\r\nST: wifi_bulb\r\n\r\n";
                disc_send(sock, "239.255.255.250", 1982, q, strlen(q), "yeelight-search");
                disc_send(sock, "255.255.255.255", 1982, q, strlen(q), "yeelight-search-bcast");
            } else if (is_tv) {
                static const char *sts[] = {
                    "roku:ecp", "urn:dial-multiscreen-org:service:dial:1",
                    "urn:schemas-upnp-org:device:MediaRenderer:1", "ssdp:all"
                };
                for (int i = 0; i < 4; i++) {
                    snprintf(msg, sizeof(msg),
                        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                        "MAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", sts[i]);
                    disc_send(sock, "239.255.255.250", 1900, msg, strlen(msg), "ssdp");
                    disc_send(sock, "255.255.255.255", 1900, msg, strlen(msg), "ssdp-bcast");
                }
                if (mdns_sock >= 0) {
                    static const char *svcs_roku[] = { "_roku._tcp.local" };
                    static const char *svcs_fire[] = { "_amzn-wplay._tcp.local" };
                    static const char *svcs_android[] = {
                        "_androidtvremote2._tcp.local", "_googlecast._tcp.local"
                    };
                    static const char *svcs_none[] = { "_roku._tcp.local" };
                    const char **svcs = platform == PL_ROKU ? svcs_roku :
                        platform == PL_FIRE ? svcs_fire :
                        platform == PL_ANDROID ? svcs_android : svcs_none;
                    int nsvc = platform == PL_ANDROID ? 2 : 1;
                    for (int i = 0; i < nsvc; i++) {
                        unsigned char q[128];
                        int qn = mdns_query(svcs[i], q, sizeof(q));
                        if (qn) disc_send(mdns_sock, "224.0.0.251", 5353, q, qn, "mdns");
                    }
                }
            } else { /* Hue / Nanoleaf SSDP + mDNS name query */
                if (mdns_sock >= 0) {
                    unsigned char q[128];
                    int qn = mdns_query(platform == PL_HUE
                        ? "_hue._tcp.local" : "_nanoleafapi._tcp.local",
                        q, sizeof(q));
                    if (qn) disc_send(mdns_sock, "224.0.0.251", 5353, q, qn, "mdns");
                }
                const char *st = platform == PL_HUE
                    ? "urn:schemas-upnp-org:device:Basic:1" : "nanoleaf_aurora:light";
                snprintf(msg, sizeof(msg),
                    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                    "MAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", st);
                disc_send(sock, "239.255.255.250", 1900, msg, strlen(msg), "ssdp");
                disc_send(sock, "255.255.255.255", 1900, msg, strlen(msg), "ssdp-bcast");
            }
            sends++;
            next_send = now + (is_tv ? 1750 : 700);
        }
        theme_anim_pump();
        draw_scanning(label, (float)(now - start) / (float)(deadline - start), g_nfound);
        if (scan_cancel_poll()) { cancelled = 1; break; }
        if (eid >= 0) {
            SceNetEpollEvent evs[4];
            int er = sceNetEpollWait(eid, evs, 4, 50);
            if (er < 0) sceKernelDelayThread(16 * 1000);
        } else sceKernelDelayThread(16 * 1000);
        /* Drain everything queued on both sockets, nonblocking. */
        for (int which = 0; which < 2; which++) {
            int s = which == 0 ? sock : mdns_sock;
            if (s < 0) continue;
            for (;;) {
                unsigned char buf[4096];
                SceNetSockaddrIn from; unsigned int fromlen = sizeof(from);
                memset(&from, 0, sizeof(from));
                int r = sceNetRecvfrom(s, buf, sizeof(buf) - 1,
                                       SCE_NET_MSG_DONTWAIT,
                                       (SceNetSockaddr *)&from, &fromlen);
                if (r <= 0) break;
                buf[r] = 0;
                replies++;
                unsigned int ipn = from.sin_addr.s_addr;
                char sender[48];
                snprintf(sender, sizeof(sender), "%u.%u.%u.%u",
                         ipn & 0xFF, (ipn >> 8) & 0xFF,
                         (ipn >> 16) & 0xFF, (ipn >> 24) & 0xFF);
                boot_log("discovery reply %s from %s len=%d found=%d",
                         which ? "mdns" : "main", sender, r, g_nfound);
                if (which == 1) { mdns_handle(platform, buf, r, sender); continue; }
                if (platform == PL_GOVEE) {
                    if (!strstr((char *)buf, "\"scan\"")) continue;
                    char sku[32] = "", ip[48] = "", devid[64] = "";
                    json_str((char *)buf, "sku", sku, sizeof(sku));
                    json_str((char *)buf, "ip", ip, sizeof(ip));
                    json_str((char *)buf, "device", devid, sizeof(devid));
                    if (!ip[0] && !sku[0]) continue;
                    char name[64];
                    snprintf(name, sizeof(name), "Govee %s", sku[0] ? sku : "light");
                    found_add(name, ip[0] ? ip : sender, PL_GOVEE, sku, devid);
                } else if (platform == PL_WIZ) {
                    if (strstr((char *)buf, "getPilot")) {
                        char mac[32] = "";
                        json_str((char *)buf, "mac", mac, sizeof(mac));
                        found_add("WiZ light", sender, PL_WIZ, "", mac);
                    }
                } else if (platform == PL_LIFX) {
                    if (r >= 36) {
                        int type = buf[32] | (buf[33] << 8);
                        if (type == 3) {
                            unsigned char pkt[36];
                            int n = lifx_packet(pkt, 101, buf + 8, NULL, 0, 1);
                            disc_send(sock, sender, 56700, pkt, n, "lifx-GetColor");
                            char serial[16];
                            snprintf(serial, sizeof(serial), "%02x%02x%02x%02x%02x%02x",
                                     buf[8], buf[9], buf[10], buf[11], buf[12], buf[13]);
                            found_add("LIFX light", sender, PL_LIFX, "", serial);
                        } else if (type == 107 && r >= 36 + 52) {
                            char serial[16], lbl[33];
                            snprintf(serial, sizeof(serial), "%02x%02x%02x%02x%02x%02x",
                                     buf[8], buf[9], buf[10], buf[11], buf[12], buf[13]);
                            memcpy(lbl, buf + 36 + 20, 32); lbl[32] = 0;
                            for (int i = 0; i < g_nfound; i++)
                                if (!strcmp(g_found[i].token, serial) && lbl[0])
                                    copy_str(g_found[i].name, sizeof(g_found[i].name), lbl);
                        }
                    }
                } else {
                    ssdp_handle(platform, (char *)buf, sender);
                }
            }
        }
    }
    if (eid >= 0) sceNetEpollDestroy(eid);
    sceNetSocketClose(sock);
    if (mdns_sock >= 0) sceNetSocketClose(mdns_sock);
    boot_log("discovery udp done replies=%d found=%d cancelled=%d elapsed=%lldms",
             replies, g_nfound, cancelled, now_ms() - start);
    if (is_tv && !cancelled) {
        int have_want = 0;
        for (int i = 0; i < g_nfound; i++)
            if (g_found[i].platform == platform ||
                (platform_is_adb(platform) &&
                 platform_is_adb(g_found[i].platform)))
                have_want = 1;
        if (!have_want)
            subnet_scan_tv(platform, &cancelled);
    }
    if (!cancelled && g_nfound > 0) found_enrich_and_filter(platform, &cancelled);
    boot_log("discovery done platform=%s found=%d cancelled=%d",
             PLATFORM_NAMES[platform], g_nfound, cancelled);
    if (cancelled) set_status("Search cancelled - %d found", g_nfound);
    return g_nfound;
}


/* ---------------- Google Home tab (v01.65) ----------------
 * Local Cast + Matter, mirroring Android v7.29/v7.30. Honest
 * scope: no "sign in to Google Home" API exists for this app --
 * Google Home APIs need a Developer Console project, OAuth
 * approval, their downloadable SDK, Play services and a Nest
 * hub; the Vita has no Play services at all, so account sign-in
 * is impossible here. What works locally, no account:
 *  - Cast (_googlecast._tcp mDNS + :8008 eureka_info sweep) and
 *    CastV2 control on TLS :8009: status/what's on, play/pause,
 *    volume, mute, stop casting. Speakers, displays, Cast TVs
 *    and speaker groups that live in Google Home answer here.
 *  - Matter (_matter._tcp operational, _matterc._udp ready to
 *    pair) can be SEEN; control needs commissioning into a
 *    fabric this app owns or the Home APIs, so Matter rows are
 *    view-only and labelled as such -- never pretend otherwise. */
#define GH_MAX 32
enum GhKind { GH_CAST = 0, GH_MATTER = 1, GH_MATTERC = 2,
              GH_HUMID = 3 /* humidifier/dehumidifier, any source */ };
enum GhCat { GH_CAT_TV = 0, GH_CAT_SPEAKER, GH_CAT_GROUP,
             GH_CAT_DISPLAY, GH_CAT_CAST, GH_CAT_MATTER,
             GH_CAT_HUMID };
typedef struct {
    int kind, cat;
    char name[64], model[64], detail[128], ip[48], status[160];
    int level;      /* last receiver volume x1000, -1 unknown */
    int muted;
    int proto;      /* Midea LAN protocol 1/2/3, 0 = not Midea */
    int mtype;      /* Midea appliance type (0xFD/0xA1), else 0 */
    unsigned long long devid; /* Midea LAN id (v01.74), 0 = none */
    char sn[40];    /* Midea serial from discovery, sanitized */
    int port;       /* Midea TCP port (6444) */
} GhDev;
static GhDev g_gh[GH_MAX];
static int g_ngh = 0, g_gh_scroll = 0;
static int g_gh_shown = 3; /* cards drawn last frame (v01.73) */
static char g_gh_note[160] = "";
static int g_gh_scan_pending = 0; /* v01.67: scan after draw */
/* Midea credential store (v01.74). save_config() is declared
   far above; creds persist via config.txt midea_cred lines. */
static MideaCred *midea_cred_find(unsigned long long devid) {
    if (!devid) return NULL;
    for (int i = 0; i < g_midea_ncred; i++)
        if (g_midea_creds[i].devid == devid) return &g_midea_creds[i];
    return NULL;
}
static int midea_linked(const GhDev *d) {
    return d && (d->mtype == 0xFD || d->mtype == 0xA1) &&
           midea_cred_find(d->devid) != NULL;
}
static void midea_cred_store(unsigned long long devid,
                             const char *token, const char *key) {
    MideaCred *c = midea_cred_find(devid);
    if (!c) {
        if (g_midea_ncred >= MIDEA_MAX_CRED) return;
        c = &g_midea_creds[g_midea_ncred++];
        c->devid = devid;
    }
    copy_str(c->token, sizeof(c->token), token);
    copy_str(c->key, sizeof(c->key), key);
    boot_log("midea cred stored devid=%llu tokenlen=%d keylen=%d",
             devid, (int)strlen(c->token), (int)strlen(c->key));
    save_config();
}

static int gh_contains_ci(const char *hay, const char *needle) {
    return hay && needle && strcasestr(hay, needle) != NULL;
}
/* Friendly Cast kind, ported from Android GoogleHomeProtocol. */
static const char *gh_cast_kind(const char *name, const char *model,
                                const char *ca) {
    static const char *disp[] = {"nest hub","home hub","smart display",
                                 "nest display",NULL};
    static const char *tv[] = {"chromecast","google tv","android tv",
        "shield"," tv","2k","4k","uhd","qled","oled","led tv",NULL};
    static const char *spk[] = {"nest mini","home mini","nest audio",
        "google home","nest wifi","speaker",NULL};
    if (gh_contains_ci(model, "group") ||
        (name && strlen(name) > 6 &&
         !strcasecmp(name + strlen(name) - 6, " group")))
        return "Speaker group";
    for (int i = 0; disp[i]; i++)
        if (gh_contains_ci(model, disp[i])) return "Smart display";
    for (int i = 0; tv[i]; i++)
        if (gh_contains_ci(model, tv[i])) return "Cast TV / streamer";
    if (model && strlen(model) >= 2 &&
        !strcasecmp(model + strlen(model) - 2, "tv"))
        return "Cast TV / streamer";
    for (int i = 0; spk[i]; i++)
        if (gh_contains_ci(model, spk[i])) return "Speaker";
    if (ca && *ca) {
        int caps = atoi(ca);
        if (caps & 1) return "Cast TV / streamer";
        if (caps & 4) return "Speaker";
    }
    return "Cast device";
}
static int gh_is_humid_text(const char *a, const char *b,
                            const char *c) {
    /* "dehumidifier" contains "humid", so one needle covers both;
       also catch the short forms vendors put in mDNS names. */
    return gh_contains_ci(a, "humid") || gh_contains_ci(b, "humid") ||
           gh_contains_ci(c, "humid") ||
           gh_contains_ci(a, "dehum") || gh_contains_ci(b, "dehum");
}
static int gh_category(int kind, const char *detail) {
    if (kind == GH_HUMID) return GH_CAT_HUMID;
    if (kind != GH_CAST) return GH_CAT_MATTER;
    if (!detail) return GH_CAT_CAST;
    if (!strncmp(detail, "Cast TV", 7)) return GH_CAT_TV;
    if (!strncmp(detail, "Cast", 4)) return GH_CAT_CAST;
    if (!strncmp(detail, "Smart", 5)) return GH_CAT_DISPLAY;
    if (!strncmp(detail, "Speaker group", 13)) return GH_CAT_GROUP;
    return GH_CAT_SPEAKER;
}
/* v01.72 hard-crash fix: every name/model/detail here is LAN-
   supplied (mDNS TXT, eureka JSON, decrypted Midea identity).
   Decrypted garbage or a hostile/buggy advert can carry control
   bytes and invalid UTF-8, and vita2d PGF text rendering is not
   a safe place to hand those. Force printable ASCII (keeping
   valid UTF-8 sequences intact) at the single gh_add() gate so
   no card, status line or boot.log entry can carry raw bytes. */
static void gh_sanitize(char *dst, int cap, const char *src) {
    int o = 0;
    if (cap <= 0) return;
    if (!src) src = "";
    for (int i = 0; src[i] && o < cap - 1; ) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20 && c < 0x7F) { dst[o++] = (char)c; i++; continue; }
        int need = (c >= 0xC2 && c <= 0xDF) ? 2
                 : (c >= 0xE0 && c <= 0xEF) ? 3
                 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
        int ok = need && o + need < cap;
        for (int k = 1; ok && k < need; k++)
            if (((unsigned char)src[i + k] & 0xC0) != 0x80) ok = 0;
        if (ok) {
            for (int k = 0; k < need; k++) dst[o++] = src[i++];
        } else i++; /* drop control/invalid byte */
    }
    while (o > 0 && dst[o - 1] == ' ') o--;
    dst[o] = 0;
}
static int gh_add(int kind, const char *name_in, const char *model_in,
                  const char *detail_in, const char *ip) {
    if (!ip || !*ip) return -1;
    char name_buf[64], model_buf[64], detail_buf[128];
    gh_sanitize(name_buf, sizeof(name_buf), name_in);
    gh_sanitize(model_buf, sizeof(model_buf), model_in);
    gh_sanitize(detail_buf, sizeof(detail_buf), detail_in);
    const char *name = name_buf, *model = model_buf,
               *detail = detail_buf;
    if (!name || !*name)
        name = kind == GH_CAST ? "Cast device"
               : kind == GH_HUMID ? "Humidifier" : "Matter device";
    for (int i = 0; i < g_ngh; i++) {
        GhDev *d = &g_gh[i];
        if (d->kind != kind || strcmp(d->ip, ip)) continue;
        /* Same IP can host a speaker AND its group (both real
           names): only merge same-name or generic-name rows. */
        int same = !strcmp(d->name, name);
        int d_generic = !strncmp(d->name, "Cast device", 11) ||
                        !strncmp(d->name, "Matter device", 13) ||
                        !strncmp(d->name, "Midea humidifier", 16) ||
                        !strncmp(d->name, "Midea dehumidifier", 18);
        int n_generic = !strncmp(name, "Cast device", 11) ||
                        !strncmp(name, "Matter device", 13) ||
                        !strncmp(name, "Midea humidifier", 16) ||
                        !strncmp(name, "Midea dehumidifier", 18);
        if (!same && !d_generic && !n_generic) continue;
        if (!d_generic || n_generic) { /* keep the better name */ }
        else copy_str(d->name, sizeof(d->name), name);
        if (model && *model && !d->model[0])
            copy_str(d->model, sizeof(d->model), model);
        if (detail && *detail &&
            (strcmp(detail, "Cast device") || !d->detail[0]))
            copy_str(d->detail, sizeof(d->detail), detail);
        d->cat = gh_category(d->kind, d->detail);
        if (gh_is_humid_text(d->name, d->model, d->detail))
            d->cat = GH_CAT_HUMID;
        return i;
    }
    if (g_ngh >= GH_MAX) return -1;
    GhDev *d = &g_gh[g_ngh++];
    memset(d, 0, sizeof(*d));
    d->kind = kind;
    d->level = -1;
    copy_str(d->name, sizeof(d->name), name);
    copy_str(d->model, sizeof(d->model), model ? model : "");
    copy_str(d->detail, sizeof(d->detail), detail ? detail : "");
    copy_str(d->ip, sizeof(d->ip), ip);
    d->cat = gh_category(kind, d->detail);
    if (gh_is_humid_text(d->name, d->model, d->detail))
        d->cat = GH_CAT_HUMID;
    return g_ngh - 1;
}
/* Parse one mDNS packet for Cast/Matter. Returns 1 if it carried
   one of our services; fqdn_out gets the instance FQDN so the
   caller can ask TXT/SRV when name/model are still missing. */
static void gh_svc_match(const char *name, char *instance,
                         char *service) {
    char low[256];
    snprintf(low, sizeof(low), "%s", name);
    for (char *q = low; *q; q++) *q = tolower((unsigned char)*q);
    static const char *svcs[] = {
        "_googlecast._tcp", "_matterc._udp", "_matter._tcp",
        "_hap._tcp", "_tuya._tcp", NULL
    };
    for (int i = 0; svcs[i]; i++) {
        const char *hit = strstr(low, svcs[i]);
        if (!hit) continue;
        if (!service[0]) copy_str(service, 64, svcs[i]);
        if (!instance[0] && hit > low && hit[-1] == '.') {
            int n = (int)(hit - low) - 1;
            if (n > 127) n = 127;
            memcpy(instance, name, n); instance[n] = 0;
        }
    }
}
static int gh_parse_mdns(const unsigned char *buf, int len,
                         const char *sender_ip,
                         char *fqdn_out, int fqdn_cap) {
    if (fqdn_out && fqdn_cap > 0) fqdn_out[0] = 0;
    if (len < 12) return 0;
    int qd = (buf[4] << 8) | buf[5];
    int total = ((buf[6] << 8) | buf[7]) + ((buf[8] << 8) | buf[9]) +
                ((buf[10] << 8) | buf[11]);
    int off = 12;
    static char tmp[256];
    for (int i = 0; i < qd; i++) {
        off = dns_name(buf, len, off, tmp, sizeof(tmp));
        if (off < 0 || off + 4 > len) return 0;
        off += 4;
    }
    char instance[128] = "", service[64] = "";
    char txt_fn[96] = "", txt_md[64] = "", txt_ca[16] = "";
    char txt_dn[96] = "", txt_vp[32] = "", txt_dt[32] = "";
    for (int i = 0; i < total; i++) {
        char owner[256] = "";
        off = dns_name(buf, len, off, owner, sizeof(owner));
        if (off < 0 || off + 10 > len) break;
        int type = (buf[off] << 8) | buf[off + 1];
        int rdlen = (buf[off + 8] << 8) | buf[off + 9];
        int rdata = off + 10;
        if (rdata + rdlen > len) break;
        gh_svc_match(owner, instance, service);
        if (type == 12) { /* PTR -> instance FQDN */
            char target[256] = "";
            dns_name(buf, len, rdata, target, sizeof(target));
            gh_svc_match(target, instance, service);
        } else if (type == 16) { /* TXT key=value */
            int p = rdata, end = rdata + rdlen;
            while (p < end) {
                int tl = buf[p++];
                if (p + tl > end) break;
                char kv[160];
                int n = tl < (int)sizeof(kv) - 1 ? tl
                                                 : (int)sizeof(kv) - 1;
                memcpy(kv, buf + p, n); kv[n] = 0;
                if (!strncmp(kv, "fn=", 3))
                    copy_str(txt_fn, sizeof(txt_fn), kv + 3);
                else if (!strncmp(kv, "md=", 3))
                    copy_str(txt_md, sizeof(txt_md), kv + 3);
                else if (!strncmp(kv, "ca=", 3))
                    copy_str(txt_ca, sizeof(txt_ca), kv + 3);
                else if (!strncmp(kv, "dn=", 3))
                    copy_str(txt_dn, sizeof(txt_dn), kv + 3);
                else if (!strncmp(kv, "vp=", 3))
                    copy_str(txt_vp, sizeof(txt_vp), kv + 3);
                else if (!strncmp(kv, "dt=", 3))
                    copy_str(txt_dt, sizeof(txt_dt), kv + 3);
                p += tl;
            }
        }
        off = rdata + rdlen;
    }
    if (!service[0]) return 0;
    mdns_unescape(instance); mdns_unescape(txt_fn);
    mdns_unescape(txt_md); mdns_unescape(txt_dn);
    if (fqdn_out && fqdn_cap > 0 && instance[0])
        snprintf(fqdn_out, fqdn_cap, "%s.%s.local", instance, service);
    if (strstr(service, "googlecast")) {
        const char *name = txt_fn[0] && !mdns_looks_like_uuid(txt_fn)
            ? txt_fn
            : (instance[0] && !mdns_looks_like_uuid(instance)
                   ? instance : "Cast device");
        gh_add(GH_CAST, name, txt_md,
               gh_cast_kind(name, txt_md, txt_ca), sender_ip);
        return 1;
    }
    if (strstr(service, "_hap") || strstr(service, "_tuya")) {
        /* Generic hint only: a HomeKit/Tuya advert is listed solely
           when its name/model says humidifier/dehumidifier -- the
           rest of a HomeKit home is not Google Home's business and
           neither protocol is controllable from here. */
        const char *src = strstr(service, "_hap") ? "HomeKit" : "Tuya";
        const char *name = txt_dn[0] ? txt_dn
            : txt_fn[0] ? txt_fn : instance;
        if (!gh_is_humid_text(name, txt_md, instance)) return 0;
        char detail[128];
        snprintf(detail, sizeof(detail),
                 "%s %s - view-only here", src,
                 gh_contains_ci(name, "dehum") ||
                 gh_contains_ci(txt_md, "dehum")
                     ? "dehumidifier" : "humidifier");
        gh_add(GH_HUMID, name[0] ? name : "Humidifier", txt_md,
               detail, sender_ip);
        return 1;
    }
    int commissionable = strstr(service, "matterc") != NULL;
    char detail[128];
    snprintf(detail, sizeof(detail), "%s%s%s%s%s",
             commissionable ? "Ready to pair"
                            : "On a Matter fabric",
             txt_vp[0] ? " - vendor+product " : "", txt_vp,
             txt_dt[0] ? " - device type " : "", txt_dt);
    const char *name = txt_dn[0] ? txt_dn
        : commissionable ? "Matter device (ready to pair)"
                         : "Matter device";
    gh_add(commissionable ? GH_MATTERC : GH_MATTER, name, "",
           detail, sender_ip);
    return 1;
}
static int gh_sort_rank(const GhDev *d) {
    if (d->cat == GH_CAT_HUMID) return 6;
    return d->kind == GH_CAST ? d->cat : 10 + d->kind;
}
static void gh_sort(void) {
    for (int i = 0; i < g_ngh; i++)
        for (int j = i + 1; j < g_ngh; j++) {
            int ri = gh_sort_rank(&g_gh[i]), rj = gh_sort_rank(&g_gh[j]);
            if (rj < ri || (rj == ri &&
                            strcasecmp(g_gh[j].name, g_gh[i].name) < 0)) {
                GhDev t = g_gh[i]; g_gh[i] = g_gh[j]; g_gh[j] = t;
            }
        }
}

/* ---- Midea LAN humidifiers/dehumidifiers (v01.71) ----
 * Justin's Midea humidifier is linked into Google Home through
 * SmartHome, but Google Home itself cannot be read from a Vita
 * (no Play services / Home APIs). The appliance does answer on
 * the LAN though: broadcast the standard Midea discovery probe
 * to UDP 6445 + legacy 20086 (subnet + global broadcast, like
 * msmart-ng / midea-lan / openHAB), replies come back to the
 * sending socket (openHAB binds 6440; some modules announce to
 * 7083/15000 instead, so those are listened on too, best
 * effort). Reply: 5A5A frame (V2) or 8370-wrapped 5A5A (V3),
 * payload at +40 AES-128-ECB encrypted with the well-known
 * default discovery key; plaintext is reversed IP, LE TCP
 * port (6444), 32-char serial, SSID length + SSID shaped
 * net_<type>_<suffix> where type FD = humidifier, A1 =
 * dehumidifier (AC = air conditioner, logged not listed).
 * V1 modules answer XML containing the same net_.. string.
 * Control (v01.74): V3 units need the per-device token/key
 * from the SmartHome cloud account before the encrypted TCP
 * 6444 channel opens -- see the MSmartHome sign-in section
 * below gh_cast_command. Discovery keeps device id, serial
 * and port for cloud matching + local control. */
static const unsigned char GH_MIDEA_PROBE[72] = {
    0x5A,0x5A,0x01,0x11,0x48,0x00,0x92,0x00,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0x7F,0x75,0xBD,0x6B,0x3E,0x4F,0x8B,0x76,0x2E,0x84,0x9C,0x6E,
    0x57,0x8D,0x65,0x90,0x03,0x6E,0x9D,0x43,0x42,0xA5,0x0F,0x1F,
    0x56,0x9E,0xB8,0xEC,0x91,0x8E,0x92,0xE5
};
static void gh_midea_add(int proto, int mtype, const char *suffix,
                         const char *model, const char *ip,
                         unsigned long long devid, const char *sn,
                         int port) {
    if (mtype != 0xFD && mtype != 0xA1) {
        boot_log("ghome midea type=%02x ip=%s proto=%d (not humid, skipped)",
                 mtype, ip, proto);
        return;
    }
    int dehum = mtype == 0xA1;
    char name[64], detail[128];
    snprintf(name, sizeof(name), "Midea %s%s%s",
             dehum ? "dehumidifier" : "humidifier",
             suffix && *suffix ? " " : "", suffix ? suffix : "");
    snprintf(detail, sizeof(detail),
             "Midea LAN V%d - %s (type %02X)", proto,
             dehum ? "dehumidifier" : "humidifier", mtype);
    int idx = gh_add(GH_HUMID, name, model ? model : "", detail, ip);
    if (idx >= 0) {
        GhDev *d = &g_gh[idx];
        d->proto = proto;
        d->mtype = mtype;
        if (devid) d->devid = devid;
        if (sn && *sn) gh_sanitize(d->sn, sizeof(d->sn), sn);
        d->port = (port >= 1 && port <= 65535) ? port : 6444;
        if (!d->status[0])
            copy_str(d->status, sizeof(d->status),
                     midea_linked(d)
                         ? "MSmartHome linked - local control ready"
                         : "Sign in to MSmartHome to unlock "
                           "local control");
    }
    boot_log("ghome midea %s ip=%s proto=%d model='%s' devid=%llu",
             name, ip, proto, model ? model : "", devid);
}
static void gh_parse_midea(const unsigned char *buf, int len,
                           const char *sender_ip) {
    if (len >= 6 && !memcmp(buf, "<?xml", 5)) { /* V1 module */
        static char text[1024];
        int n = len < (int)sizeof(text) - 1 ? len
                                            : (int)sizeof(text) - 1;
        memcpy(text, buf, n); text[n] = 0;
        const char *hit = strcasestr(text, "net_fd_");
        int mtype = 0xFD;
        if (!hit) { hit = strcasestr(text, "net_a1_"); mtype = 0xA1; }
        if (!hit) {
            boot_log("ghome midea v1 xml ip=%s (no fd/a1)", sender_ip);
            return;
        }
        char suffix[16] = "";
        int i = 0;
        const char *text_end = text + n;
        while (hit + 7 + i < text_end &&
               isalnum((unsigned char)hit[7 + i]) &&
               i < 12) { suffix[i] = hit[7 + i]; i++; }
        suffix[i] = 0;
        gh_midea_add(1, mtype, suffix, "", sender_ip, 0, "", 6444);
        return;
    }
    if (len < 104) return;
    int proto = 0;
    const unsigned char *d = buf;
    int dlen = len;
    if (buf[0] == 0x5A && buf[1] == 0x5A) proto = 2;
    else if (buf[0] == 0x83 && buf[1] == 0x70 && len >= 112 &&
             buf[8] == 0x5A && buf[9] == 0x5A) {
        proto = 3; d = buf + 8; dlen = len - 24; /* hdr + tail */
    } else return;
    int enc_len = dlen - 40 - 16;
    if (enc_len < 48 || enc_len % 16) return;
    static const unsigned char key[16] = {
        0x6a,0x92,0xef,0x40,0x6b,0xad,0x2f,0x03,
        0x59,0xba,0xad,0x99,0x41,0x71,0xea,0x6d
    }; /* default Midea discovery key (public, all modules) */
    static unsigned char plain[512];
    if (enc_len > (int)sizeof(plain)) return;
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = mbedtls_aes_setkey_dec(&aes, key, 128);
    for (int off = 0; rc == 0 && off < enc_len; off += 16)
        rc = mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT,
                                   d + 40 + off, plain + off);
    mbedtls_aes_free(&aes);
    if (rc != 0) return;
    int plen = enc_len;
    int pad = plain[plen - 1];
    if (pad >= 1 && pad <= 16 && pad <= plen) plen -= pad;
    if (plen < 42) return;
    int ssid_len = plain[40];
    if (ssid_len < 7 || 41 + ssid_len > plen) return;
    char ssid[64];
    int sn = ssid_len < 63 ? ssid_len : 63;
    memcpy(ssid, plain + 41, sn); ssid[sn] = 0;
    for (int i = 0; ssid[i]; i++)
        if (ssid[i] < 0x20 || ssid[i] >= 0x7F) return;
    /* net_<type>_<suffix> */
    char *u1 = strchr(ssid, '_');
    if (!u1) return;
    char *u2 = strchr(u1 + 1, '_');
    if (!u2 || u2 - u1 != 3) return;
    char tbuf[4] = { u1[1], u1[2], 0, 0 };
    int mtype = (int)strtol(tbuf, NULL, 16);
    char model[16] = "";
    memcpy(model, plain + 17, 8); model[8] = 0; /* SN model field */
    for (int i = 7; i >= 0 && (model[i] == '0' || model[i] == ' ');
         i--) model[i] = 0;
    /* v01.74: keep what local control + cloud matching need --
       device id (outer frame bytes 20..25, little-endian),
       serial (plaintext 8..39) and TCP port (plaintext 4..7 LE,
       normally 6444). All bounded + sanitized before any use. */
    unsigned long long devid = 0;
    for (int i = 5; i >= 0; i--) devid = (devid << 8) | d[20 + i];
    char snbuf[40];
    memcpy(snbuf, plain + 8, 32); snbuf[32] = 0;
    int port = (int)(plain[4] | (plain[5] << 8) |
                     (plain[6] << 16) | ((unsigned int)plain[7] << 24));
    gh_midea_add(proto, mtype, u2 + 1, model, sender_ip,
                 devid, snbuf, port);
}
/* Blocking scan with the discovery scanning screen + cancel,
   like discover(): mDNS Cast/Matter, then :8008 subnet sweep. */
static void gh_scan(void) {
    if (!g_net_ready) {
        set_status("Wi-Fi not connected");
        return;
    }
    net_refresh_ip();
    boot_log("ghome scan start ip=%s", g_local_ip);
    g_ngh = 0;
    g_gh_scroll = 0;
    scan_cancel_reset();
    int sock = udp_listen_socket(5353, 1);
    if (sock < 0) sock = udp_listen_socket(0, 1);
    /* Midea humidifier/dehumidifier discovery sockets (v01.71):
       6440 is the classic reply port; 7083/15000 catch modules
       that announce there instead of replying to the sender. */
    int midea_sock = udp_listen_socket(6440, 1);
    if (midea_sock < 0) midea_sock = udp_listen_socket(0, 1);
    int midea_alt1 = udp_listen_socket(7083, 1);
    int midea_alt2 = udp_listen_socket(15000, 1);
    char gh_bcast[48]; subnet_broadcast(gh_bcast, sizeof(gh_bcast));
    int cancelled = 0;
    if (sock >= 0) {
        join_multicast(sock, "224.0.0.251");
        static const char *svcs[] = {
            "_googlecast._tcp.local", "_matter._tcp.local",
            "_matterc._udp.local", "_hap._tcp.local",
            "_tuya._tcp.local", NULL
        };
        static char asked[24][192];
        int nasked = 0;
        long long start = now_ms(), deadline = start + 4500;
        int sends = 0;
        long long next_send = start;
        while (now_ms() < deadline && !cancelled) {
            long long now = now_ms();
            if (sends < 2 && now >= next_send) {
                for (int i = 0; svcs[i]; i++) {
                    unsigned char q[192];
                    int qn = mdns_query(svcs[i], q, sizeof(q));
                    if (qn)
                        disc_send(sock, "224.0.0.251", 5353, q, qn,
                                  "ghome-mdns");
                }
                if (midea_sock >= 0) {
                    static const int mports[2] = { 6445, 20086 };
                    for (int i = 0; i < 2; i++) {
                        disc_send(midea_sock, gh_bcast, mports[i],
                                  GH_MIDEA_PROBE,
                                  sizeof(GH_MIDEA_PROBE),
                                  "ghome-midea-subnet");
                        if (strcmp(gh_bcast, "255.255.255.255"))
                            disc_send(midea_sock, "255.255.255.255",
                                      mports[i], GH_MIDEA_PROBE,
                                      sizeof(GH_MIDEA_PROBE),
                                      "ghome-midea-bcast");
                    }
                }
                sends++;
                next_send = now + 1750;
            }
            theme_anim_pump();
            g_nfound = g_ngh < 4 ? g_ngh : 4;
            for (int i = 0; i < g_nfound; i++) {
                copy_str(g_found[i].name, sizeof(g_found[i].name),
                         g_gh[i].name);
                copy_str(g_found[i].ip, sizeof(g_found[i].ip),
                         g_gh[i].ip);
            }
            draw_scanning("Searching Google Home...",
                          (float)(now - start) /
                              (float)(deadline - start) * 0.7f,
                          g_ngh);
            if (scan_cancel_poll()) { cancelled = 1; break; }
            sceKernelDelayThread(40 * 1000);
            /* v01.72: bounded drain. An unbounded recv loop on the
               shared mDNS port lets a chatty LAN (or our own
               queries echoed back) starve the UI/cancel/deadline
               forever -- a hard freeze on hardware. Leftover
               packets wait for the next 40ms frame. */
            for (int pkts = 0; pkts < 32; pkts++) {
                static unsigned char buf[4096];
                SceNetSockaddrIn from;
                unsigned int fromlen = sizeof(from);
                memset(&from, 0, sizeof(from));
                int r = sceNetRecvfrom(sock, buf, sizeof(buf),
                                       SCE_NET_MSG_DONTWAIT,
                                       (SceNetSockaddr *)&from,
                                       &fromlen);
                if (r <= 0) break;
                unsigned int ipn = from.sin_addr.s_addr;
                char sender[48];
                snprintf(sender, sizeof(sender), "%u.%u.%u.%u",
                         ipn & 0xFF, (ipn >> 8) & 0xFF,
                         (ipn >> 16) & 0xFF, (ipn >> 24) & 0xFF);
                char fqdn[192];
                if (!gh_parse_mdns(buf, r, sender, fqdn,
                                   sizeof(fqdn)))
                    continue;
                if (fqdn[0] && nasked < 24) {
                    int seen = 0;
                    for (int i = 0; i < nasked; i++)
                        if (!strcmp(asked[i], fqdn)) seen = 1;
                    if (!seen) {
                        copy_str(asked[nasked++], 192, fqdn);
                        for (int qi = 0; qi < 2; qi++) {
                            unsigned char q[256];
                            int qn = mdns_query_type(fqdn, q,
                                                     sizeof(q),
                                                     qi ? 33 : 16);
                            if (qn)
                                disc_send(sock, "224.0.0.251", 5353,
                                          q, qn, "ghome-txt");
                        }
                    }
                }
            }
            /* Midea replies (any of the three sockets). */
            {
                int msocks[3] = { midea_sock, midea_alt1,
                                  midea_alt2 };
                for (int mi = 0; mi < 3; mi++) {
                    if (msocks[mi] < 0) continue;
                    for (int pkts = 0; pkts < 16; pkts++) {
                        static unsigned char buf[1024];
                        SceNetSockaddrIn from;
                        unsigned int fromlen = sizeof(from);
                        memset(&from, 0, sizeof(from));
                        int r = sceNetRecvfrom(
                            msocks[mi], buf, sizeof(buf),
                            SCE_NET_MSG_DONTWAIT,
                            (SceNetSockaddr *)&from, &fromlen);
                        if (r <= 0) break;
                        unsigned int ipn = from.sin_addr.s_addr;
                        char sender[48];
                        snprintf(sender, sizeof(sender),
                                 "%u.%u.%u.%u", ipn & 0xFF,
                                 (ipn >> 8) & 0xFF,
                                 (ipn >> 16) & 0xFF,
                                 (ipn >> 24) & 0xFF);
                        if (!strcmp(sender, g_local_ip)) continue;
                        gh_parse_midea(buf, r, sender);
                    }
                }
            }
        }
        sceNetSocketClose(sock);
    }
    boot_log("ghome mdns/midea done found=%d cancelled=%d",
             g_ngh, cancelled);
    if (midea_sock >= 0) sceNetSocketClose(midea_sock);
    if (midea_alt1 >= 0) sceNetSocketClose(midea_alt1);
    if (midea_alt2 >= 0) sceNetSocketClose(midea_alt2);
    /* Subnet :8008 eureka sweep: Cast devices hidden by AP
       multicast filtering. Batches of nonblocking connects,
       epoll completion + getpeername required (v01.44 lesson). */
    if (!cancelled && g_local_ip[0]) {
        char prefix[48];
        copy_str(prefix, sizeof(prefix), g_local_ip);
        char *dot = strrchr(prefix, '.');
        if (dot) {
            *dot = 0;
            for (int base = 1; base <= 254 && !cancelled;
                 base += 16) {
                int socks[16], completed[16] = {0}, ns = 0;
                static char ips[16][48];
                int eid = sceNetEpollCreate("cc-ghome", 0);
                for (int i = 0; i < 16 && base + i <= 254; i++) {
                    snprintf(ips[ns], sizeof(ips[ns]), "%s.%d",
                             prefix, base + i);
                    if (!strcmp(ips[ns], g_local_ip)) continue;
                    int s = sceNetSocket("cc-ghome", SCE_NET_AF_INET,
                                         SCE_NET_SOCK_STREAM,
                                         SCE_NET_IPPROTO_TCP);
                    if (s < 0) continue;
                    int one = 1;
                    sceNetSetsockopt(s, SCE_NET_SOL_SOCKET,
                                     SCE_NET_SO_NBIO, &one,
                                     sizeof(one));
                    SceNetSockaddrIn a;
                    fill_addr(&a, ips[ns], 8008);
                    sceNetConnect(s, (SceNetSockaddr *)&a,
                                  sizeof(a));
                    if (eid >= 0) {
                        SceNetEpollEvent ev;
                        memset(&ev, 0, sizeof(ev));
                        ev.events = SCE_NET_EPOLLOUT |
                                    SCE_NET_EPOLLERR |
                                    SCE_NET_EPOLLHUP;
                        ev.data.fd = s;
                        sceNetEpollControl(eid, SCE_NET_EPOLL_CTL_ADD,
                                           s, &ev);
                    }
                    socks[ns++] = s;
                }
                long long dl = now_ms() + 250;
                while (now_ms() < dl) {
                    if (scan_cancel_poll()) { cancelled = 1; break; }
                    theme_anim_pump();
                    draw_scanning(
                        "Checking Cast ports...",
                        0.7f + 0.3f * (base - 1) / 254.0f, g_ngh);
                    if (eid >= 0) {
                        SceNetEpollEvent evs[16];
                        int nev = sceNetEpollWait(eid, evs, 16, 50);
                        for (int e = 0; e < nev; e++)
                            for (int i = 0; i < ns; i++)
                                if (evs[e].data.fd == socks[i] &&
                                    (evs[e].events &
                                     (SCE_NET_EPOLLOUT |
                                      SCE_NET_EPOLLERR |
                                      SCE_NET_EPOLLHUP)))
                                    completed[i] = 1;
                    } else sceKernelDelayThread(20 * 1000);
                }
                for (int i = 0; i < ns; i++) {
                    int err = 1;
                    unsigned int elen = sizeof(err);
                    sceNetGetsockopt(socks[i], SCE_NET_SOL_SOCKET,
                                     SCE_NET_SO_ERROR, &err, &elen);
                    SceNetSockaddrIn peer;
                    unsigned int plen = sizeof(peer);
                    int has_peer = sceNetGetpeername(
                        socks[i], (SceNetSockaddr *)&peer, &plen) >= 0;
                    sceNetSocketClose(socks[i]);
                    if (cancelled || err != 0 || !completed[i] ||
                        !has_peer)
                        continue;
                    static char body[4096];
                    int n = http_probe_nb(
                        ips[i], 8008,
                        "/setup/eureka_info?options=detail",
                        body, sizeof(body), 700);
                    if (n <= 0) continue;
                    char name[64] = "", model[64] = "";
                    json_str(body, "name", name, sizeof(name));
                    json_str(body, "model_name", model, sizeof(model));
                    if (!model[0])
                        json_str(body, "modelName", model,
                                 sizeof(model));
                    if (!name[0] && !model[0]) continue;
                    if (!name[0])
                        copy_str(name, sizeof(name), model);
                    gh_add(GH_CAST, name, model,
                           gh_cast_kind(name, model, ""), ips[i]);
                }
                if (eid >= 0) sceNetEpollDestroy(eid);
            }
        }
    }
    gh_sort();
    boot_log("ghome scan done found=%d cancelled=%d", g_ngh,
             cancelled);
    if (cancelled)
        snprintf(g_gh_note, sizeof(g_gh_note),
                 "Scan cancelled - %d device(s) found.", g_ngh);
    else if (g_ngh) {
        int nhum = 0;
        for (int i = 0; i < g_ngh; i++)
            if (g_gh[i].cat == GH_CAT_HUMID) nhum++;
        if (nhum)
            snprintf(g_gh_note, sizeof(g_gh_note),
                     "Found %d device(s), %d humidifier/dehumidifier(s).",
                     g_ngh, nhum);
        else
            snprintf(g_gh_note, sizeof(g_gh_note),
                     "Found %d device(s) on this Wi-Fi.", g_ngh);
    }
    else
        snprintf(g_gh_note, sizeof(g_gh_note),
                 "None answered - same Wi-Fi?");
    set_status("%s", g_gh_note);
}

/* ---- CastV2 wire format (Android GoogleHomeProtocol port) ---- */
#define GH_NS_CONNECTION "urn:x-cast:com.google.cast.tp.connection"
#define GH_NS_RECEIVER   "urn:x-cast:com.google.cast.receiver"
#define GH_NS_MEDIA      "urn:x-cast:com.google.cast.media"
static int gh_varint(unsigned char *out, unsigned long long v) {
    int o = 0;
    for (;;) {
        int b = (int)(v & 0x7F);
        v >>= 7;
        if (!v) { out[o++] = (unsigned char)b; return o; }
        out[o++] = (unsigned char)(b | 0x80);
    }
}
static int gh_field_str(unsigned char *out, int num, const char *s) {
    int o = gh_varint(out, (unsigned long long)((num << 3) | 2));
    int n = (int)strlen(s ? s : "");
    o += gh_varint(out + o, (unsigned long long)n);
    memcpy(out + o, s ? s : "", n);
    return o + n;
}
/* One framed CastMessage: 4-byte BE length + protobuf body
   (1 version=0, 2 source, 3 dest, 4 namespace, 5 type=0,
   6 payload_utf8). Same channel the Cast SDK uses. */
static int gh_cast_frame(unsigned char *out, int cap,
                         const char *dest, const char *ns,
                         const char *payload) {
    unsigned char body[1024];
    int o = 0;
    o += gh_varint(body + o, (1 << 3) | 0);
    o += gh_varint(body + o, 0);
    o += gh_field_str(body + o, 2, "sender-couchcommander");
    o += gh_field_str(body + o, 3, dest);
    o += gh_field_str(body + o, 4, ns);
    o += gh_varint(body + o, (5 << 3) | 0);
    o += gh_varint(body + o, 0);
    o += gh_field_str(body + o, 6, payload);
    if (o + 4 > cap) return -1;
    out[0] = (unsigned char)(o >> 24);
    out[1] = (unsigned char)(o >> 16);
    out[2] = (unsigned char)(o >> 8);
    out[3] = (unsigned char)o;
    memcpy(out + 4, body, o);
    return o + 4;
}
static int gh_read_varint(const unsigned char *d, int len, int *off,
                          unsigned long long *out) {
    unsigned long long v = 0;
    int shift = 0;
    while (*off < len && shift < 64) {
        unsigned char b = d[(*off)++];
        v |= (unsigned long long)(b & 0x7F) << shift;
        if (!(b & 0x80)) { *out = v; return 1; }
        shift += 7;
    }
    return 0;
}
static int gh_parse_cast(const unsigned char *d, int len,
                         char *ns, int ns_cap,
                         char *payload, int payload_cap) {
    ns[0] = 0; payload[0] = 0;
    int off = 0;
    while (off < len) {
        unsigned long long tag;
        if (!gh_read_varint(d, len, &off, &tag)) break;
        int field = (int)(tag >> 3), wire = (int)(tag & 7);
        if (wire == 0) {
            unsigned long long v;
            if (!gh_read_varint(d, len, &off, &v)) break;
        } else if (wire == 2) {
            unsigned long long ln;
            if (!gh_read_varint(d, len, &off, &ln)) break;
            int n = (int)ln;
            if (n < 0 || off + n > len) break;
            if (field == 4) {
                int c = n < ns_cap - 1 ? n : ns_cap - 1;
                memcpy(ns, d + off, c); ns[c] = 0;
            } else if (field == 6) {
                int c = n < payload_cap - 1 ? n : payload_cap - 1;
                memcpy(payload, d + off, c); payload[c] = 0;
            }
            off += n;
        } else break;
    }
    return ns[0] || payload[0];
}
/* Parse a JSON number as milliunits (0.35 -> 350) by hand:
   strtod would pull float parsing into segment 0 (v01.23 lesson). */
static int gh_json_milli(const char *json, const char *key, int dflt) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = json ? strstr(json, pat) : NULL;
    if (!p) return dflt;
    p = strchr(p + strlen(pat), ':');
    if (!p) return dflt;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    if (!isdigit((unsigned char)*p)) return dflt;
    long v = 0;
    while (isdigit((unsigned char)*p)) v = v * 10 + (*p++ - '0');
    v *= 1000;
    if (*p == '.') {
        p++;
        int scale = 100;
        while (isdigit((unsigned char)*p) && scale >= 1) {
            v += (*p++ - '0') * scale;
            scale /= 10;
        }
    }
    if (*p == 'e' || *p == 'E') { /* tiny exponents only */
        int e = atoi(p + 1);
        while (e > 0) { v *= 10; e--; }
        while (e < 0) { v /= 10; e++; }
    }
    return (int)(neg ? -v : v);
}
static int gh_json_bool(const char *json, const char *key, int dflt) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = json ? strstr(json, pat) : NULL;
    if (!p) return dflt;
    p = strchr(p + strlen(pat), ':');
    if (!p) return dflt;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (!strncmp(p, "true", 4)) return 1;
    if (!strncmp(p, "false", 5)) return 0;
    return dflt;
}
/* Human one-liner from a RECEIVER_STATUS payload. */
static void gh_receiver_line(const char *json, char *out, int cap) {
    if (!json || !*json) { copy_str(out, cap, "No status reply"); return; }
    char app_raw[96] = "", st_raw[128] = "";
    char app[96], st[128];
    json_str(json, "displayName", app_raw, sizeof(app_raw));
    json_str(json, "statusText", st_raw, sizeof(st_raw));
    gh_sanitize(app, sizeof(app), app_raw);
    gh_sanitize(st, sizeof(st), st_raw);
    int level = gh_json_milli(json, "level", -1);
    int muted = gh_json_bool(json, "muted", 0);
    int n;
    if (app[0] && strcasecmp(app, "Backdrop"))
        n = snprintf(out, cap, "%s%s%s", app,
                     st[0] && strcasecmp(st, app) ? " - " : "",
                     st[0] && strcasecmp(st, app) ? st : "");
    else
        n = snprintf(out, cap, "Idle (nothing casting)");
    if (level >= 0 && n > 0 && n < cap)
        snprintf(out + n, cap - n, " - volume %d%%%s",
                 (level + 5) / 10, muted ? " - muted" : "");
    else if (muted && n > 0 && n < cap)
        snprintf(out + n, cap - n, " - muted");
}
typedef struct {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ctr_drbg_context drbg;
    int sock;
} GhTls;
static int gh_tls_write(GhTls *t, const unsigned char *buf, int len) {
    int sent = 0;
    long long deadline = now_ms() + 5000;
    while (sent < len) {
        int r = mbedtls_ssl_write(&t->ssl, buf + sent, len - sent);
        if (r == MBEDTLS_ERR_SSL_WANT_READ ||
            r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (now_ms() > deadline) return -1;
            sceKernelDelayThread(10 * 1000);
            continue;
        }
        if (r <= 0) return -1;
        sent += r;
    }
    return 0;
}
static int gh_tls_read_exact(GhTls *t, unsigned char *buf, int len,
                             long long deadline) {
    int got = 0;
    while (got < len) {
        int r = mbedtls_ssl_read(&t->ssl, buf + got, len - got);
        if (r == MBEDTLS_ERR_SSL_WANT_READ ||
            r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (now_ms() > deadline) return -1;
            sceKernelDelayThread(10 * 1000);
            continue;
        }
        if (r <= 0) return -1;
        got += r;
    }
    return 0;
}
static int gh_send_msg(GhTls *t, const char *dest, const char *ns,
                       const char *payload) {
    unsigned char frame[1200];
    int n = gh_cast_frame(frame, sizeof(frame), dest, ns, payload);
    if (n < 0) return -1;
    return gh_tls_write(t, frame, n);
}
/* Read framed messages until namespace+type match. Payload into
   out; returns 1 on match, 0 on timeout/close. */
static int gh_read_payload(GhTls *t, const char *want_ns,
                           const char *want_type,
                           char *out, int cap) {
    long long deadline = now_ms() + 5000;
    char type_pat[64];
    snprintf(type_pat, sizeof(type_pat), "\"%s\"", want_type);
    while (now_ms() < deadline) {
        unsigned char head[4];
        if (gh_tls_read_exact(t, head, 4, deadline) < 0) return 0;
        int len = (head[0] << 24) | (head[1] << 16) |
                  (head[2] << 8) | head[3];
        if (len <= 0 || len > 262144) return 0;
        static unsigned char body[65536];
        if (len > (int)sizeof(body)) {
            /* Oversized frame: drain and keep listening. */
            int left = len;
            unsigned char sink[4096];
            while (left > 0) {
                int chunk = left < (int)sizeof(sink)
                                ? left : (int)sizeof(sink);
                if (gh_tls_read_exact(t, sink, chunk, deadline) < 0)
                    return 0;
                left -= chunk;
            }
            continue;
        }
        if (gh_tls_read_exact(t, body, len, deadline) < 0) return 0;
        char ns[128]; static char payload[8192];
        if (!gh_parse_cast(body, len, ns, sizeof(ns), payload,
                           sizeof(payload)))
            continue;
        if (!strcmp(ns, want_ns) && strstr(payload, type_pat)) {
            copy_str(out, cap, payload);
            return 1;
        }
    }
    return 0;
}
static void gh_get_status(GhTls *t, const char *dest, int req) {
    char payload[96];
    snprintf(payload, sizeof(payload),
             "{\"type\":\"GET_STATUS\",\"requestId\":%d}", req);
    gh_send_msg(t, dest, dest[0] == 'r' && !strcmp(dest, "receiver-0")
                            ? GH_NS_RECEIVER : GH_NS_MEDIA, payload);
}
enum GhAction { GH_ACT_STATUS, GH_ACT_VOLUP, GH_ACT_VOLDOWN,
                GH_ACT_MUTE, GH_ACT_STOP, GH_ACT_PLAYPAUSE };
/* One CastV2 session, Android castSession() port. TLS authmode
   NONE: receivers present self-signed certs and this is a
   LAN-only control channel (same as pychromecast). Result line
   lands in the device row + status toast. */
static void gh_cast_command(int idx, int action) {
    if (idx < 0 || idx >= g_ngh) return;
    GhDev *d = &g_gh[idx];
    if (d->kind != GH_CAST) {
        set_status(d->kind == GH_HUMID
                       ? "Use the humidifier card buttons below"
                       : "Matter view-only - use Google Home");
        return;
    }
    set_status("Asking %s...", d->name);
    draw_screen(); /* loading frame before blocking TLS */
    char result[192];
    snprintf(result, sizeof(result),
             "No reply from %s - same Wi-Fi?", d->ip);
    GhTls t;
    memset(&t, 0, sizeof(t));
    t.sock = tcp_connect(d->ip, 8009, 4000);
    if (t.sock < 0) {
        copy_str(d->status, sizeof(d->status), result);
        set_status("%s", result);
        boot_log("ghome cast %s connect failed stage=%d err=0x%08x",
                 d->ip, g_net_last_stage, g_net_last_err);
        return;
    }
    mbedtls_ssl_init(&t.ssl);
    mbedtls_ssl_config_init(&t.conf);
    mbedtls_ctr_drbg_init(&t.drbg);
    int rc = mbedtls_ctr_drbg_seed(&t.drbg, cc_entropy, NULL,
                                   (const unsigned char *)"cc-ghome",
                                   8);
    if (rc == 0)
        rc = mbedtls_ssl_config_defaults(&t.conf,
                                         MBEDTLS_SSL_IS_CLIENT,
                                         MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc == 0) {
        mbedtls_ssl_conf_authmode(&t.conf, MBEDTLS_SSL_VERIFY_NONE);
        mbedtls_ssl_conf_min_tls_version(&t.conf,
                                         MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_max_tls_version(&t.conf,
                                         MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_rng(&t.conf, mbedtls_ctr_drbg_random,
                             &t.drbg);
        mbedtls_ssl_conf_read_timeout(&t.conf, 4000);
        rc = mbedtls_ssl_setup(&t.ssl, &t.conf);
    }
    if (rc == 0) {
        mbedtls_ssl_set_bio(&t.ssl, &t.sock, cc_bio_send,
                            cc_bio_recv, NULL);
        long long deadline = now_ms() + 6000;
        while ((rc = mbedtls_ssl_handshake(&t.ssl)) != 0) {
            if ((rc == MBEDTLS_ERR_SSL_WANT_READ ||
                 rc == MBEDTLS_ERR_SSL_WANT_WRITE) &&
                now_ms() < deadline) {
                sceKernelDelayThread(10 * 1000);
                continue;
            }
            break;
        }
    }
    if (rc != 0) {
        boot_log("ghome cast %s tls rc=-0x%04x", d->ip, -rc);
        snprintf(result, sizeof(result),
                 "TLS to %s failed - Cast port not answering?", d->ip);
        goto done;
    }
    {
        char payload[256]; static char status_json[8192];
        int req = 1;
        gh_send_msg(&t, "receiver-0", GH_NS_CONNECTION,
                    "{\"type\":\"CONNECT\"}");
        gh_get_status(&t, "receiver-0", req++);
        if (!gh_read_payload(&t, GH_NS_RECEIVER, "RECEIVER_STATUS",
                             status_json, sizeof(status_json))) {
            copy_str(result, sizeof(result),
                     "Connected, but no status reply");
            goto done;
        }
        int level = gh_json_milli(status_json, "level", -1);
        int muted = gh_json_bool(status_json, "muted", 0);
        char session_id[128] = "", transport_id[128] = "";
        json_str(status_json, "sessionId", session_id,
                 sizeof(session_id));
        json_str(status_json, "transportId", transport_id,
                 sizeof(transport_id));
        d->level = level;
        d->muted = muted;
        if (action == GH_ACT_STATUS) {
            gh_receiver_line(status_json, result, sizeof(result));
            goto done;
        }
        if (action == GH_ACT_PLAYPAUSE) {
            if (!transport_id[0]) {
                gh_receiver_line(status_json, result, sizeof(result));
                strncat(result, " - nothing playing",
                        sizeof(result) - strlen(result) - 1);
                goto done;
            }
            gh_send_msg(&t, transport_id, GH_NS_CONNECTION,
                        "{\"type\":\"CONNECT\"}");
            gh_get_status(&t, transport_id, req++);
            static char media[8192];
            if (!gh_read_payload(&t, GH_NS_MEDIA, "MEDIA_STATUS",
                                 media, sizeof(media))) {
                copy_str(result, sizeof(result),
                         "Playing app did not report media status");
                goto done;
            }
            long media_session =
                gh_json_milli(media, "mediaSessionId", -1000) / 1000;
            char player_state[32] = "";
            json_str(media, "playerState", player_state,
                     sizeof(player_state));
            if (media_session < 0) {
                copy_str(result, sizeof(result),
                         "No media session to play/pause");
                goto done;
            }
            const char *cmd = !strcmp(player_state, "PLAYING")
                                  ? "PAUSE" : "PLAY";
            snprintf(payload, sizeof(payload),
                     "{\"type\":\"%s\",\"mediaSessionId\":%ld,"
                     "\"requestId\":%d}",
                     cmd, media_session, req++);
            gh_send_msg(&t, transport_id, GH_NS_MEDIA, payload);
            static char after[8192];
            const char *now_state = cmd;
            char after_state[32] = "";
            if (gh_read_payload(&t, GH_NS_MEDIA, "MEDIA_STATUS",
                                after, sizeof(after)) &&
                json_str(after, "playerState", after_state,
                         sizeof(after_state)))
                now_state = after_state;
            snprintf(result, sizeof(result), "%s - %s",
                     !strcmp(cmd, "PAUSE") ? "Paused" : "Playing",
                     now_state);
            goto done;
        }
        if (action == GH_ACT_STOP && !session_id[0]) {
            gh_receiver_line(status_json, result, sizeof(result));
            strncat(result, " - nothing to stop",
                    sizeof(result) - strlen(result) - 1);
            goto done;
        }
        if (action == GH_ACT_VOLUP || action == GH_ACT_VOLDOWN) {
            int next = (level < 0 ? 500 : level) +
                       (action == GH_ACT_VOLUP ? 50 : -50);
            if (next < 0) next = 0;
            if (next > 1000) next = 1000;
            snprintf(payload, sizeof(payload),
                     "{\"type\":\"SET_VOLUME\",\"volume\":"
                     "{\"level\":%d.%03d},\"requestId\":%d}",
                     next / 1000, next % 1000, req++);
        } else if (action == GH_ACT_MUTE) {
            snprintf(payload, sizeof(payload),
                     "{\"type\":\"SET_VOLUME\",\"volume\":"
                     "{\"muted\":%s},\"requestId\":%d}",
                     muted ? "false" : "true", req++);
        } else { /* STOP */
            snprintf(payload, sizeof(payload),
                     "{\"type\":\"STOP\",\"sessionId\":\"%s\","
                     "\"requestId\":%d}",
                     session_id, req++);
        }
        gh_send_msg(&t, "receiver-0", GH_NS_RECEIVER, payload);
        gh_get_status(&t, "receiver-0", req);
        static char after[8192];
        if (gh_read_payload(&t, GH_NS_RECEIVER, "RECEIVER_STATUS",
                            after, sizeof(after))) {
            gh_receiver_line(after, result, sizeof(result));
            d->level = gh_json_milli(after, "level", d->level);
            d->muted = gh_json_bool(after, "muted", d->muted);
        } else {
            gh_receiver_line(status_json, result, sizeof(result));
        }
    }
done:
    mbedtls_ssl_close_notify(&t.ssl);
    mbedtls_ssl_free(&t.ssl);
    mbedtls_ssl_config_free(&t.conf);
    mbedtls_ctr_drbg_free(&t.drbg);
    sceNetSocketClose(t.sock);
    copy_str(d->status, sizeof(d->status), result);
    set_status("%s", result);
    boot_log("ghome cast %s action=%d -> %s", d->ip, action, result);
}


/* ---- Midea MSmartHome sign-in + local control (v01.74,
 * 40002 session recovery v01.75) ----
 * Justin Dec 24, 2026: the humidifier is in Google Home, so use
 * "whatever API token whatever app would need to use the sign in
 * to it to be able to utilize local LAN connection". That app is
 * MSmartHome/SmartHome: sign in here with the account that OWNS
 * the appliance in the SmartHome app (a Google Home link alone
 * is not enough -- cloud error 3201), fetch the per-device
 * token/key once, then control stays on the LAN (encrypted TCP
 * 6444 for V3 modules, plain PacketBuilder for V2). Protocol
 * follows midea-lan/midea-local (SmartHome cloud + local wire
 * format). Password is used once for the login hashes and never
 * stored or logged; token/key/email persist in config.txt and
 * are never logged (lengths only). Every state shown comes from
 * the appliance's own reply -- nothing is assumed. All buffers
 * static/bounded, network only on a button press, cloud/LAN
 * strings sanitized before PGF (v01.72 lesson). */
#define MIDEA_APP_ID "1010"
#define MIDEA_APP_KEY "ac21b9f9cbfe4ca5a88562ef25e2b768"
#define MIDEA_IOT_KEY "meicloud"
#define MIDEA_HMAC_KEY "PROD_VnoClJI9aikS8dyy"
#define MIDEA_CLOUD_BASE \
    "https://mp-prod.appsmb.com/mas/v5/app/proxy?alias="
static char g_midea_base[256] = MIDEA_CLOUD_BASE;
static char g_midea_err[192] = "";
static int g_midea_last_code = 0; /* last cloud code (40002 check) */
static char g_midea_fail_stage[24] = ""; /* stage of a 40002 */
static struct {
    char uid[64], access[256];
    char aes_key[32], aes_iv[32]; /* SN decrypt, ascii */
} g_msess;
static char g_midea_resp[49152];
static char g_midea_json[4096];

static void midea_hex_encode(const unsigned char *in, int len,
                             char *out) {
    static const char *h = "0123456789abcdef";
    for (int i = 0; i < len; i++) {
        out[i * 2] = h[in[i] >> 4];
        out[i * 2 + 1] = h[in[i] & 15];
    }
    out[len * 2] = 0;
}
static int midea_hex_val(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int midea_hex_decode(const char *in, unsigned char *out,
                            int cap) {
    int n = in ? (int)strlen(in) : 0;
    if (!n || (n & 1) || n / 2 > cap) return -1;
    for (int i = 0; i < n / 2; i++) {
        int hi = midea_hex_val((unsigned char)in[i * 2]);
        int lo = midea_hex_val((unsigned char)in[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return n / 2;
}
static void midea_md_hex(int md_type, const char *in, char *out) {
    unsigned char dig[32];
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(md_type);
    int dlen = md ? mbedtls_md_get_size(md) : 0;
    if (!md || mbedtls_md(md, (const unsigned char *)in,
                          strlen(in), dig) != 0) {
        out[0] = 0;
        return;
    }
    midea_hex_encode(dig, dlen, out);
}
static void midea_sha256(const unsigned char *in, int len,
                         unsigned char out[32]) {
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md) mbedtls_md(md, in, len, out);
    else memset(out, 0, 32);
}
/* AES ECB (len multiple of 16) / CBC with zero-or-given IV. */
static int midea_aes(const unsigned char *key, int key_bits,
                     const unsigned char *iv, int cbc, int enc,
                     const unsigned char *in, unsigned char *out,
                     int len) {
    if (len <= 0 || (len & 15)) return -1;
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = enc ? mbedtls_aes_setkey_enc(&aes, key, key_bits)
                 : mbedtls_aes_setkey_dec(&aes, key, key_bits);
    if (rc == 0 && cbc) {
        unsigned char ivc[16];
        if (iv) memcpy(ivc, iv, 16); else memset(ivc, 0, 16);
        rc = mbedtls_aes_crypt_cbc(&aes,
            enc ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
            len, ivc, in, out);
    } else {
        for (int off = 0; rc == 0 && off < len; off += 16)
            rc = mbedtls_aes_crypt_ecb(&aes,
                enc ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                in + off, out + off);
    }
    mbedtls_aes_free(&aes);
    return rc;
}
static const unsigned char MIDEA_DISC_KEY[16] = {
    0x6a,0x92,0xef,0x40,0x6b,0xad,0x2f,0x03,
    0x59,0xba,0xad,0x99,0x41,0x71,0xea,0x6d
};
/* AES-CBC decrypt a hex string with ascii key/iv (16 chars each),
   PKCS7-unpad, NUL-terminate. Returns length or -1. */
static int midea_aes_cbc_dec_hex(const char *hex, const char *key,
                                 const char *iv, char *out, int cap) {
    static unsigned char enc[512], dec[512];
    if (!key[0] || !iv[0]) return -1;
    int n = midea_hex_decode(hex, enc, sizeof(enc));
    if (n <= 0 || (n & 15)) return -1;
    if (midea_aes((const unsigned char *)key, 128,
                  (const unsigned char *)iv, 1, 0,
                  enc, dec, n) != 0)
        return -1;
    int pad = dec[n - 1];
    if (pad < 1 || pad > 16 || pad > n) return -1;
    n -= pad;
    if (n >= cap) n = cap - 1;
    memcpy(out, dec, n);
    out[n] = 0;
    return n;
}
/* JSON scalar (string or number) for key; 1 if found. */
static int midea_json_scalar(const char *json, const char *key,
                             char *out, int cap) {
    if (json_str(json, key, out, cap)) return 1;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p = strchr(p + strlen(pat), ':');
    if (!p) return 0;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    int i = 0;
    while (*p && (isdigit((unsigned char)*p) || *p == '-') &&
           i < cap - 1)
        out[i++] = *p++;
    out[i] = 0;
    return i > 0;
}
static int midea_resp_code(const char *resp, char *msg, int cap) {
    char code_s[32] = "";
    if (msg && cap > 0) {
        msg[0] = 0;
        if (json_str(resp, "msg", msg, cap)) {
            char clean[128];
            gh_sanitize(clean, sizeof(clean), msg);
            copy_str(msg, cap, clean);
        }
    }
    if (!midea_json_scalar(resp, "code", code_s, sizeof(code_s))) {
        g_midea_last_code = -999;
        return -999;
    }
    g_midea_last_code = atoi(code_s);
    return g_midea_last_code;
}
/* 40002 "user token not exist" after a good login means the
   single SmartHome session was replaced (phone app re-login),
   NOT bad credentials. Say that, with the stage that hit it.
   The cloud msg is deliberately not echoed. */
static void midea_40002_err(const char *stage) {
    copy_str(g_midea_fail_stage, sizeof(g_midea_fail_stage), stage);
    snprintf(g_midea_err, sizeof(g_midea_err),
             "MSmartHome session replaced at %s (40002) - one "
             "sign-in at a time: leave SmartHome app closed/"
             "alone, then retry", stage);
}
static void midea_stamp(char *out, int cap) {
    time_t t = time(NULL);
    struct tm tmv;
    struct tm *g = gmtime_r(&t, &tmv);
    if (g)
        snprintf(out, cap, "%04d%02d%02d%02d%02d%02d",
                 g->tm_year + 1900, g->tm_mon + 1, g->tm_mday,
                 g->tm_hour, g->tm_min, g->tm_sec);
    else copy_str(out, cap, "20260101000000");
}
/* General cloud JSON. uid NULL omits the field (login iotData),
   uid "" emits null (pre-login), else the session uid string.
   client_type is raw JSON ("\"1\"" or "8"). extra is raw
   ,"key":value... appended before the closing brace. */
static void midea_general(char *out, int cap, const char *account,
                          const char *uid, const char *client_type,
                          const char *extra, char *stamp_out) {
    char stamp[20], hello[192], devid_full[65], reqid[33];
    unsigned char rnd[16];
    midea_stamp(stamp, sizeof(stamp));
    if (stamp_out) copy_str(stamp_out, 20, stamp);
    snprintf(hello, sizeof(hello), "Hello, %s!", account);
    midea_md_hex(MBEDTLS_MD_SHA256, hello, devid_full);
    devid_full[16] = 0;
    if (sceKernelGetRandomNumber(rnd, sizeof(rnd)) < 0)
        for (int i = 0; i < 16; i++)
            rnd[i] = (unsigned char)(rand() ^ (now_ms() >> (i % 5)));
    midea_hex_encode(rnd, 16, reqid);
    char uid_part[96] = "";
    if (uid && !uid[0]) copy_str(uid_part, sizeof(uid_part),
                                 "\"uid\":null,");
    else if (uid) {
        char esc[80];
        json_esc(uid, esc, sizeof(esc));
        snprintf(uid_part, sizeof(uid_part), "\"uid\":\"%s\",", esc);
    }
    snprintf(out, cap,
        "{\"src\":\"" MIDEA_APP_ID "\",\"format\":\"2\","
        "\"stamp\":\"%s\",\"platformId\":\"1\",\"deviceId\":\"%s\","
        "\"reqId\":\"%s\",%s\"clientType\":%s,"
        "\"appId\":\"" MIDEA_APP_ID "\",\"language\":\"en_US\"%s}",
        stamp, devid_full, reqid, uid_part, client_type,
        extra ? extra : "");
}
/* Signed SmartHome cloud POST over the sceHttp stack (the
   Govee-proven path). Body lands in g_midea_resp. Returns bytes
   or -1; *http_out gets the HTTP status. The request body and
   response are never logged (password hashes / tokens). */
static int midea_cloud_post(const char *endpoint, const char *json,
                            int *http_out) {
    if (http_out) *http_out = 0;
    g_midea_resp[0] = 0;
    g_midea_last_code = 0;
    if (govee_cloud_init() < 0) {
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "Vita HTTPS stack failed err 0x%08x",
                 g_cloud_last_err);
        return -1;
    }
    static char url[512];
    snprintf(url, sizeof(url), "%s%s", g_midea_base, endpoint);
    char random_s[24];
    snprintf(random_s, sizeof(random_s), "%lld",
             (long long)time(NULL));
    /* sign = HMAC-SHA256(hmac_key, iot_key + json + random) */
    unsigned char sig[32];
    char sign[65] = "";
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    if (md && mbedtls_md_setup(&ctx, md, 1) == 0 &&
        mbedtls_md_hmac_starts(&ctx,
            (const unsigned char *)MIDEA_HMAC_KEY,
            strlen(MIDEA_HMAC_KEY)) == 0) {
        mbedtls_md_hmac_update(&ctx,
            (const unsigned char *)MIDEA_IOT_KEY,
            strlen(MIDEA_IOT_KEY));
        mbedtls_md_hmac_update(&ctx, (const unsigned char *)json,
                               strlen(json));
        mbedtls_md_hmac_update(&ctx,
            (const unsigned char *)random_s, strlen(random_s));
        if (mbedtls_md_hmac_finish(&ctx, sig) == 0)
            midea_hex_encode(sig, 32, sign);
    }
    mbedtls_md_free(&ctx);
    char auth_raw[96], auth_b64[160], auth[192];
    snprintf(auth_raw, sizeof(auth_raw), "%s:%s",
             MIDEA_APP_KEY, MIDEA_IOT_KEY);
    b64_encode((const unsigned char *)auth_raw,
               (int)strlen(auth_raw), auth_b64);
    snprintf(auth, sizeof(auth), "Basic %s", auth_b64);
    int tmpl = sceHttpCreateTemplate(CC_USER_AGENT,
                                     SCE_HTTP_VERSION_1_1, 0);
    if (tmpl < 0) {
        g_cloud_last_err = tmpl;
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "HTTPS template failed 0x%08x", tmpl);
        boot_log("midea cloud template failed 0x%08x", tmpl);
        return -1;
    }
    sceHttpSetConnectTimeOut(tmpl, 8 * 1000 * 1000);
    sceHttpSetSendTimeOut(tmpl, 10 * 1000 * 1000);
    sceHttpSetRecvTimeOut(tmpl, 10 * 1000 * 1000);
    sceHttpSetResolveTimeOut(tmpl, 5 * 1000 * 1000);
    int conn = sceHttpCreateConnectionWithURL(tmpl, url, 0);
    if (conn < 0) {
        g_cloud_last_err = conn;
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "SmartHome cloud unreachable err 0x%08x", conn);
        boot_log("midea cloud connect failed 0x%08x (%s)",
                 conn, endpoint);
        sceHttpDeleteTemplate(tmpl);
        return -1;
    }
    int blen = (int)strlen(json);
    int req = sceHttpCreateRequestWithURL(conn, SCE_HTTP_METHOD_POST,
                                          url, blen);
    if (req < 0) {
        g_cloud_last_err = req;
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "HTTPS request failed 0x%08x", req);
        boot_log("midea cloud request failed 0x%08x (%s)",
                 req, endpoint);
        sceHttpDeleteConnection(conn);
        sceHttpDeleteTemplate(tmpl);
        return -1;
    }
    sceHttpAddRequestHeader(req, "x-recipe-app", MIDEA_APP_ID,
                            SCE_HTTP_HEADER_OVERWRITE);
    sceHttpAddRequestHeader(req, "authorization", auth,
                            SCE_HTTP_HEADER_OVERWRITE);
    sceHttpAddRequestHeader(req, "Content-Type",
                            "application/json; charset=utf-8",
                            SCE_HTTP_HEADER_OVERWRITE);
    sceHttpAddRequestHeader(req, "secretVersion", "1",
                            SCE_HTTP_HEADER_OVERWRITE);
    sceHttpAddRequestHeader(req, "sign", sign,
                            SCE_HTTP_HEADER_OVERWRITE);
    sceHttpAddRequestHeader(req, "random", random_s,
                            SCE_HTTP_HEADER_OVERWRITE);
    if (g_msess.uid[0])
        sceHttpAddRequestHeader(req, "uid", g_msess.uid,
                                SCE_HTTP_HEADER_OVERWRITE);
    if (g_msess.access[0])
        sceHttpAddRequestHeader(req, "accessToken", g_msess.access,
                                SCE_HTTP_HEADER_OVERWRITE);
    int r = sceHttpSendRequest(req, json, blen);
    if (r < 0) {
        int ssl_err = 0;
        unsigned int ssl_detail = 0;
        sceHttpsGetSslError(req, &ssl_err, &ssl_detail);
        g_cloud_last_err = r;
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "SmartHome cloud send failed 0x%08x "
                 "(Vita TLS may be too old)", r);
        boot_log("midea cloud %s send failed 0x%08x "
                 "ssl_err=0x%08x detail=0x%x",
                 endpoint, r, ssl_err, ssl_detail);
        sceHttpDeleteRequest(req);
        sceHttpDeleteConnection(conn);
        sceHttpDeleteTemplate(tmpl);
        return -1;
    }
    int status = 0;
    sceHttpGetStatusCode(req, &status);
    if (http_out) *http_out = status;
    int total = 0;
    while (total < (int)sizeof(g_midea_resp) - 1) {
        int n = sceHttpReadData(req, g_midea_resp + total,
                                (int)sizeof(g_midea_resp) - 1 - total);
        if (n <= 0) break;
        total += n;
    }
    g_midea_resp[total] = 0;
    boot_log("midea cloud %s -> HTTP %d, %d bytes",
             endpoint, status, total);
    sceHttpDeleteRequest(req);
    sceHttpDeleteConnection(conn);
    sceHttpDeleteTemplate(tmpl);
    return total;
}
/* masUrl -> cloud base. Reference (midea-local) keeps masUrl
   as-is and sets the alias query param; our POST appends the
   endpoint to the base, so alias must be the last param with an
   empty value. Preserve other query params (v01.74 stripped the
   whole query), drop a stale alias wherever it sat, reject
   anything that is not a clean bounded https URL. 1 if set. */
static int midea_set_base_from_mas(const char *mas) {
    static char buf[256], kept[192];
    if (strncmp(mas, "https://", 8) != 0 ||
        strlen(mas) >= sizeof(buf))
        return 0;
    copy_str(buf, sizeof(buf), mas);
    for (char *p = buf; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '#') { *p = 0; break; }
        if (c <= ' ' || c >= 0x7f || c == '"' || c == '<' ||
            c == '>' || c == '\\')
            return 0;
    }
    char *q = strchr(buf, '?');
    kept[0] = 0;
    if (q) {
        *q = 0;
        char *p = q + 1;
        while (*p) {
            char *amp = strchr(p, '&');
            int plen = amp ? (int)(amp - p) : (int)strlen(p);
            int is_alias = (plen == 5 &&
                            !strncmp(p, "alias", 5)) ||
                           (plen >= 6 &&
                            !strncmp(p, "alias=", 6));
            if (plen > 0 && !is_alias) {
                int klen = (int)strlen(kept);
                if (klen + plen + 2 >= (int)sizeof(kept))
                    return 0;
                if (klen) kept[klen++] = '&';
                memcpy(kept + klen, p, plen);
                kept[klen + plen] = 0;
            }
            if (!amp) break;
            p = amp + 1;
        }
    }
    if ((int)strlen(buf) + (int)strlen(kept) + 10 >=
        (int)sizeof(g_midea_base))
        return 0;
    snprintf(g_midea_base, sizeof(g_midea_base), "%s?%s%salias=",
             buf, kept, kept[0] ? "&" : "");
    return 1;
}
/* Best-effort regional reroute; failure keeps the default base. */
static void midea_reroute(const char *account) {
    copy_str(g_midea_base, sizeof(g_midea_base), MIDEA_CLOUD_BASE);
    char tmp[65];
    midea_md_hex(MBEDTLS_MD_SHA256, MIDEA_APP_KEY, tmp);
    char key[17], iv[17];
    memcpy(key, tmp, 16); key[16] = 0;
    memcpy(iv, tmp + 16, 16); iv[16] = 0;
    /* userName = AES-CBC hex of the account (first route) */
    unsigned char plain[160], enc[176];
    int alen = (int)strlen(account);
    if (alen > 144) alen = 144;
    memcpy(plain, account, alen);
    int pad = 16 - (alen & 15);
    for (int i = 0; i < pad; i++) plain[alen + i] = (unsigned char)pad;
    char enc_hex[353] = "";
    if (midea_aes((const unsigned char *)key, 128,
                  (const unsigned char *)iv, 1, 1,
                  plain, enc, alen + pad) == 0)
        midea_hex_encode(enc, alen + pad, enc_hex);
    static char extra[768];
    for (int attempt = 0; attempt < 2; attempt++) {
        if (attempt == 0)
            snprintf(extra, sizeof(extra),
                ",\"clientSrc\":8,\"userType\":\"0\","
                "\"userName\":\"%s\"", enc_hex);
        else {
            char esc[256];
            json_esc(account, esc, sizeof(esc));
            snprintf(extra, sizeof(extra),
                ",\"userType\":\"0\",\"userName\":\"%s\"", esc);
        }
        midea_general(g_midea_json, sizeof(g_midea_json), account,
                      "", attempt == 0 ? "8" : "\"1\"", extra, NULL);
        int http = 0;
        int n = midea_cloud_post(attempt == 0
                ? "/v1/unitcenter/router/user/name"
                : "/v1/multicloud/platform/user/route",
                g_midea_json, &http);
        if (n < 0 || http >= 400) continue;
        char msg[96];
        int code = midea_resp_code(g_midea_resp, msg, sizeof(msg));
        char mas[320] = "";
        if (code == 0 &&
            json_str(g_midea_resp, "masUrl", mas, sizeof(mas)) &&
            midea_set_base_from_mas(mas)) {
            boot_log("midea reroute attempt=%d ok", attempt);
            return;
        }
        boot_log("midea reroute attempt=%d code=%d http=%d",
                 attempt, code, http);
    }
}
/* Sign in to SmartHome. 0 ok (session set), -1 with g_midea_err.
   The password only feeds the login hashes below. reroute=0 on
   40002 recovery attempts: the base that just logged in is
   proven, and skipping reroute speeds the fresh login. */
static int midea_login(const char *account, const char *password,
                       int reroute) {
    memset(&g_msess, 0, sizeof(g_msess));
    g_midea_err[0] = 0;
    g_midea_last_code = 0;
    g_midea_fail_stage[0] = 0;
    if (reroute) midea_reroute(account);
    char esc[256], extra[384];
    json_esc(account, esc, sizeof(esc));
    snprintf(extra, sizeof(extra), ",\"loginAccount\":\"%s\"", esc);
    midea_general(g_midea_json, sizeof(g_midea_json), account, "",
                  "\"1\"", extra, NULL);
    int http = 0;
    int n = midea_cloud_post("/v1/user/login/id/get",
                             g_midea_json, &http);
    if (n < 0) return -1;
    char msg[128], login_id[64] = "";
    int code = midea_resp_code(g_midea_resp, msg, sizeof(msg));
    if (http >= 400 || code != 0 ||
        !midea_json_scalar(g_midea_resp, "loginId", login_id,
                           sizeof(login_id))) {
        if (code == 40002) midea_40002_err("sign-in");
        else snprintf(g_midea_err, sizeof(g_midea_err),
                 "MSmartHome sign-in failed (code %d%s%s) - "
                 "check email/password", code,
                 msg[0] ? ": " : "", msg);
        boot_log("midea loginId failed code=%d http=%d", code, http);
        return -1;
    }
    char pw_sha[65], pw_field[65], md5_1[33], md5_2[33], iampwd[65];
    static char hash_in[512];
    midea_md_hex(MBEDTLS_MD_SHA256, password, pw_sha);
    snprintf(hash_in, sizeof(hash_in), "%s%s%s",
             login_id, pw_sha, MIDEA_APP_KEY);
    midea_md_hex(MBEDTLS_MD_SHA256, hash_in, pw_field);
    midea_md_hex(MBEDTLS_MD_MD5, password, md5_1);
    midea_md_hex(MBEDTLS_MD_MD5, md5_1, md5_2);
    snprintf(hash_in, sizeof(hash_in), "%s%s%s",
             login_id, md5_2, MIDEA_APP_KEY);
    midea_md_hex(MBEDTLS_MD_SHA256, hash_in, iampwd);
    memset(hash_in, 0, sizeof(hash_in));
    memset(pw_sha, 0, sizeof(pw_sha));
    memset(md5_1, 0, sizeof(md5_1));
    memset(md5_2, 0, sizeof(md5_2));
    static char iot[2048], extra2[768];
    char stamp[20];
    snprintf(extra2, sizeof(extra2),
             ",\"iampwd\":\"%s\",\"loginAccount\":\"%s\","
             "\"password\":\"%s\"", iampwd, esc, pw_field);
    /* stamp appended after general is built so both match */
    midea_general(iot, sizeof(iot), account, NULL, "\"1\"",
                  extra2, stamp);
    memset(pw_field, 0, sizeof(pw_field));
    memset(iampwd, 0, sizeof(iampwd));
    char hello[192], devid_full[65];
    snprintf(hello, sizeof(hello), "Hello, %s!", account);
    midea_md_hex(MBEDTLS_MD_SHA256, hello, devid_full);
    devid_full[16] = 0;
    /* iotData gains ,"stamp":"..." before its closing brace */
    int ilen = (int)strlen(iot);
    if (ilen > 0 && iot[ilen - 1] == '}') iot[ilen - 1] = 0;
    snprintf(g_midea_json, sizeof(g_midea_json),
        "{\"iotData\":%s,\"stamp\":\"%s\"},"
        "\"data\":{\"appKey\":\"" MIDEA_APP_KEY "\","
        "\"deviceId\":\"%s\",\"platform\":\"2\"},"
        "\"stamp\":\"%s\"}",
        iot, stamp, devid_full, stamp);
    n = midea_cloud_post("/mj/user/login", g_midea_json, &http);
    memset(g_midea_json, 0, sizeof(g_midea_json));
    if (n < 0) return -1;
    code = midea_resp_code(g_midea_resp, msg, sizeof(msg));
    char random_data[256] = "";
    midea_json_scalar(g_midea_resp, "uid", g_msess.uid,
                      sizeof(g_msess.uid));
    json_str(g_midea_resp, "accessToken", g_msess.access,
             sizeof(g_msess.access));
    json_str(g_midea_resp, "randomData", random_data,
             sizeof(random_data));
    if (http >= 400 || code != 0 || !g_msess.uid[0] ||
        !g_msess.access[0]) {
        if (code == 40002) midea_40002_err("sign-in");
        else snprintf(g_midea_err, sizeof(g_midea_err),
                 "MSmartHome sign-in failed (code %d%s%s) - "
                 "check email/password", code,
                 msg[0] ? ": " : "", msg);
        boot_log("midea login failed code=%d http=%d uidlen=%d "
                 "acclen=%d", code, http,
                 (int)strlen(g_msess.uid),
                 (int)strlen(g_msess.access));
        memset(&g_msess, 0, sizeof(g_msess));
        return -1;
    }
    /* SN decrypt keys: AES-CBC(accessToken / randomData) under
       sha256(app_key) hex halves, ascii result. Best effort:
       without them, matching falls back to type + local auth. */
    char tmp[65], key[17], iv[17];
    midea_md_hex(MBEDTLS_MD_SHA256, MIDEA_APP_KEY, tmp);
    memcpy(key, tmp, 16); key[16] = 0;
    memcpy(iv, tmp + 16, 16); iv[16] = 0;
    if (midea_aes_cbc_dec_hex(g_msess.access, key, iv,
                              g_msess.aes_key,
                              sizeof(g_msess.aes_key)) < 0)
        g_msess.aes_key[0] = 0;
    if (midea_aes_cbc_dec_hex(random_data, key, iv,
                              g_msess.aes_iv,
                              sizeof(g_msess.aes_iv)) < 0)
        g_msess.aes_iv[0] = 0;
    boot_log("midea login ok uidlen=%d acclen=%d snkeylen=%d "
             "snivlen=%d", (int)strlen(g_msess.uid),
             (int)strlen(g_msess.access),
             (int)strlen(g_msess.aes_key),
             (int)strlen(g_msess.aes_iv));
    return 0;
}
typedef struct {
    char id[40];
    int type;
    char sn[40];   /* decrypted, sanitized; may be empty */
    char name[64];
} MideaAppliance;
static MideaAppliance g_midea_apps[16];
/* List appliances on the account. Returns count or -1. */
static int midea_list_appliances(const char *account) {
    midea_general(g_midea_json, sizeof(g_midea_json), account,
                  g_msess.uid, "\"1\"", NULL, NULL);
    int http = 0;
    int n = midea_cloud_post("/v1/appliance/user/list/get",
                             g_midea_json, &http);
    if (n < 0) return -1;
    char msg[128];
    int code = midea_resp_code(g_midea_resp, msg, sizeof(msg));
    if (http >= 400 || code != 0) {
        if (code == 40002) midea_40002_err("device list");
        else snprintf(g_midea_err, sizeof(g_midea_err),
                 "MSmartHome device list failed (code %d%s%s)",
                 code, msg[0] ? ": " : "", msg);
        boot_log("midea list failed code=%d http=%d", code, http);
        return -1;
    }
    const char *p = strstr(g_midea_resp, "\"list\"");
    if (!p) p = g_midea_resp;
    int count = 0;
    while (count < 16 && (p = strstr(p, "\"id\"")) != NULL) {
        const char *next = strstr(p + 4, "\"id\"");
        static char chunk[4096];
        int clen = next ? (int)(next - p) : (int)strlen(p);
        if (clen > (int)sizeof(chunk) - 1)
            clen = (int)sizeof(chunk) - 1;
        memcpy(chunk, p, clen);
        chunk[clen] = 0;
        p += 4;
        MideaAppliance *a = &g_midea_apps[count];
        memset(a, 0, sizeof(*a));
        char type_s[24] = "", sn_enc[256] = "", name_raw[96] = "";
        if (!midea_json_scalar(chunk, "id", a->id, sizeof(a->id)))
            continue;
        if (midea_json_scalar(chunk, "type", type_s, sizeof(type_s)))
            a->type = (int)strtol(type_s, NULL, 16);
        json_str(chunk, "name", name_raw, sizeof(name_raw));
        gh_sanitize(a->name, sizeof(a->name), name_raw);
        if (json_str(chunk, "sn", sn_enc, sizeof(sn_enc)) &&
            g_msess.aes_key[0]) {
            char sn_dec[64] = "";
            if (midea_aes_cbc_dec_hex(sn_enc, g_msess.aes_key,
                                      g_msess.aes_iv, sn_dec,
                                      sizeof(sn_dec)) >= 0)
                gh_sanitize(a->sn, sizeof(a->sn), sn_dec);
        }
        count++;
    }
    boot_log("midea list ok appliances=%d", count);
    return count;
}
static void midea_udpid(unsigned long long devid, int method,
                        char *out) {
    unsigned char id6[6], dig[32], x[16];
    for (int i = 0; i < 6; i++)
        id6[i] = method == 1
            ? (unsigned char)(devid >> (40 - 8 * i))   /* BE */
            : (unsigned char)(devid >> (8 * i));       /* LE */
    midea_sha256(id6, 6, dig);
    for (int i = 0; i < 16; i++) x[i] = dig[i] ^ dig[i + 16];
    midea_hex_encode(x, 16, out);
}
/* Fetch token/key for one appliance code + udpid. 0 ok. */
static int midea_get_token(const char *account, const char *code_s,
                           const char *udpid, char *token, int tcap,
                           char *key, int kcap) {
    for (int attempt = 0; attempt < 3; attempt++) {
        char esc[64], extra[256];
        json_esc(code_s, esc, sizeof(esc));
        snprintf(extra, sizeof(extra),
                 ",\"udpid\":\"%s\",\"applianceCodes\":\"%s\"",
                 udpid, esc);
        midea_general(g_midea_json, sizeof(g_midea_json), account,
                      g_msess.uid, "\"1\"", extra, NULL);
        int http = 0;
        int n = midea_cloud_post("/v1/iot/secure/getToken",
                                 g_midea_json, &http);
        if (n < 0) return -1;
        char msg[128];
        int code = midea_resp_code(g_midea_resp, msg, sizeof(msg));
        if (code == 9999 && attempt < 2) {
            boot_log("midea getToken 9999, retry %d", attempt + 1);
            sceKernelDelayThread(600 * 1000);
            continue;
        }
        if (http >= 400 || code != 0) {
            if (code == 40002)
                midea_40002_err("token fetch");
            else if (code == 3201)
                snprintf(g_midea_err, sizeof(g_midea_err),
                    "MSmartHome says no permission (3201) - the "
                    "account must own it in the SmartHome app; "
                    "Google Home link alone is not enough");
            else if (code == 3102)
                snprintf(g_midea_err, sizeof(g_midea_err),
                    "MSmartHome device not found (3102) - add it "
                    "in the SmartHome app first");
            else
                snprintf(g_midea_err, sizeof(g_midea_err),
                    "MSmartHome token fetch failed (code %d%s%s)",
                    code, msg[0] ? ": " : "", msg);
            boot_log("midea getToken failed code=%d http=%d",
                     code, http);
            return -1;
        }
        /* tokenlist[]: pick the udpId match, else a lone entry */
        const char *p = g_midea_resp;
        int entries = 0;
        char lone_token[160] = "", lone_key[80] = "";
        while ((p = strstr(p, "\"udpId\"")) != NULL) {
            const char *next = strstr(p + 7, "\"udpId\"");
            static char chunk[2048];
            int clen = next ? (int)(next - p) : (int)strlen(p);
            if (clen > (int)sizeof(chunk) - 1)
                clen = (int)sizeof(chunk) - 1;
            memcpy(chunk, p, clen);
            chunk[clen] = 0;
            p += 7;
            char udp[64] = "", tok[160] = "", k[80] = "";
            midea_json_scalar(chunk, "udpId", udp, sizeof(udp));
            json_str(chunk, "token", tok, sizeof(tok));
            json_str(chunk, "key", k, sizeof(k));
            if (!tok[0] || !k[0]) continue;
            entries++;
            copy_str(lone_token, sizeof(lone_token), tok);
            copy_str(lone_key, sizeof(lone_key), k);
            if (!strcasecmp(udp, udpid)) {
                copy_str(token, tcap, tok);
                copy_str(key, kcap, k);
                boot_log("midea getToken ok tokenlen=%d keylen=%d",
                         (int)strlen(token), (int)strlen(key));
                return 0;
            }
        }
        if (entries == 1) {
            copy_str(token, tcap, lone_token);
            copy_str(key, kcap, lone_key);
            boot_log("midea getToken ok (lone entry) tokenlen=%d "
                     "keylen=%d", (int)strlen(token),
                     (int)strlen(key));
            return 0;
        }
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "MSmartHome returned no token for this device");
        boot_log("midea getToken no match entries=%d", entries);
        return -1;
    }
    return -1;
}

/* ---- local LAN protocol ---- */
typedef struct {
    int power, fan, target, tank, cur_hum, temp2, mode, screen;
    int body_type;
} MideaState;
static unsigned char g_midea_crc_serial = 0;
static int midea_crc8(const unsigned char *data, int len) {
    /* Midea crc8_854 table, bitwise form: reflected poly 0x8C,
       init 0 (table starts 00 5E BC E2 61 3F DD 83 ...). */
    int crc = 0;
    for (int i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++)
            crc = (crc & 1) ? (crc >> 1) ^ 0x8C : crc >> 1;
    }
    return crc & 0xFF;
}
/* Build a PacketBuilder frame: 5A5A header (40) + AES-ECB(AA
   command) + MD5(packet + salt). Returns total length. */
static int midea_build_packet(const GhDev *d, int msg_type,
                              int body_type,
                              const unsigned char *fields, int flen,
                              unsigned char *out, int cap) {
    unsigned char aa[64];
    int body_len = 1 + flen + 2; /* type + fields + serial + crc */
    if (body_len + 11 > (int)sizeof(aa)) return -1;
    aa[0] = 0xAA;
    aa[1] = (unsigned char)(10 + body_len);
    aa[2] = (unsigned char)d->mtype;
    memset(aa + 3, 0, 6);
    aa[9] = (unsigned char)msg_type;
    aa[10] = (unsigned char)body_type;
    memcpy(aa + 11, fields, flen);
    aa[11 + flen] = g_midea_crc_serial++;
    aa[12 + flen] = (unsigned char)midea_crc8(aa + 10, body_len - 1);
    int aa_len = 10 + body_len;
    int sum = 0;
    for (int i = 1; i < aa_len; i++) sum += aa[i];
    aa[aa_len++] = (unsigned char)((~sum + 1) & 0xFF);
    int enc_len = (aa_len + 15) & ~15;
    int pad = enc_len - aa_len;
    for (int i = 0; i < pad; i++) aa[aa_len + i] = (unsigned char)pad;
    if (40 + enc_len + 16 > cap) return -1;
    memset(out, 0, 40);
    out[0] = 0x5A; out[1] = 0x5A; out[2] = 0x01; out[3] = 0x11;
    int len_field = 40 + enc_len + 16;
    out[4] = (unsigned char)(len_field & 0xFF);
    out[5] = (unsigned char)((len_field >> 8) & 0xFF);
    out[6] = 0x20;
    /* time: UTC pairs reversed (centisec, sec, min, hour, day,
       month, year%100, year/100) */
    time_t t = time(NULL);
    struct tm tmv;
    struct tm *g = gmtime_r(&t, &tmv);
    if (g) {
        out[12] = (unsigned char)((now_ms() / 10) % 100);
        out[13] = (unsigned char)g->tm_sec;
        out[14] = (unsigned char)g->tm_min;
        out[15] = (unsigned char)g->tm_hour;
        out[16] = (unsigned char)g->tm_mday;
        out[17] = (unsigned char)(g->tm_mon + 1);
        out[18] = (unsigned char)((g->tm_year + 1900) % 100);
        out[19] = (unsigned char)((g->tm_year + 1900) / 100);
    }
    for (int i = 0; i < 8; i++)
        out[20 + i] = (unsigned char)(d->devid >> (8 * i));
    if (midea_aes(MIDEA_DISC_KEY, 128, NULL, 0, 1,
                  aa, out + 40, enc_len) != 0)
        return -1;
    static const char salt[] = "xhdiwjnchekd4d512chdjx5d8e4c394D2D7S";
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    int ok = 0;
    if (md && mbedtls_md_setup(&ctx, md, 0) == 0 &&
        mbedtls_md_starts(&ctx) == 0) {
        mbedtls_md_update(&ctx, out, 40 + enc_len);
        mbedtls_md_update(&ctx, (const unsigned char *)salt,
                          sizeof(salt) - 1);
        ok = mbedtls_md_finish(&ctx, out + 40 + enc_len) == 0;
    }
    mbedtls_md_free(&ctx);
    return ok ? 40 + enc_len + 16 : -1;
}
typedef struct {
    int sock, proto;
    unsigned char tcp_key[32];
    int tcp_key_len;
    unsigned int counter;
    unsigned char rbuf[4096];
    int rlen;
} MideaLocal;
static MideaLocal g_mlocal;
static int midea_local_send(MideaLocal *L,
                            const unsigned char *packet, int len) {
    if (L->proto < 3)
        return send_all(L->sock, packet, len);
    /* 8370 encrypted request (type 6): 6-byte header, 2-byte
       counter, padding so counter+packet+pad is a multiple of
       16, AES-CBC under tcp_key, SHA256(header+data) appended. */
    static unsigned char wire[4096], data[4096];
    int pad = (16 - ((len + 2) & 15)) & 15;
    int data_len = 2 + len + pad;
    int size = len + pad + 32;
    if (6 + data_len + 32 > (int)sizeof(wire)) return -1;
    wire[0] = 0x83; wire[1] = 0x70;
    wire[2] = (unsigned char)(size >> 8);
    wire[3] = (unsigned char)(size & 0xFF);
    wire[4] = 0x20;
    wire[5] = (unsigned char)((pad << 4) | 6);
    data[0] = (unsigned char)(L->counter >> 8);
    data[1] = (unsigned char)(L->counter & 0xFF);
    L->counter++;
    memcpy(data + 2, packet, len);
    if (pad) {
        unsigned char rnd[16];
        if (sceKernelGetRandomNumber(rnd, pad) < 0)
            memset(rnd, 0, pad);
        memcpy(data + 2 + len, rnd, pad);
    }
    unsigned char sign[32];
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    if (md && mbedtls_md_setup(&ctx, md, 0) == 0 &&
        mbedtls_md_starts(&ctx) == 0) {
        mbedtls_md_update(&ctx, wire, 6);
        mbedtls_md_update(&ctx, data, data_len);
        mbedtls_md_finish(&ctx, sign);
    }
    mbedtls_md_free(&ctx);
    if (midea_aes(L->tcp_key, L->tcp_key_len * 8, NULL, 1, 1,
                  data, wire + 6, data_len) != 0)
        return -1;
    memcpy(wire + 6 + data_len, sign, 32);
    return send_all(L->sock, wire, 6 + data_len + 32);
}
/* Read one AA command from the stream (bounded, deadline).
   Returns AA length, -1 timeout, -2 hard error. Notify /
   heartbeat frames are skipped, at most 8 frames per call. */
static int midea_read_aa(MideaLocal *L, unsigned char *aa, int cap,
                         long long deadline) {
    static unsigned char frame[4096], inner[4096], plain[4096];
    for (int frames = 0; frames < 8; frames++) {
        int total = -1;
        while (total < 0) {
            if (L->proto >= 3) {
                if (L->rlen >= 2 &&
                    (L->rbuf[0] != 0x83 || L->rbuf[1] != 0x70)) {
                    memmove(L->rbuf, L->rbuf + 1, --L->rlen);
                    continue;
                }
                if (L->rlen >= 6) {
                    int size = (L->rbuf[2] << 8) | L->rbuf[3];
                    total = size + 8;
                    if (size < 0 || total > (int)sizeof(frame))
                        return -2;
                }
            } else {
                if (L->rlen >= 2 &&
                    (L->rbuf[0] != 0x5A || L->rbuf[1] != 0x5A)) {
                    memmove(L->rbuf, L->rbuf + 1, --L->rlen);
                    continue;
                }
                if (L->rlen >= 6) {
                    total = L->rbuf[4] | (L->rbuf[5] << 8);
                    if (total < 56 || total > (int)sizeof(frame))
                        return -2;
                }
            }
            if (total >= 0 && L->rlen >= total) break;
            if (now_ms() >= deadline) return -1;
            if (L->rlen >= (int)sizeof(L->rbuf)) return -2;
            set_timeouts(L->sock, 700);
            int r = sceNetRecv(L->sock, L->rbuf + L->rlen,
                               (int)sizeof(L->rbuf) - L->rlen, 0);
            if (r > 0) { L->rlen += r; continue; }
            int e = net_errno();
            if (r == 0) return -2;
            if (e == SCE_NET_EAGAIN || e == SCE_NET_EWOULDBLOCK)
                continue;
            return -2;
        }
        memcpy(frame, L->rbuf, total);
        L->rlen -= total;
        if (L->rlen > 0) memmove(L->rbuf, L->rbuf + total, L->rlen);
        int inner_len;
        if (L->proto >= 3) {
            int type = frame[5] & 0x0F;
            int pad = frame[5] >> 4;
            if (type == 3 || type == 6) {
                int enc_len = total - 6 - 32;
                if (enc_len <= 0 || (enc_len & 15)) continue;
                if (midea_aes(L->tcp_key, L->tcp_key_len * 8, NULL,
                              1, 0, frame + 6, plain, enc_len) != 0)
                    continue;
                unsigned char sign[32];
                const mbedtls_md_info_t *md =
                    mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
                mbedtls_md_context_t ctx;
                mbedtls_md_init(&ctx);
                if (md && mbedtls_md_setup(&ctx, md, 0) == 0 &&
                    mbedtls_md_starts(&ctx) == 0) {
                    mbedtls_md_update(&ctx, frame, 6);
                    mbedtls_md_update(&ctx, plain, enc_len);
                    mbedtls_md_finish(&ctx, sign);
                }
                mbedtls_md_free(&ctx);
                if (memcmp(sign, frame + total - 32, 32)) {
                    boot_log("midea local sign mismatch, skipping");
                    continue;
                }
                inner_len = enc_len - 2 - pad;
                if (inner_len < 0) continue;
                memcpy(inner, plain + 2, inner_len);
            } else if (type == 1) {
                continue; /* stray handshake reply */
            } else {
                inner_len = total - 8;
                if (inner_len < 0) continue;
                memcpy(inner, frame + 8, inner_len);
            }
        } else {
            inner_len = total;
            memcpy(inner, frame, inner_len);
        }
        if (inner_len >= 5 && !memcmp(inner, "ERROR", 5))
            return -2;
        if (inner_len < 56) continue;
        int mtype16 = inner[2] | (inner[3] << 8);
        if (mtype16 == 0x1001 || mtype16 == 0x0001)
            continue; /* heartbeat */
        int crypto_len = inner_len - 40 - 16;
        if (crypto_len <= 0 || (crypto_len & 15)) continue;
        if (midea_aes(MIDEA_DISC_KEY, 128, NULL, 0, 0,
                      inner + 40, plain, crypto_len) != 0)
            continue;
        int plen = crypto_len;
        int pad = plain[plen - 1];
        if (pad >= 1 && pad <= 16 && pad <= plen) plen -= pad;
        if (plen < 11 || plain[0] != 0xAA) continue;
        int aa_len = plain[1] + 1;
        if (aa_len > plen) aa_len = plen;
        if (aa_len > cap) aa_len = cap;
        memcpy(aa, plain, aa_len);
        return aa_len;
    }
    return -1;
}
static int midea_parse_state(const GhDev *d,
                             const unsigned char *aa, int aa_len,
                             MideaState *st) {
    if (aa_len < 10 + 18) return -1;
    const unsigned char *b = aa + 10;
    int blen = aa_len - 10;
    memset(st, 0, sizeof(*st));
    st->body_type = b[0];
    st->power = b[1] & 1;
    st->fan = b[3] & 0x7F;
    st->target = b[7];
    st->tank = b[10];
    st->cur_hum = b[16];
    st->temp2 = (int)b[17] - 50;
    if (d->mtype == 0xA1) {
        st->mode = b[2] & 0x0F;
    } else {
        st->screen = b[9] & 7;
        st->mode = b[0] == 0xC8 ? (b[8] & 0x70) >> 4
                 : b[0] == 0xA0 ? b[10] & 7 : 0;
        if (b[0] == 0xA0) st->tank = 0;
    }
    (void)blen;
    boot_log("midea state body=%02x power=%d fan=%d target=%d "
             "cur=%d temp2=%d mode=%d tank=%d",
             st->body_type, st->power, st->fan, st->target,
             st->cur_hum, st->temp2, st->mode, st->tank);
    return 0;
}
static int midea_send_cmd(MideaLocal *L, const GhDev *d,
                          int msg_type, int body_type,
                          const unsigned char *fields, int flen,
                          MideaState *st, int timeout_ms) {
    static unsigned char packet[256], aa[256];
    int plen = midea_build_packet(d, msg_type, body_type, fields,
                                  flen, packet, sizeof(packet));
    if (plen < 0) return -2;
    if (midea_local_send(L, packet, plen) < 0) return -2;
    int n = midea_read_aa(L, aa, sizeof(aa),
                          now_ms() + timeout_ms);
    if (n < 0) return n;
    return midea_parse_state(d, aa, n, st) == 0 ? 0 : -2;
}
static int midea_query(MideaLocal *L, const GhDev *d,
                       MideaState *st) {
    unsigned char fields[19];
    memset(fields, 0, sizeof(fields));
    fields[0] = 0x81; fields[2] = 0xFF;
    if (d->mtype == 0xFD) {
        fields[3] = 0x03; fields[6] = 0x02;
    }
    int rc = midea_send_cmd(L, d, 3, 0x41, fields, 19, st, 4000);
    if (rc == -1) /* one retry on a silent first query */
        rc = midea_send_cmd(L, d, 3, 0x41, fields, 19, st, 4000);
    return rc;
}
/* Open a local session. V3: 8370 handshake with token/key. */
static int midea_local_open(const GhDev *d, const char *token_hex,
                            const char *key_hex) {
    MideaLocal *L = &g_mlocal;
    memset(L, 0, sizeof(*L));
    L->sock = -1;
    L->proto = d->proto;
    int port = d->port >= 1 && d->port <= 65535 ? d->port : 6444;
    L->sock = tcp_connect(d->ip, port, 3500);
    if (L->sock < 0) {
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "No LAN reply from %s:%d - same Wi-Fi?",
                 d->ip, port);
        return -1;
    }
    set_timeouts(L->sock, 2500);
    if (d->proto < 3) return 0; /* V2/V1 plain PacketBuilder */
    unsigned char token[64], key[32];
    int tlen = midea_hex_decode(token_hex, token, sizeof(token));
    int klen = midea_hex_decode(key_hex, key, sizeof(key));
    if (tlen <= 0 || (klen != 16 && klen != 24 && klen != 32)) {
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "Saved Midea token/key look invalid - sign in "
                 "again to refresh them");
        sceNetSocketClose(L->sock);
        L->sock = -1;
        return -1;
    }
    static unsigned char frame[128];
    frame[0] = 0x83; frame[1] = 0x70;
    frame[2] = (unsigned char)(tlen >> 8);
    frame[3] = (unsigned char)(tlen & 0xFF);
    frame[4] = 0x20; frame[5] = 0x00; /* type 0 handshake */
    frame[6] = 0; frame[7] = 0;       /* counter 0 */
    memcpy(frame + 8, token, tlen);
    L->counter = 1;
    if (send_all(L->sock, frame, 8 + tlen) < 0) {
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "Midea handshake send failed");
        sceNetSocketClose(L->sock);
        L->sock = -1;
        return -1;
    }
    /* reply: header(6) + counter(2) + 64 payload */
    int got = 0;
    long long deadline = now_ms() + 5000;
    while (got < 72 && now_ms() < deadline) {
        set_timeouts(L->sock, 700);
        int r = sceNetRecv(L->sock, frame + got,
                           (int)sizeof(frame) - got, 0);
        if (r > 0) { got += r; continue; }
        int e = net_errno();
        if (r < 0 && (e == SCE_NET_EAGAIN ||
                      e == SCE_NET_EWOULDBLOCK))
            continue;
        break;
    }
    if (got < 72 || frame[0] != 0x83 || frame[1] != 0x70 ||
        (frame[5] & 0x0F) != 1) {
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "Midea local auth failed - token may be stale, "
                 "sign in again");
        boot_log("midea handshake bad reply got=%d type=%d",
                 got, got >= 6 ? frame[5] & 0x0F : -1);
        sceNetSocketClose(L->sock);
        L->sock = -1;
        return -1;
    }
    if (got > 72) { /* keep any pipelined bytes */
        int extra = got - 72;
        if (extra > (int)sizeof(L->rbuf))
            extra = (int)sizeof(L->rbuf);
        memcpy(L->rbuf, frame + 72, extra);
        L->rlen = extra;
    }
    unsigned char plain[32], dig[32];
    if (midea_aes(key, klen * 8, NULL, 1, 0,
                  frame + 8, plain, 32) != 0) {
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "Midea local auth decrypt failed");
        sceNetSocketClose(L->sock);
        L->sock = -1;
        return -1;
    }
    midea_sha256(plain, 32, dig);
    if (memcmp(dig, frame + 40, 32)) {
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "Midea local auth rejected - token/key do not "
                 "match this device, sign in again");
        boot_log("midea handshake sha mismatch");
        sceNetSocketClose(L->sock);
        L->sock = -1;
        return -1;
    }
    L->tcp_key_len = klen;
    for (int i = 0; i < klen; i++)
        L->tcp_key[i] = plain[i] ^ key[i];
    boot_log("midea local auth ok proto=%d keylen=%d",
             d->proto, klen);
    return 0;
}
static void midea_local_close(void) {
    if (g_mlocal.sock >= 0) sceNetSocketClose(g_mlocal.sock);
    g_mlocal.sock = -1;
    memset(g_mlocal.tcp_key, 0, sizeof(g_mlocal.tcp_key));
}
static void midea_state_line(const GhDev *d, const MideaState *st,
                             char *out, int cap) {
    char temp[24] = "";
    if (st->temp2 > -40 && st->temp2 < 110)
        snprintf(temp, sizeof(temp), ", %dF",
                 (st->temp2 * 9 + 320 + 5) / 10);
    snprintf(out, cap, "%s - %d%% humidity, target %d%%, fan %d%s%s",
             st->power ? "On" : "Off", st->cur_hum, st->target,
             st->fan, temp,
             st->tank ? (d->mtype == 0xA1 ? " - tank full"
                                          : " - tank warning")
                      : "");
}
enum MideaAction { MIDEA_ACT_STATUS, MIDEA_ACT_POWER,
                   MIDEA_ACT_HUM_DOWN, MIDEA_ACT_HUM_UP,
                   MIDEA_ACT_FAN };
/* One local session: query first (preserve state), then set if
   asked, state always from the appliance reply. 0 ok. */
static int midea_local_action(int idx, int action,
                              const char *token_hex,
                              const char *key_hex,
                              MideaState *st_out) {
    GhDev *d = &g_gh[idx];
    g_midea_err[0] = 0;
    if (midea_local_open(d, token_hex, key_hex) < 0) return -1;
    MideaState st;
    int rc = midea_query(&g_mlocal, d, &st);
    if (rc != 0) {
        snprintf(g_midea_err, sizeof(g_midea_err),
                 rc == -1 ? "Humidifier did not answer on LAN - "
                            "same Wi-Fi, still powered?"
                          : "Humidifier LAN reply not understood");
        midea_local_close();
        return -1;
    }
    if (action != MIDEA_ACT_STATUS) {
        MideaState want = st;
        if (action == MIDEA_ACT_POWER) {
            want.power = !st.power;
            if (want.power && !want.fan) want.fan = 60;
            if (want.power &&
                (want.target < 30 || want.target > 80))
                want.target = 50;
        } else if (action == MIDEA_ACT_HUM_DOWN ||
                   action == MIDEA_ACT_HUM_UP) {
            int base = (st.target >= 30 && st.target <= 80)
                           ? st.target : 50;
            want.target = clampi(base + (action == MIDEA_ACT_HUM_UP
                                             ? 5 : -5), 30, 80);
        } else if (action == MIDEA_ACT_FAN) {
            static const int fd_steps[4] = { 40, 60, 80, 102 };
            static const int a1_steps[3] = { 40, 60, 80 };
            const int *steps = d->mtype == 0xFD ? fd_steps
                                                : a1_steps;
            int nsteps = d->mtype == 0xFD ? 4 : 3;
            want.fan = steps[0];
            for (int i = 0; i < nsteps; i++)
                if (st.fan < steps[i]) { want.fan = steps[i]; break; }
        }
        unsigned char fields[21];
        memset(fields, 0, sizeof(fields));
        int flen;
        if (d->mtype == 0xFD) {
            flen = 21;
            fields[0] = (unsigned char)((want.power & 1) | 0x42);
            fields[2] = (unsigned char)want.fan;
            fields[6] = (unsigned char)want.target;
            fields[8] = (unsigned char)want.screen;
            fields[9] = (unsigned char)want.mode;
        } else {
            flen = 20;
            fields[0] = (unsigned char)((want.power & 1) | 0x42);
            fields[1] = (unsigned char)want.mode;
            fields[2] = (unsigned char)want.fan;
            fields[6] = (unsigned char)want.target;
            fields[12] = 50;
        }
        MideaState after;
        rc = midea_send_cmd(&g_mlocal, d, 2, 0x48, fields, flen,
                            &after, 4000);
        if (rc == 0) st = after;
        else if (midea_query(&g_mlocal, d, &after) == 0)
            st = after; /* set ack missed; confirm by query */
        else {
            snprintf(g_midea_err, sizeof(g_midea_err),
                     "Command sent but no confirmation reply - "
                     "tap Status to check");
            midea_local_close();
            return -1;
        }
    }
    midea_local_close();
    if (st_out) *st_out = st;
    char line[160];
    midea_state_line(d, &st, line, sizeof(line));
    copy_str(d->status, sizeof(d->status), line);
    return 0;
}
/* After login: match this LAN card to a cloud appliance, fetch
   token/key, prove them with a local auth+query, then store. */
static int midea_link_card(int idx, const char *account) {
    GhDev *d = &g_gh[idx];
    int napps = midea_list_appliances(account);
    if (napps < 0) return -1;
    int order[16], norder = 0;
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < napps; i++) {
            if (g_midea_apps[i].type != d->mtype) continue;
            int sn_match = d->sn[0] && g_midea_apps[i].sn[0] &&
                           !strcasecmp(d->sn, g_midea_apps[i].sn);
            if ((pass == 0) == (sn_match != 0))
                order[norder++] = i;
        }
    if (!norder) {
        snprintf(g_midea_err, sizeof(g_midea_err),
            "Signed in, but no %s on this MSmartHome account - "
            "add it in the SmartHome app (Google Home link alone "
            "is not enough)",
            d->mtype == 0xA1 ? "dehumidifier" : "humidifier");
        boot_log("midea link: no type %02x appliance of %d",
                 d->mtype, napps);
        return -1;
    }
    int tries = norder > 4 ? 4 : norder;
    char last_err[192] = "";
    for (int t = 0; t < tries; t++) {
        MideaAppliance *a = &g_midea_apps[order[t]];
        char devid_s[24];
        snprintf(devid_s, sizeof(devid_s), "%llu", d->devid);
        const char *codes[2] = { a->id, devid_s };
        for (int c = 0; c < 2; c++) {
            if (c == 1 && !strcmp(codes[0], codes[1])) continue;
            for (int method = 1; method <= 2; method++) {
                char udpid[33], token[160], key[80];
                midea_udpid(d->devid, method, udpid);
                /* No draw/delay here: getToken must follow the
                   login as fast as possible (40002 race). */
                set_status("Fetching Midea token (%d/%d)...",
                           t + 1, tries);
                if (midea_get_token(account, codes[c], udpid,
                                    token, sizeof(token),
                                    key, sizeof(key)) < 0) {
                    /* 40002: session is dead. Stop burning
                       candidates on it; the caller re-logins
                       fresh and retries the whole link. */
                    if (g_midea_last_code == 40002) return -1;
                    copy_str(last_err, sizeof(last_err),
                             g_midea_err);
                    continue;
                }
                MideaState st;
                if (midea_local_action(idx, MIDEA_ACT_STATUS,
                                       token, key, &st) == 0) {
                    midea_cred_store(d->devid, token, key);
                    boot_log("midea link ok cand=%d code=%d "
                             "method=%d", t, c, method);
                    return 0;
                }
                copy_str(last_err, sizeof(last_err), g_midea_err);
                boot_log("midea link cand=%d code=%d method=%d "
                         "local failed", t, c, method);
            }
        }
    }
    if (last_err[0])
        copy_str(g_midea_err, sizeof(g_midea_err), last_err);
    else
        snprintf(g_midea_err, sizeof(g_midea_err),
                 "Could not link this %s - see boot.log",
                 d->mtype == 0xA1 ? "dehumidifier" : "humidifier");
    return -1;
}
/* IME chain lands here with email+password (password buffer is
   wiped by the caller right after). idx = card or -1. */
static void midea_signin_do(const char *email, const char *password,
                            int idx) {
    char account[128];
    copy_str(account, sizeof(account), email);
    char *e = account + strlen(account);
    while (e > account && (e[-1] == ' ' || e[-1] == '\t')) *--e = 0;
    if (!strchr(account, '@') || !password[0]) {
        set_status("Enter the MSmartHome email and password");
        return;
    }
    int card = idx >= 0 && idx < g_ngh &&
               (g_gh[idx].mtype == 0xFD || g_gh[idx].mtype == 0xA1);
    /* SmartHome is single-session (Android v7.50 hardware,
       Dec 24, 2026: our login kicked the phone app, its
       re-login then invalidated our accessToken -> 40002
       "user token not exist" at device list / token fetch;
       credentials were fine). Recover transparently: fresh
       loginId + login, then retry the failed stage, 3 total
       attempts, short backoff. The password stays only in the
       caller's buffer for this call (wiped right after); it is
       never copied to storage or logged. List + getToken run
       immediately after each login -- no config save, draw or
       delay in between -- to shrink the race window. */
    for (int attempt = 0; attempt < 3; attempt++) {
        if (attempt > 0) {
            boot_log("midea 40002 at %s, re-login attempt %d/3",
                     g_midea_fail_stage[0] ? g_midea_fail_stage
                                           : "cloud",
                     attempt + 1);
            set_status("SmartHome session replaced - signing "
                       "in again (%d/3); leave SmartHome app "
                       "closed", attempt + 1);
            draw_screen();
            sceKernelDelayThread(attempt * 400 * 1000);
        } else {
            set_status("Signing in to MSmartHome...");
            draw_screen();
        }
        if (midea_login(account, password, attempt == 0) < 0) {
            if (g_midea_last_code == 40002 && attempt < 2)
                continue;
            set_status("%s", g_midea_err);
            return;
        }
        copy_str(g_midea_email, sizeof(g_midea_email), account);
        if (card) {
            if (midea_link_card(idx, account) == 0) {
                save_config();
                set_status("MSmartHome linked - %s",
                           g_gh[idx].status);
                return;
            }
            if (g_midea_last_code == 40002 && attempt < 2)
                continue;
            save_config();
            set_status("%s", g_midea_err);
            return;
        }
        int napps = midea_list_appliances(account);
        if (napps < 0 && g_midea_last_code == 40002 &&
            attempt < 2)
            continue;
        save_config();
        if (napps < 0) {
            set_status("%s", g_midea_err);
            return;
        }
        int nhum = 0;
        for (int i = 0; i < napps; i++)
            if (g_midea_apps[i].type == 0xFD ||
                g_midea_apps[i].type == 0xA1)
                nhum++;
        if (nhum > 0)
            set_status("Signed in (%d humidifier/dehumidifier on "
                       "account) - Scan, then tap Power to link",
                       nhum);
        else
            set_status("Signed in - Scan to find the humidifier "
                       "on LAN, then tap Power to link");
        return;
    }
    /* All 3 attempts hit 40002: plain, stage-labeled, and no
       email/password blame. */
    snprintf(g_midea_err, sizeof(g_midea_err),
             "MSmartHome session replaced at %s (40002) after "
             "3 tries - one sign-in at a time: leave SmartHome "
             "app closed/alone, then retry",
             g_midea_fail_stage[0] ? g_midea_fail_stage : "cloud");
    save_config();
    set_status("%s", g_midea_err);
}
static void midea_sign_out(void) {
    g_midea_email[0] = 0;
    g_midea_ncred = 0;
    memset(g_midea_creds, 0, sizeof(g_midea_creds));
    memset(&g_msess, 0, sizeof(g_msess));
    save_config();
    for (int i = 0; i < g_ngh; i++)
        if (g_gh[i].mtype == 0xFD || g_gh[i].mtype == 0xA1)
            copy_str(g_gh[i].status, sizeof(g_gh[i].status),
                     "Sign in to MSmartHome to unlock "
                     "local control");
    boot_log("midea signed out, creds cleared");
    set_status("Signed out of MSmartHome - saved token removed");
}
static void midea_begin_signin(int idx); /* defined with IME */
/* Card button actions (b: 1 power/sign-in, 2 status, 3 hum-,
   4 hum+, 5 fan, 6 sign out/why; b=0 card tap). */
static void midea_card_action(int idx, int b) {
    GhDev *d = &g_gh[idx];
    if (!d->devid) {
        set_status("This reply had no device id (old V1 module) "
                   "- rescan; if it stays, use SmartHome app");
        return;
    }
    int linked = midea_linked(d);
    if (b == 6) {
        if (linked) { midea_sign_out(); return; }
        set_status("Sign in with the MSmartHome account that owns "
                   "it in the SmartHome app; Google link alone "
                   "is not enough. Control then stays on LAN");
        return;
    }
    if (!linked) {
        if (b == 0)
            set_status("Tap Sign in: MSmartHome account that "
                       "owns this %s",
                       d->mtype == 0xA1 ? "dehumidifier"
                                        : "humidifier");
        midea_begin_signin(idx);
        return;
    }
    static const int acts[6] = {
        MIDEA_ACT_STATUS, MIDEA_ACT_POWER, MIDEA_ACT_STATUS,
        MIDEA_ACT_HUM_DOWN, MIDEA_ACT_HUM_UP, MIDEA_ACT_FAN
    };
    if (b < 0 || b > 5) return;
    MideaCred *cred = midea_cred_find(d->devid);
    set_status("Asking %s...", d->name);
    draw_screen(); /* loading frame before blocking LAN */
    MideaState st;
    if (midea_local_action(idx, acts[b], cred->token, cred->key,
                           &st) == 0)
        set_status("%s", d->status);
    else
        set_status("%s", g_midea_err);
}

/* Broadcast a Govee LAN payload to subnet + global broadcast.
   Fallback when the stored IP is host-down (stale DHCP) but the
   light is alive on this LAN at a new address. */
static int govee_broadcast_send(const char *body) {
    net_refresh_ip();
    char bcast[48]; subnet_broadcast(bcast, sizeof(bcast));
    int ok = udp_send(bcast, 4003, body, strlen(body), 1);
    if (strcmp(bcast, "255.255.255.255"))
        udp_send("255.255.255.255", 4003, body, strlen(body), 1);
    boot_log("govee broadcast send via %s rc=%d", bcast, ok);
    return ok;
}
/* Re-scan for one Govee light and update its stored IP if DHCP
   moved it. Match by device id (token) first, else unique sku.
   Returns 0 if found (IP updated/saved), -1 if not seen. */
static long long g_last_rediscover_ms[MAX_DEVICES];
static int govee_rediscover(int idx) {
    if (idx < 0 || idx >= g_ndevs || !g_net_ready) return -1;
    long long now = now_ms();
    if (g_last_rediscover_ms[idx] &&
        now - g_last_rediscover_ms[idx] < 20000) {
        boot_log("govee rediscover skipped (cooldown) dev=%d", idx);
        return -1;
    }
    g_last_rediscover_ms[idx] = now;
    Device *d = &g_devs[idx];
    net_refresh_ip();
    char bcast[48]; subnet_broadcast(bcast, sizeof(bcast));
    boot_log("govee rediscover dev=%d name=%s sku=%s old_ip=%s local=%s",
             idx, d->name, d->extra, d->ip,
             g_local_ip[0] ? g_local_ip : "(none)");
    int sock = udp_listen_socket(4002, 1);
    if (sock < 0) return -1;
    join_multicast(sock, "239.255.255.250");
    const char *scan = "{\"msg\":{\"cmd\":\"scan\",\"data\":{\"account_topic\":\"reserve\"}}";
    char found_ip[48] = "", sku_ip[48] = "";
    int sku_hits = 0;
    long long start = now_ms(), deadline = start + 2800, next_send = start;
    while (now_ms() < deadline && !found_ip[0]) {
        long long t = now_ms();
        if (t >= next_send) {
            disc_send(sock, "239.255.255.250", 4001, scan, strlen(scan), "govee-rescan");
            disc_send(sock, "255.255.255.255", 4001, scan, strlen(scan), "govee-rescan-bcast");
            if (strcmp(bcast, "255.255.255.255"))
                disc_send(sock, bcast, 4001, scan, strlen(scan), "govee-rescan-subnet");
            next_send = t + 700;
        }
        theme_anim_pump();
        draw_scanning("Re-finding light...", (float)(t - start) / 2800.0f, 0);
        unsigned char buf[4096];
        SceNetSockaddrIn from; unsigned int fromlen = sizeof(from);
        memset(&from, 0, sizeof(from));
        int r = sceNetRecvfrom(sock, buf, sizeof(buf) - 1,
                               SCE_NET_MSG_DONTWAIT,
                               (SceNetSockaddr *)&from, &fromlen);
        if (r <= 0) { sceKernelDelayThread(30 * 1000); continue; }
        buf[r] = 0;
        if (!strstr((char *)buf, "\"scan\"")) continue;
        char sku[32] = "", ip[48] = "", devid[160] = "";
        json_str((char *)buf, "sku", sku, sizeof(sku));
        json_str((char *)buf, "ip", ip, sizeof(ip));
        json_str((char *)buf, "device", devid, sizeof(devid));
        if (!ip[0]) {
            unsigned int ipn = from.sin_addr.s_addr;
            snprintf(ip, sizeof(ip), "%u.%u.%u.%u", ipn & 0xFF,
                     (ipn >> 8) & 0xFF, (ipn >> 16) & 0xFF, (ipn >> 24) & 0xFF);
        }
        boot_log("govee rediscover reply sku=%s ip=%s dev_match=%d",
                 sku, ip, (d->token[0] && devid[0] &&
                           !strcasecmp(devid, d->token)) ? 1 : 0);
        if (d->token[0] && devid[0] && !strcasecmp(devid, d->token)) {
            copy_str(found_ip, sizeof(found_ip), ip);
            if (!d->extra[0] && sku[0])
                copy_str(d->extra, sizeof(d->extra), sku);
        } else if (d->extra[0] && sku[0] && !strcasecmp(sku, d->extra)) {
            sku_hits++;
            copy_str(sku_ip, sizeof(sku_ip), ip);
            if (!d->token[0] && devid[0])
                copy_str(d->token, sizeof(d->token), devid);
        }
    }
    sceNetSocketClose(sock);
    if (!found_ip[0] && sku_hits == 1)
        copy_str(found_ip, sizeof(found_ip), sku_ip);
    if (!found_ip[0]) {
        boot_log("govee rediscover: not seen (sku_hits=%d) - light off Wi-Fi or LAN Control off?",
                 sku_hits);
        return -1;
    }
    if (strcmp(d->ip, found_ip)) {
        boot_log("govee rediscover: IP %s -> %s", d->ip, found_ip);
        copy_str(d->ip, sizeof(d->ip), found_ip);
        set_status("%s moved to %s - updated", d->name, d->ip);
    } else {
        boot_log("govee rediscover: same IP %s (host down at ARP layer)", d->ip);
    }
    save_config();
    return 0;
}

/* ---------------- config persistence ---------------- */
static void sanitize_field(char *s) {
    for (char *p = s; *p; p++)
        if (*p == '\t' || *p == '\n' || *p == '\r') *p = ' ';
}
/* Debounced config save (v01.32): accent/theme presses used to
   truncate + rewrite config.txt synchronously in the input
   handler (mkdir + many small writes on SD) before the next
   frame could draw, so cycling accent colors lagged/froze.
   save_config() now only marks dirty; the main loop flushes
   once, 600ms after the last change, as a single buffered
   write. Rapid presses coalesce into one write. */
static volatile int g_config_dirty = 0;
static volatile long long g_config_due_ms = 0;
static void save_config(void) {
    g_config_dirty = 1;
    g_config_due_ms = now_ms() + 600;
}
static void save_config_now(void) {
    g_config_dirty = 0;
    static char out[65536];
    int len = 0;
    char line[1024];
    /* Trailing auto_update + last_update_check fields (v01.18):
       older builds ignore them, older configs default ON/never. */
    int n = snprintf(line, sizeof(line),
                     "settings\t%d\t%d\t%d\t%d\t%d\t%d\t%lld\n",
                     g_theme, g_accent, g_animations, g_theme_speed,
                     g_lr_mode, g_auto_update, g_last_update_check);
    if (n > 0 && len + n < (int)sizeof(out)) {
        memcpy(out + len, line, n); len += n;
    }
    if (g_govee_key[0]) {
        sanitize_field(g_govee_key);
        n = snprintf(line, sizeof(line), "govee_key\t%s\n", g_govee_key);
        if (n > (int)sizeof(line)) n = sizeof(line);
        if (n > 0 && len + n < (int)sizeof(out)) {
            memcpy(out + len, line, n); len += n;
        }
    }
    /* Midea MSmartHome email + LAN token/key per device (v01.74).
       Password is never stored. */
    if (g_midea_email[0]) {
        sanitize_field(g_midea_email);
        n = snprintf(line, sizeof(line), "midea_email\t%s\n",
                     g_midea_email);
        if (n > (int)sizeof(line)) n = sizeof(line);
        if (n > 0 && len + n < (int)sizeof(out)) {
            memcpy(out + len, line, n); len += n;
        }
    }
    for (int i = 0; i < g_midea_ncred; i++) {
        n = snprintf(line, sizeof(line),
                     "midea_cred\t%llu\t%s\t%s\n",
                     g_midea_creds[i].devid,
                     g_midea_creds[i].token,
                     g_midea_creds[i].key);
        if (n > (int)sizeof(line)) n = sizeof(line);
        if (n > 0 && len + n < (int)sizeof(out)) {
            memcpy(out + len, line, n); len += n;
        }
    }
    for (int i = 0; i < g_ndevs; i++) {
        Device *d = &g_devs[i];
        if (d->platform < 0 || d->platform >= PL_COUNT) continue;
        sanitize_field(d->name); sanitize_field(d->room);
        sanitize_field(d->ip); sanitize_field(d->extra);
        sanitize_field(d->token); sanitize_field(d->mac);
        n = snprintf(line, sizeof(line),
            "device\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\n",
            PLATFORM_KEYS[d->platform], d->name, d->ip, d->room, d->extra,
            d->token, d->mac, d->assumed_on, d->brightness, d->r, d->g, d->b);
        if (n > (int)sizeof(line)) n = sizeof(line);
        if (n > 0 && len + n < (int)sizeof(out)) {
            memcpy(out + len, line, n); len += n;
        }
    }
    SceUID fd = sceIoOpen(CONFIG_PATH, SCE_O_WRONLY | SCE_O_CREAT |
                          SCE_O_TRUNC, 0666);
    if (fd < 0) {
        sceIoMkdir("ux0:data", 0777);
        sceIoMkdir(DATA_DIR, 0777);
        fd = sceIoOpen(CONFIG_PATH, SCE_O_WRONLY | SCE_O_CREAT |
                       SCE_O_TRUNC, 0666);
        if (fd < 0) return;
    }
    if (len > 0) sceIoWrite(fd, out, len);
    sceIoClose(fd);
}
static void config_pump(void) {
    if (g_config_dirty && now_ms() >= g_config_due_ms)
        save_config_now();
}
static int platform_from_key(const char *k) {
    for (int i = 0; i < PL_COUNT; i++)
        if (!strcmp(k, PLATFORM_KEYS[i])) return i;
    return -1;
}
static void load_config(void) {
    SceUID fd = sceIoOpen(CONFIG_PATH, SCE_O_RDONLY, 0);
    if (fd < 0) return;
    static char buf[65536];
    int total = 0, r;
    while (total < (int)sizeof(buf) - 1 &&
           (r = sceIoRead(fd, buf + total, sizeof(buf) - 1 - total)) > 0)
        total += r;
    buf[total] = 0;
    sceIoClose(fd);
    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\n", &saveptr); line;
         line = strtok_r(NULL, "\n", &saveptr)) {
        /* Manual tab split preserving empty fields: strtok_r would
           collapse consecutive tabs, shifting room/extra/token/mac
           whenever a field is blank (the common case). */
        char *f[16]; int nf = 0;
        f[nf++] = line;
        for (char *q = line; *q && nf < 16; q++) {
            if (*q == '\t') { *q = 0; f[nf++] = q + 1; }
        }
        if (nf >= 3 && !strcmp(f[0], "settings")) {
            g_theme = clampi(atoi(f[1]), 0, 2);
            g_accent = clampi(atoi(f[2]), 0, N_ACCENTS - 1);
            if (nf >= 4) g_animations = atoi(f[3]) ? 1 : 0;
            if (nf >= 5) g_theme_speed = clampi(atoi(f[4]), 0, 2);
            if (nf >= 6) g_lr_mode = clampi(atoi(f[5]), 0, 3);
            if (nf >= 7) g_auto_update = atoi(f[6]) ? 1 : 0;
            if (nf >= 8) g_last_update_check = atoll(f[7]);
        } else if (nf >= 2 && !strcmp(f[0], "govee_key")) {
            copy_str(g_govee_key, sizeof(g_govee_key), f[1]);
        } else if (nf >= 2 && !strcmp(f[0], "midea_email")) {
            copy_str(g_midea_email, sizeof(g_midea_email), f[1]);
        } else if (nf >= 4 && !strcmp(f[0], "midea_cred") &&
                   g_midea_ncred < MIDEA_MAX_CRED) {
            unsigned long long devid = strtoull(f[1], NULL, 10);
            int hex_ok = devid && f[2][0] && f[3][0] &&
                         !(strlen(f[2]) & 1) && !(strlen(f[3]) & 1);
            for (const char *q = f[2]; hex_ok && *q; q++)
                if (!isxdigit((unsigned char)*q)) hex_ok = 0;
            for (const char *q = f[3]; hex_ok && *q; q++)
                if (!isxdigit((unsigned char)*q)) hex_ok = 0;
            if (hex_ok) {
                MideaCred *c = &g_midea_creds[g_midea_ncred++];
                c->devid = devid;
                copy_str(c->token, sizeof(c->token), f[2]);
                copy_str(c->key, sizeof(c->key), f[3]);
            }
        } else if (nf >= 8 && !strcmp(f[0], "device") && g_ndevs < MAX_DEVICES) {
            int p = platform_from_key(f[1]);
            if (p < 0) continue;
            Device *d = &g_devs[g_ndevs];
            memset(d, 0, sizeof(*d));
            d->platform = p;
            d->kind = platform_is_tv(p) ? KIND_TV : KIND_LIGHT;
            copy_str(d->name, sizeof(d->name), f[2]);
            copy_str(d->ip, sizeof(d->ip), f[3]);
            copy_str(d->room, sizeof(d->room), f[4]);
            copy_str(d->extra, sizeof(d->extra), f[5]);
            copy_str(d->token, sizeof(d->token), f[6]);
            copy_str(d->mac, sizeof(d->mac), f[7]);
            d->assumed_on = nf > 8 ? atoi(f[8]) : 0;
            d->brightness = nf > 9 ? clampi(atoi(f[9]), 1, 100) : 100;
            d->r = nf > 10 ? atoi(f[10]) : 255;
            d->g = nf > 11 ? atoi(f[11]) : 255;
            d->b = nf > 12 ? atoi(f[12]) : 255;
            g_ndevs++;
        }
    }
}
static int add_device(int platform, const char *name, const char *ip,
                      const char *extra, const char *token) {
    if (g_ndevs >= MAX_DEVICES) { set_status("Device list full"); return -1; }
    Device *d = &g_devs[g_ndevs];
    memset(d, 0, sizeof(*d));
    d->platform = platform;
    d->kind = platform_is_tv(platform) ? KIND_TV : KIND_LIGHT;
    copy_str(d->name, sizeof(d->name), name);
    copy_str(d->ip, sizeof(d->ip), ip);
    copy_str(d->extra, sizeof(d->extra), extra ? extra : "");
    copy_str(d->token, sizeof(d->token), token ? token : "");
    d->brightness = 100; d->r = d->g = d->b = 255;
    int idx = g_ndevs++;
    /* learn MAC for WoL where cheap */
    if (platform == PL_ROKU) {
        char buf[4096]; int st = 0;
        if (http_request(ip, 8060, "GET", "/query/device-info", "",
                         buf, sizeof(buf), &st) > 0) {
            find_mac(http_body(buf), d->mac, sizeof(d->mac));
            char nm[64];
            if (json_str(http_body(buf), "user-device-name", nm, sizeof(nm)) && nm[0])
                copy_str(d->name, sizeof(d->name), nm);
            /* device-info is XML: <user-device-name>..</...> */
            const char *p = strstr(buf, "<user-device-name>");
            if (p) {
                p += 18;
                const char *e = strchr(p, '<');
                if (e && e > p) snprintf(d->name, sizeof(d->name), "%.*s", (int)(e - p), p);
            }
        }
    } else if (platform == PL_SAMSUNG) {
        char buf[4096]; int st = 0;
        if (http_request(ip, 8001, "GET", "/api/v2/", "",
                         buf, sizeof(buf), &st) > 0)
            find_mac(http_body(buf), d->mac, sizeof(d->mac));
    }
    save_config();
    set_status("Added %s", d->name);
    return idx;
}

/* ---------------- UI framework (immediate mode) ---------------- */
static vita2d_pgf *g_font = NULL;
enum Screen {
    SCR_HOME, SCR_ADD_PLATFORM, SCR_ADD_METHOD, SCR_FOUND,
    SCR_PAD, SCR_LIGHT, SCR_SETTINGS, SCR_EDIT, SCR_KEYBOARD, SCR_ABOUT,
    SCR_THEMES, SCR_SCENES, SCR_DIAG, SCR_GHOME, SCR_REPORT
};
static int g_screen = SCR_HOME;
static int g_focus = 0;          /* focused button id within screen list */
static int g_sel_dev = -1;       /* device open in pad/light/edit */
static int g_add_platform = PL_ROKU;
static char g_room_filter[32] = "";   /* "" = All */
static int g_scroll = 0;

/* ---- animation state (all time-based; vsync-paced by vita2d swap) ---- */
static int g_anim_screen = -1;
static long long g_screen_start = 0;
static int g_transition_dir = 1;
static long long g_room_start = 0;
static int g_press_id = -1, g_press_screen = -1;
static long long g_press_start = 0;
static int g_draw_dx = 0, g_draw_dy = 0;      /* whole-screen push offset */
static int g_local_dx = 0, g_local_dy = 0;    /* per-card/chip cascade offset */
static int g_local_alpha = 255;
static float clampf01(float v) { return v < 0 ? 0 : (v > 1 ? 1 : v); }
static float ease_out(float t) { t = clampf01(t); float u = 1 - t; return 1 - u * u * u; }
static unsigned int color_alpha(unsigned int c, int alpha) {
    int a = (int)((c >> 24) & 0xFF) * clampi(alpha, 0, 255) / 255;
    return (c & 0x00FFFFFFu) | ((unsigned int)a << 24);
}
static void drect(int x, int y, int w, int h, unsigned int color) {
    if (w <= 0 || h <= 0) return;
    vita2d_draw_rectangle(x + g_draw_dx + g_local_dx,
                          y + g_draw_dy + g_local_dy, w, h,
                          color_alpha(color, g_local_alpha));
}
static void dcircle(int x, int y, int r, unsigned int color) {
    if (r <= 0) return;
    vita2d_draw_fill_circle(x + g_draw_dx + g_local_dx,
                            y + g_draw_dy + g_local_dy, r,
                            color_alpha(color, g_local_alpha));
}
static int screen_depth(int scr) {
    switch (scr) {
    case SCR_HOME: return 0;
    case SCR_ADD_PLATFORM: case SCR_SETTINGS: case SCR_GHOME: return 1;
    case SCR_FOUND: case SCR_KEYBOARD: return 3;
    default: return 2;
    }
}
static float press_dip(int id) {
    if (!g_animations || id != g_press_id || g_screen != g_press_screen) return 0;
    float t = (float)(now_ms() - g_press_start) / 170.0f;
    if (t < 0 || t >= 1) return 0;
    return sinf(t * 3.14159265f);
}

/* buttons registered during draw; input uses previous frame's list */
typedef struct { int x, y, w, h, id; } Btn;
static Btn g_btns[128];
static int g_nbtns = 0;
static Btn g_prev_btns[128];
static int g_prev_nbtns = 0;
static void btn_reg(int x, int y, int w, int h, int id) {
    if (g_nbtns < 128) {
        g_btns[g_nbtns].x = x; g_btns[g_nbtns].y = y;
        g_btns[g_nbtns].w = w; g_btns[g_nbtns].h = h;
        g_btns[g_nbtns].id = id;
        g_nbtns++;
    }
}
static void rrect(int x, int y, int w, int h, int rad, unsigned int color) {
    drect(x + rad, y, w - 2 * rad, h, color);
    drect(x, y + rad, w, h - 2 * rad, color);
    dcircle(x + rad, y + rad, rad, color);
    dcircle(x + w - rad, y + rad, rad, color);
    dcircle(x + rad, y + h - rad, rad, color);
    dcircle(x + w - rad, y + h - rad, rad, color);
}
static void text_at(int x, int y, unsigned int color, float scale, const char *s) {
    if (g_font && s) vita2d_pgf_draw_text(g_font, x + g_draw_dx + g_local_dx,
        y + g_draw_dy + g_local_dy, color_alpha(color, g_local_alpha), scale, s);
}
static int text_w(float scale, const char *s) {
    if (!g_font || !s) return 0;
    return vita2d_pgf_text_width(g_font, scale, s);
}
static void text_center(int cx, int y, unsigned int color, float scale, const char *s) {
    text_at(cx - text_w(scale, s) / 2, y, color, scale, s);
}
/* draw a focusable button; id used for focus/touch; returns nothing */
static void rrect_outline(int x, int y, int w, int h, int rad,
                          int thick, unsigned int color, unsigned int inner) {
    rrect(x, y, w, h, rad, color);
    if (w > thick * 2 && h > thick * 2)
        rrect(x + thick, y + thick, w - thick * 2, h - thick * 2,
              rad > thick ? rad - thick : 1, inner);
}
static void ui_button(int x, int y, int w, int h, int id, const char *label,
                      int filled_accent) {
    Palette p = pal();
    int focused = (g_focus == id);
    float dip = press_dip(id);
    int inset = (int)(4 * dip);
    x += inset; y += inset; w -= inset * 2; h -= inset * 2;
    unsigned int bg = filled_accent ? accent() : (focused ? p.card2 : p.card);
    /* No separate bg rrect: rrect_outline's inner fill covers it.
       Saves a third of the vertices on button-heavy screens
       (keyboard/pad), which matters for the vita2d temp pool. */
    if (focused) {
        int pulse = g_animations ?
            190 + (int)(45 * sinf((float)now_ms() / 260.0f)) : 235;
        rrect_outline(x, y, w, h, 14, 3, color_alpha(accent(), pulse), bg);
    } else {
        rrect_outline(x, y, w, h, 14, 1, p.line, bg);
    }
    unsigned int ink = filled_accent ? RGBA8(0x08, 0x10, 0x08, 0xFF) : p.ink;
    if (filled_accent && g_theme == 2) ink = RGBA8(0xFF, 0xFF, 0xFF, 0xFF);
    float scale = h >= 64 ? 1.15f : 1.0f;
    text_center(x + w / 2, y + h / 2 + 8, ink, scale, label);
    btn_reg(x - inset, y - inset, w + inset * 2, h + inset * 2, id);
}

/* ---- Android-style pad widgets: drawn icons only, no emoji glyphs ---- */
enum PadIcon {
    PI_NONE, PI_POWER, PI_INPUT, PI_MUTE, PI_HOME, PI_BACK, PI_MENU,
    PI_INFO, PI_GUIDE, PI_REW, PI_PLAY, PI_PAUSE, PI_FF, PI_STOP,
    PI_SEARCH, PI_TYPE, PI_NUMBERS
};
static void draw_triangle(int cx, int cy, int size, int dir,
                          unsigned int color) {
    /* dir: 0 up, 1 down, 2 left, 3 right; scanline-filled */
    for (int i = 0; i <= size; i++) {
        int half = i * size / (size ? size : 1) / 2 + 1;
        if (dir == 0) drect(cx - half, cy + size / 2 - i, half * 2, 1, color);
        else if (dir == 1) drect(cx - half, cy - size / 2 + i, half * 2, 1, color);
        else if (dir == 2) drect(cx + size / 2 - i, cy - half, 1, half * 2, color);
        else drect(cx - size / 2 + i, cy - half, 1, half * 2, color);
    }
}
static void draw_pad_icon(int icon, int cx, int cy, unsigned int ink,
                          unsigned int bg) {
    switch (icon) {
    case PI_POWER:
        dcircle(cx, cy + 2, 10, ink); dcircle(cx, cy + 2, 7, bg);
        drect(cx - 2, cy - 12, 4, 13, ink);
        break;
    case PI_INPUT: /* arrow into a bracket, like Android input icon */
        drect(cx + 8, cy - 11, 3, 22, ink);
        drect(cx - 2, cy - 11, 13, 3, ink);
        drect(cx - 2, cy + 8, 13, 3, ink);
        drect(cx - 13, cy - 2, 15, 4, ink);
        draw_triangle(cx + 5, cy, 13, 3, ink);
        break;
    case PI_MUTE: /* speaker + x */
        drect(cx - 13, cy - 4, 6, 8, ink);
        draw_triangle(cx - 3, cy, 17, 3, ink);
        for (int i = 0; i < 11; i++) {
            drect(cx + 4 + i, cy - 6 + i, 3, 3, ink);
            drect(cx + 4 + i, cy + 4 - i, 3, 3, ink);
        }
        break;
    case PI_HOME:
        draw_triangle(cx, cy - 6, 15, 0, ink);
        drect(cx - 9, cy - 4, 18, 13, ink);
        drect(cx - 3, cy + 2, 6, 7, bg);
        break;
    case PI_BACK:
        drect(cx - 4, cy - 2, 17, 4, ink);
        draw_triangle(cx - 8, cy, 15, 2, ink);
        break;
    case PI_MENU:
        drect(cx - 11, cy - 9, 22, 3, ink);
        drect(cx - 11, cy - 1, 22, 3, ink);
        drect(cx - 11, cy + 7, 22, 3, ink);
        break;
    case PI_INFO:
        dcircle(cx, cy, 11, ink); dcircle(cx, cy, 8, bg);
        dcircle(cx, cy - 5, 2, ink);
        drect(cx - 2, cy - 1, 4, 8, ink);
        break;
    case PI_GUIDE:
        for (int r = 0; r < 3; r++) {
            drect(cx - 12, cy - 10 + r * 8, 7, 5, ink);
            drect(cx - 2, cy - 10 + r * 8, 14, 5, ink);
        }
        break;
    case PI_REW:
        draw_triangle(cx - 7, cy, 16, 2, ink);
        draw_triangle(cx + 7, cy, 16, 2, ink);
        break;
    case PI_FF:
        draw_triangle(cx - 7, cy, 16, 3, ink);
        draw_triangle(cx + 7, cy, 16, 3, ink);
        break;
    case PI_PLAY:
        draw_triangle(cx + 1, cy, 19, 3, ink);
        break;
    case PI_PAUSE:
        drect(cx - 9, cy - 10, 6, 20, ink);
        drect(cx + 3, cy - 10, 6, 20, ink);
        break;
    case PI_STOP:
        drect(cx - 9, cy - 9, 18, 18, ink);
        break;
    case PI_SEARCH:
        dcircle(cx - 3, cy - 3, 9, ink); dcircle(cx - 3, cy - 3, 6, bg);
        for (int i = 0; i < 9; i++) drect(cx + 3 + i, cy + 3 + i, 4, 4, ink);
        break;
    case PI_TYPE: /* keyboard */
        rrect_outline(cx - 14, cy - 9, 28, 18, 4, 2, ink, bg);
        for (int r = 0; r < 2; r++)
            for (int c = 0; c < 4; c++)
                drect(cx - 10 + c * 6, cy - 5 + r * 6, 3, 3, ink);
        drect(cx - 7, cy + 5, 14, 3, ink);
        break;
    case PI_NUMBERS:
        for (int r = 0; r < 3; r++)
            for (int c = 0; c < 3; c++)
                dcircle(cx - 9 + c * 9, cy - 9 + r * 9, 3, ink);
        break;
    default: break;
    }
}
/* style: 0 card, 1 red power, 2 accent filled */
static void pad_button(int x, int y, int w, int h, int id,
                       const char *label, int icon, int style) {
    Palette p = pal();
    int focused = (g_focus == id);
    int dip = (int)(3 * press_dip(id));
    x += dip; y += dip; w -= dip * 2; h -= dip * 2;
    unsigned int bg = style == 1 ? p.red :
                      style == 2 ? accent() :
                      focused ? p.card2 : p.card;
    unsigned int ink = style == 1 ? RGBA8(255,255,255,255) :
                       style == 2 ? RGBA8(8,16,8,255) : p.ink;
    if (style == 2 && g_theme == 2) ink = RGBA8(255,255,255,255);
    int rad = h / 2 < 16 ? h / 2 : 16;
    if (focused) {
        int pulse = g_animations ?
            205 + (int)(45 * sinf((float)now_ms() / 260.0f)) : 250;
        /* v01.68: outer glow + 4px ring; whole outline visible */
        rrect_outline(x - 3, y - 3, w + 6, h + 6, rad + 3, 2,
                      color_alpha(accent(), pulse / 3), bg);
        rrect_outline(x, y, w, h, rad, 4, color_alpha(accent(), pulse), bg);
    } else {
        rrect_outline(x, y, w, h, rad, 1, style ? bg : p.line, bg);
    }
    float scale = h >= 52 ? 1.08f : 0.98f;
    int tw = label ? text_w(scale, label) : 0;
    int total = tw + (icon != PI_NONE ? (label ? 42 : 0) : 0);
    int start = x + (w - total) / 2;
    if (icon != PI_NONE)
        draw_pad_icon(icon, label ? start + 14 : x + w / 2, y + h / 2, ink, bg);
    if (label)
        text_at(start + (icon != PI_NONE ? 42 : 0), y + h / 2 + 8,
                ink, scale, label);
    btn_reg(x - dip, y - dip, w + dip * 2, h + dip * 2, id);
}
/* Android VOL/CH rocker: one tall pill, + top, label middle, - bottom */
static void pad_rocker(int x, int y, int w, int h,
                       int up_id, int down_id, const char *label) {
    Palette p = pal();
    rrect_outline(x, y, w, h, 22, 1, p.line, p.card);
    int half = h / 2;
    int ids[2] = { up_id, down_id };
    for (int i = 0; i < 2; i++) {
        int by = y + i * half;
        int focused = (g_focus == ids[i]);
        int dip = (int)(3 * press_dip(ids[i]));
        if (focused) {
            int pulse = g_animations ?
                195 + (int)(45 * sinf((float)now_ms() / 260.0f)) : 240;
            rrect_outline(x + 3 + dip, by + 3 + dip,
                          w - 6 - dip * 2, half - 6 - dip * 2, 18, 3,
                          color_alpha(accent(), pulse), p.card2);
        }
        int cy = by + (i == 0 ? half / 2 - 12 : half / 2 + 14);
        drect(x + w / 2 - 11, cy - 2, 22, 5, p.ink);
        if (i == 0) drect(x + w / 2 - 2, cy - 11, 5, 22, p.ink);
        btn_reg(x, by, w, half, ids[i]);
    }
    drect(x + 14, y + half - 1, w - 28, 2, p.line);
    /* label sits on a card-colored pill so the divider doesn't strike through it */
    {
        int lw = text_w(0.95f, label) + 18;
        rrect(x + (w - lw) / 2, y + half - 13, lw, 26, 13, p.card);
    }
    text_center(x + w / 2, y + half + 8, p.sub, 0.95f, label);
}
/* Circular D-pad with OK center, Android geometry adapted to landscape */
static void pad_dpad(int cx, int cy, int r) {
    Palette p = pal();
    dcircle(cx, cy, r + 4, p.line);
    dcircle(cx, cy, r, p.card);
    dcircle(cx, cy, r - 14, p.card2);
    dcircle(cx, cy, r - 17, p.card);
    static const int dirs[4] = { 8, 12, 9, 11 }; /* up down left right ids */
    static const int tri[4] = { 0, 1, 2, 3 };
    static const int ox[4] = { 0, 0, -1, 1 };
    static const int oy[4] = { -1, 1, 0, 0 };
    for (int i = 0; i < 4; i++) {
        int ix = cx + ox[i] * (r - 34), iy = cy + oy[i] * (r - 34);
        int focused = (g_focus == dirs[i]);
        int dip = (int)(3 * press_dip(dirs[i]));
        if (focused) {
            int pulse = g_animations ?
                150 + (int)(55 * sinf((float)now_ms() / 260.0f)) : 205;
            dcircle(ix, iy, 30 - dip, color_alpha(accent(), pulse));
            dcircle(ix, iy, 27 - dip, p.card2);
        }
        draw_triangle(ix, iy, 24 - dip, tri[i],
                      focused ? accent() : p.ink);
    }
    /* touch/focus regions (registered before OK so OK wins the center) */
    btn_reg(cx - 44, cy - r, 88, r - 34, 8);          /* up */
    btn_reg(cx - 44, cy + 34, 88, r - 34, 12);        /* down */
    btn_reg(cx - r, cy - 44, r - 34, 88, 9);          /* left */
    btn_reg(cx + 34, cy - 44, r - 34, 88, 11);        /* right */
    int ok_focused = (g_focus == 10);
    int ok_dip = (int)(3 * press_dip(10));
    if (ok_focused) {
        int pulse = g_animations ?
            170 + (int)(55 * sinf((float)now_ms() / 260.0f)) : 225;
        dcircle(cx, cy, 43 - ok_dip, color_alpha(accent(), pulse));
    }
    dcircle(cx, cy, 39 - ok_dip, accent());
    unsigned int ok_ink = g_theme == 2 ? RGBA8(255,255,255,255)
                                       : RGBA8(8,16,8,255);
    text_center(cx, cy + 9, ok_ink, 1.25f, "OK");
    btn_reg(cx - 42, cy - 42, 84, 84, 10);
}
static int g_pad_numbers = 0; /* bottom panel: 0 streaming, 1 numbers */
static void draw_header(const char *title, const char *subtitle) {
    Palette p = pal();
    long long t = now_ms();
    int bob = g_animations ? (int)(2.0f * sinf((float)t / 520.0f)) : 0;
    /* hero glow + couch-buddy mark (drawn, no emoji glyphs) */
    if (g_animations)
        dcircle(52, 48 + bob, 34,
                color_alpha(accent(), 34 + (int)(18 * sinf((float)t / 420.0f))));
    dcircle(52, 48 + bob, 30, p.card2);
    dcircle(52, 48 + bob, 27, p.bg);
    rrect(38, 34 + bob, 28, 20, 6, accent());      /* couch back */
    rrect(34, 48 + bob, 36, 14, 6, accent());      /* couch seat */
    rrect(30, 42 + bob, 10, 18, 5, accent());      /* armrests */
    rrect(64, 42 + bob, 10, 18, 5, accent());
    rrect(47, 24 + bob, 10, 26, 4, p.ink);         /* remote */
    dcircle(52, 31 + bob, 3, p.red);               /* power dot */
    dcircle(52, 41 + bob, 3, accent());
    if (!strcmp(title, "Couch Commander")) {
        int title_w = text_w(1.7f, "Couch Commander");
        text_at(96, 46, p.ink, 1.7f, "Couch");
        text_at(96 + text_w(1.7f, "Couch "), 46, accent(), 1.7f, "Commander");
        if (g_screen == SCR_HOME) {
            /* Edition badge beside the home title, clear of the
               subtitle pill below and the screen's right edge. */
            int bx = 96 + title_w + 14;
            int bw = text_w(0.92f, "Vita edition") + 24;
            rrect(bx, 17, bw, 27, 13, p.card);
            rrect_outline(bx, 17, bw, 27, 13, 1, accent(), p.card);
            text_at(bx + 12, 37, accent(), 0.92f, "Vita edition");
        }
    } else {
        text_at(96, 46, p.ink, 1.7f, title);
    }
    if (subtitle) {
        int w = text_w(0.92f, subtitle) + 28;
        rrect(96, 56, w, 28, 14, p.card);
        rrect_outline(96, 56, w, 28, 14, 1, p.line, p.card);
        text_at(110, 76, p.sub, 0.92f, subtitle);
    }
    /* accent gradient rule under the hero */
    for (int i = 0; i < 24; i++)
        drect(32 + i * 12, 90, 12, 3,
              color_alpha(accent(), 255 - i * 9));
}
static void draw_footer(const char *hints) {
    Palette p = pal();
    /* Opaque footer band (unshifted) so hint text never ghosts over
       content above it during the push transition. */
    {
        int save_dx = g_draw_dx, save_dy = g_draw_dy;
        int save_lx = g_local_dx, save_ly = g_local_dy, save_a = g_local_alpha;
        g_draw_dx = g_draw_dy = g_local_dx = g_local_dy = 0; g_local_alpha = 255;
        drect(0, SCR_H - 42, SCR_W, 42, p.bg);
        g_draw_dx = save_dx; g_draw_dy = save_dy;
        g_local_dx = save_lx; g_local_dy = save_ly; g_local_alpha = save_a;
    }
    drect(0, SCR_H - 40, SCR_W, 1, p.line);
    text_center(SCR_W / 2, SCR_H - 14, p.sub, 0.9f, hints);
    if (g_status_ttl > 0 && g_status[0]) {
        int w = text_w(0.95f, g_status) + 36;
        rrect((SCR_W - w) / 2, SCR_H - 92, w, 40, 20, p.card2);
        text_center(SCR_W / 2, SCR_H - 66, p.ink, 0.95f, g_status);
    }
}
static void draw_scanning(const char *label, float frac, int found) {
    Palette p = pal();
    if (frac < 0) frac = 0;
    if (frac > 1) frac = 1;
    vita2d_set_clear_color(p.bg);
    vita2d_start_drawing();
    vita2d_clear_screen();
    /* Opaque full-screen background every frame: vita2d is double
       buffered and clear alone left the previous screen ghosting
       through translucent transition elements. */
    vita2d_draw_rectangle(0, 0, SCR_W, SCR_H, p.bg);
    draw_header("Couch Commander", "Discovering on your Wi-Fi");
    /* rotating dotted spinner + expanding pulse rings */
    {
        long long t = now_ms();
        float spin = g_animations ? (float)(t % 1100) / 1100.0f * 6.2831853f : 0;
        if (g_animations) {
            for (int ring = 0; ring < 2; ring++) {
                float ph = (float)((t + ring * 650) % 1300) / 1300.0f;
                int rr = 42 + (int)(34 * ph);
                int aa = (int)(110 * (1 - ph));
                for (int i = 0; i < 36; i++) {
                    float a = i * 6.2831853f / 36.0f;
                    dcircle(SCR_W / 2 + (int)(rr * cosf(a)),
                            158 + (int)(rr * sinf(a)), 2,
                            color_alpha(accent(), aa));
                }
            }
        }
        for (int i = 0; i < 12; i++) {
            float a = spin + i * 6.2831853f / 12.0f;
            int alpha = g_animations ? 45 + i * 18 : 180;
            dcircle(SCR_W / 2 + (int)(34 * cosf(a)),
                    158 + (int)(34 * sinf(a)), 3 + i / 5,
                    color_alpha(accent(), alpha));
        }
        dcircle(SCR_W / 2, 158, 7, accent());
    }
    text_center(SCR_W / 2, 232, p.ink, 1.3f, label);
    rrect(280, 252, 400, 16, 8, p.card2);
    if (frac > 0) {
        if (g_animations)
            rrect(276, 248, (int)(400 * frac) + 8, 24, 12,
                  color_alpha(accent(), 55));
        rrect(280, 252, (int)(400 * frac), 16, 8, accent());
    }
    char line[96];
    snprintf(line, sizeof(line), "%d found so far", found);
    text_center(SCR_W / 2, 306, accent(), 1.1f, line);
    for (int i = 0; i < g_nfound && i < 4; i++) {
        snprintf(line, sizeof(line), "%s  %s", g_found[i].name, g_found[i].ip);
        text_center(SCR_W / 2, 342 + i * 34, p.ink, 1.0f, line);
    }
    text_center(SCR_W / 2, 486, p.sub, 1.0f,
                "Same Wi-Fi, device on  -  Circle or tap cancels");
    vita2d_end_drawing();
    vita2d_swap_buffers();
}

/* input state */
typedef struct {
    unsigned int pressed;   /* newly pressed buttons */
    unsigned int held;
    int touch_x, touch_y, touch_tapped, touch_down, touch_released;
    int lstick_x, lstick_y, rstick_x, rstick_y; /* -1/0/1 with repeat */
} Input;
static unsigned int g_prev_buttons = 0;
static int g_touch_was_down = 0;
static int g_stick_cooldown = 0, g_rstick_cooldown = 0;
static Input poll_input(void) {
    Input in;
    memset(&in, 0, sizeof(in));
    SceCtrlData pad;
    memset(&pad, 0, sizeof(pad));
    sceCtrlPeekBufferPositive(0, &pad, 1);
    in.held = pad.buttons;
    in.pressed = pad.buttons & ~g_prev_buttons;
    g_prev_buttons = pad.buttons;
    /* v01.68: held D-pad repeats (delay, then steady). Before, only
       the initial press moved focus, so holding a direction on the
       TV pad felt stuck (Justin video: focus parked on Rew). */
    {
        static unsigned int dir_held = 0;
        static int dir_frames = 0;
        unsigned int dirs = pad.buttons & (SCE_CTRL_UP | SCE_CTRL_DOWN |
                                           SCE_CTRL_LEFT | SCE_CTRL_RIGHT);
        if (dirs && dirs == dir_held) {
            dir_frames++;
            if (dir_frames > 22 && dir_frames % 8 == 0)
                in.pressed |= dirs;
        } else { dir_held = dirs; dir_frames = 0; }
    }
    /* left stick navigate with repeat */
    int lx = pad.lx - 128, ly = pad.ly - 128;
    if (g_stick_cooldown > 0) g_stick_cooldown--;
    if (g_stick_cooldown == 0) {
        /* v01.68: dominant axis only. A diagonal push set BOTH
           axes and pad_focus_move took dx first, so pushing
           up-left from an edge button (Rew) moved nowhere. */
        if (abs(lx) >= abs(ly)) {
            if (lx < -70) in.lstick_x = -1;
            else if (lx > 70) in.lstick_x = 1;
        } else {
            if (ly < -70) in.lstick_y = -1;
            else if (ly > 70) in.lstick_y = 1;
        }
        if (in.lstick_x || in.lstick_y) g_stick_cooldown = 14;
    }
    int rx = pad.rx - 128, ry = pad.ry - 128;
    if (g_rstick_cooldown > 0) g_rstick_cooldown--;
    if (g_rstick_cooldown == 0) {
        if (abs(rx) >= abs(ry)) {
            if (rx < -70) in.rstick_x = -1;
            else if (rx > 70) in.rstick_x = 1;
        } else {
            if (ry < -70) in.rstick_y = -1;
            else if (ry > 70) in.rstick_y = 1;
        }
        if (in.rstick_x || in.rstick_y) g_rstick_cooldown = 16;
    }
    SceTouchData touch;
    memset(&touch, 0, sizeof(touch));
    sceTouchPeek(SCE_TOUCH_PORT_FRONT, &touch, 1);
    int down = touch.reportNum > 0;
    in.touch_down = down;
    if (down) {
        in.touch_x = touch.report[0].x / 2;
        in.touch_y = touch.report[0].y / 2;
        if (!g_touch_was_down) in.touch_tapped = 1;
    } else if (g_touch_was_down) {
        in.touch_released = 1;
    }
    g_touch_was_down = down;
    return in;
}
/* id of tapped button from previous frame, or -1 */
static int tapped_id(const Input *in) {
    if (!in->touch_tapped) return -1;
    for (int i = g_prev_nbtns - 1; i >= 0; i--) {
        Btn *b = &g_prev_btns[i];
        if (in->touch_x >= b->x && in->touch_x < b->x + b->w &&
            in->touch_y >= b->y && in->touch_y < b->y + b->h)
            return b->id;
    }
    return -1;
}
/* move focus within prev buttons by direction (nearest center) */
static void focus_move(int dx, int dy) {
    if (g_prev_nbtns == 0) return;
    Btn *cur = NULL;
    for (int i = 0; i < g_prev_nbtns; i++)
        if (g_prev_btns[i].id == g_focus) cur = &g_prev_btns[i];
    if (!cur) { g_focus = g_prev_btns[0].id; return; }
    int cx = cur->x + cur->w / 2, cy = cur->y + cur->h / 2;
    int best = -1; long long best_score = 1LL << 60;
    for (int i = 0; i < g_prev_nbtns; i++) {
        Btn *b = &g_prev_btns[i];
        if (b->id == g_focus) continue;
        int bx = b->x + b->w / 2, by = b->y + b->h / 2;
        int ddx = bx - cx, ddy = by - cy;
        if (dx > 0 && ddx <= 8) continue;
        if (dx < 0 && ddx >= -8) continue;
        if (dy > 0 && ddy <= 8) continue;
        if (dy < 0 && ddy >= -8) continue;
        long score = (long)(dx ? llabs(ddx) * 1 + llabs(ddy) * 3
                                : llabs(ddy) * 1 + llabs(ddx) * 3);
        if (score < best_score) { best_score = score; best = b->id; }
    }
    if (best >= 0) g_focus = best;
}

/* Update dialog input: while the panel is open it owns input
   (underlying screen buttons are inert).
   Notes modes (update available / up to date, v01.19):
   D-pad or left/right stick Up/Down scrolls the release notes
   one line, L/R triggers page through them, and a touch drag
   starting on the notes area scrolls with the finger.
   Left/Right cycles the buttons (Download VPK 900 / View URL
   901 / Later-or-Close 902; up-to-date has just 901/902).
   Cross or a button tap activates, Circle = Later/Close (from
   View URL it steps back to the notes it came from; during
   download it just hides the panel, the download keeps
   running). */
static int g_upd_touch_dragging = 0; /* finger down on the notes */
static int g_upd_touch_last_y = 0;
static int g_upd_touch_accum = 0;    /* sub-line drag remainder, px */
static void update_dialog_input(Input *in) {
    int notes_mode = g_upd_dialog_mode == UPD_DLG_OPTIONS ||
                     g_upd_dialog_mode == UPD_DLG_UPTODATE;
    /* Touch drag on the notes viewport scrolls (drag up = read
       further down). A tap there does nothing; button taps below
       the viewport still activate via tapped_id. */
    if (notes_mode && in->touch_tapped &&
        in->touch_x >= UPD_PANEL_X + 20 &&
        in->touch_x < UPD_PANEL_X + UPD_PANEL_W - 20 &&
        in->touch_y >= UPD_NOTES_TOP &&
        in->touch_y < UPD_NOTES_TOP + UPD_NOTES_VISIBLE * UPD_NOTES_LINE_H + 8) {
        g_upd_touch_dragging = 1;
        g_upd_touch_last_y = in->touch_y;
        g_upd_touch_accum = 0;
    }
    if (g_upd_touch_dragging) {
        if (in->touch_down) {
            g_upd_touch_accum += g_upd_touch_last_y - in->touch_y;
            g_upd_touch_last_y = in->touch_y;
            while (g_upd_touch_accum >= UPD_NOTES_LINE_H) {
                g_upd_scroll++;
                g_upd_touch_accum -= UPD_NOTES_LINE_H;
            }
            while (g_upd_touch_accum <= -UPD_NOTES_LINE_H) {
                g_upd_scroll--;
                g_upd_touch_accum += UPD_NOTES_LINE_H;
            }
            g_upd_scroll = clampi(g_upd_scroll, 0, update_scroll_max());
        } else {
            g_upd_touch_dragging = 0;
        }
    }
    int tap = g_upd_touch_dragging ? -1 : tapped_id(in);
    int activate = -1;
    if (tap >= 900 && tap <= 902) { g_focus = tap; activate = tap; }
    if (in->pressed & SCE_CTRL_CROSS) activate = g_focus;
    if (activate >= 900 && activate <= 902) {
        g_press_id = activate;
        g_press_screen = g_screen;
        g_press_start = now_ms();
    }
    int dx = 0, dy = 0;
    if (in->pressed & SCE_CTRL_LEFT) dx = -1;
    if (in->pressed & SCE_CTRL_RIGHT) dx = 1;
    if (in->pressed & SCE_CTRL_UP) dy = -1;
    if (in->pressed & SCE_CTRL_DOWN) dy = 1;
    /* Holding D-pad Up/Down keeps scrolling (350ms delay, then
       a line every 90ms) so long notes don't need mashing. */
    static long long hold_next_ms = 0;
    if (notes_mode && dy) {
        hold_next_ms = now_ms() + 350;
    } else if (notes_mode && !dy &&
               (in->held & (SCE_CTRL_UP | SCE_CTRL_DOWN)) &&
               now_ms() >= hold_next_ms) {
        dy = (in->held & SCE_CTRL_DOWN) ? 1 : -1;
        hold_next_ms = now_ms() + 90;
    }
    if (in->lstick_x) dx = in->lstick_x;
    if (in->lstick_y) dy = in->lstick_y;
    if (notes_mode) {
        if (dy) /* Up/Down scrolls the notes, not the buttons */
            g_upd_scroll = clampi(g_upd_scroll + dy, 0,
                                  update_scroll_max());
        if (in->rstick_y)
            g_upd_scroll = clampi(g_upd_scroll + in->rstick_y, 0,
                                  update_scroll_max());
        if (in->pressed & SCE_CTRL_LTRIGGER)
            g_upd_scroll = clampi(g_upd_scroll - UPD_NOTES_VISIBLE,
                                  0, update_scroll_max());
        if (in->pressed & SCE_CTRL_RTRIGGER)
            g_upd_scroll = clampi(g_upd_scroll + UPD_NOTES_VISIBLE,
                                  0, update_scroll_max());
        if (dx) {
            if (g_upd_dialog_mode == UPD_DLG_DONE) {
                g_focus = g_focus == 900 ? 902 : 900;
            } else if (g_upd_dialog_mode == UPD_DLG_OPTIONS) {
                int idx = clampi(g_focus - 900, 0, 2);
                idx = (idx + dx + 3) % 3;
                g_focus = 900 + idx;
            } else { /* up to date: View URL / Close only */
                g_focus = g_focus == 901 ? 902 : 901;
            }
        }
    }
    if (!notes_mode && dx && g_upd_dialog_mode == UPD_DLG_DONE)
        g_focus = g_focus == 900 ? 902 : 900;
    if (in->pressed & SCE_CTRL_CIRCLE) {
        if (g_upd_dialog_mode == UPD_DLG_URL) {
            g_upd_dialog_mode = g_upd_url_return;
            g_focus = 901;
        } else {
            update_dialog_close(); /* Later / Close */
        }
        return;
    }
    if (activate < 900 || activate > 902) return;
    switch (g_upd_dialog_mode) {
    case UPD_DLG_OPTIONS:
        if (activate == 900) update_download_start();
        else if (activate == 901) {
            g_upd_url_return = UPD_DLG_OPTIONS;
            g_upd_dialog_mode = UPD_DLG_URL;
            g_focus = 902;
        } else update_dialog_close();
        break;
    case UPD_DLG_UPTODATE:
        if (activate == 901) {
            g_upd_url_return = UPD_DLG_UPTODATE;
            g_upd_dialog_mode = UPD_DLG_URL;
            g_focus = 902;
        } else update_dialog_close();
        break;
    case UPD_DLG_URL:
        g_upd_dialog_mode = g_upd_url_return;
        g_focus = 901;
        break;
    case UPD_DLG_DONE:
        if (activate == 900) update_install_start();
        else update_dialog_close();
        break;
    default: /* progress/installing (Later) / installed (Close) */
        update_dialog_close();
        break;
    }
}

/* ---------------- on-screen keyboard ---------------- */
enum KbPurpose {
    KB_MANUAL_IP, KB_MANUAL_NAME, KB_RENAME, KB_ROOM, KB_MAC,
    KB_SEARCH, KB_TYPE, KB_EXTRA, KB_TOKEN, KB_GOVEE_KEY,
    KB_MIDEA_EMAIL, KB_MIDEA_PASS
};
static int g_kb_purpose = KB_MANUAL_IP;
static char g_kb_buf[160] = "";
static char g_kb_title[96] = "";
static int g_kb_return = SCR_HOME;
static int g_kb_numeric = 0;
static int g_kb_frame_logged = 0;
static void kb_done(void); /* fwd: IME result lands here */

/* ---- Vita system IME keyboard (sceImeDialog) ----
 * Justin asked for the Vita's regular keyboard instead of the in-app
 * one. The in-app keyboard stays ONLY as a fallback if IME init
 * fails. While the dialog is open the main loop keeps drawing the
 * underlying screen and calls vita2d_common_dialog_update() between
 * vita2d_end_drawing() and vita2d_swap_buffers() each frame, which
 * is what composites the system dialog over our frame. */
static int g_ime_active = 0;
static int g_ime_module_loaded = 0;
static SceWChar16 g_ime_title[SCE_IME_DIALOG_MAX_TITLE_LENGTH];
static SceWChar16 g_ime_initial[512];
static SceWChar16 g_ime_input[512];

/* UTF-8 -> UTF-16 (with surrogate pairs), NUL-terminated, cap units. */
static void utf8_to_utf16(const char *src, SceWChar16 *dst, int cap) {
    int o = 0;
    const unsigned char *p = (const unsigned char *)(src ? src : "");
    while (*p && o < cap - 1) {
        unsigned int cp;
        if (*p < 0x80) { cp = *p++; }
        else if ((*p & 0xE0) == 0xC0 && (p[1] & 0xC0) == 0x80) {
            cp = ((*p & 0x1F) << 6) | (p[1] & 0x3F); p += 2;
        } else if ((*p & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 &&
                   (p[2] & 0xC0) == 0x80) {
            cp = ((*p & 0x0F) << 12) | ((p[1] & 0x3F) << 6) | (p[2] & 0x3F);
            p += 3;
        } else if ((*p & 0xF8) == 0xF0 && (p[1] & 0xC0) == 0x80 &&
                   (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
            cp = ((*p & 0x07) << 18) | ((p[1] & 0x3F) << 12) |
                 ((p[2] & 0x3F) << 6) | (p[3] & 0x3F);
            p += 4;
        } else { cp = '?'; p++; }
        if (cp >= 0x10000) {
            if (o >= cap - 2) break;
            cp -= 0x10000;
            dst[o++] = (SceWChar16)(0xD800 + (cp >> 10));
            dst[o++] = (SceWChar16)(0xDC00 + (cp & 0x3FF));
        } else dst[o++] = (SceWChar16)cp;
    }
    dst[o] = 0;
}
/* UTF-16 -> UTF-8, NUL-terminated, cap bytes. */
static void utf16_to_utf8(const SceWChar16 *src, char *dst, int cap) {
    int o = 0;
    for (int i = 0; src && src[i] && o < cap - 1; i++) {
        unsigned int cp = src[i];
        if (cp >= 0xD800 && cp <= 0xDBFF &&
            src[i + 1] >= 0xDC00 && src[i + 1] <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (src[i + 1] - 0xDC00);
            i++;
        }
        char enc[4]; int n;
        if (cp < 0x80) { enc[0] = (char)cp; n = 1; }
        else if (cp < 0x800) {
            enc[0] = (char)(0xC0 | (cp >> 6));
            enc[1] = (char)(0x80 | (cp & 0x3F)); n = 2;
        } else if (cp < 0x10000) {
            enc[0] = (char)(0xE0 | (cp >> 12));
            enc[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
            enc[2] = (char)(0x80 | (cp & 0x3F)); n = 3;
        } else {
            enc[0] = (char)(0xF0 | (cp >> 18));
            enc[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
            enc[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
            enc[3] = (char)(0x80 | (cp & 0x3F)); n = 4;
        }
        if (o + n > cap - 1) break;
        memcpy(dst + o, enc, n); o += n;
    }
    dst[o] = 0;
}

/* Per-purpose IME flavour: max length mirrors the destination field. */
static int ime_max_len(int purpose) {
    switch (purpose) {
    case KB_MANUAL_IP: return 47;
    case KB_MANUAL_NAME: case KB_RENAME: case KB_EXTRA: return 63;
    case KB_ROOM: return 31;
    case KB_MAC: return 23;
    case KB_MIDEA_EMAIL: return 96;
    case KB_MIDEA_PASS: return 64;
    default: return 159; /* KB_TOKEN / KB_SEARCH / KB_TYPE */
    }
}
static int ime_try_open(void) {
    if (!g_ime_module_loaded) {
        int mr = sceSysmoduleLoadModule(SCE_SYSMODULE_IME);
        boot_log("ime sysmodule load: 0x%08x", mr);
        if (mr < 0 && mr != SCE_SYSMODULE_LOADED) return mr;
        SceCommonDialogConfigParam cfg;
        sceCommonDialogConfigParamInit(&cfg);
        int cr = sceCommonDialogSetConfigParam(&cfg);
        boot_log("ime common dialog config: 0x%08x", cr);
        g_ime_module_loaded = 1;
    }
    utf8_to_utf16(g_kb_title, g_ime_title,
                  SCE_IME_DIALOG_MAX_TITLE_LENGTH);
    utf8_to_utf16(g_kb_buf, g_ime_initial, 512);
    utf8_to_utf16(g_kb_buf, g_ime_input, 512);
    SceImeDialogParam param;
    sceImeDialogParamInit(&param);
    param.supportedLanguages = SCE_IME_LANGUAGE_ENGLISH;
    param.languagesForced = SCE_FALSE;
    param.type = g_kb_numeric ? SCE_IME_TYPE_EXTENDED_NUMBER
               : (g_kb_purpose == KB_MAC || g_kb_purpose == KB_TOKEN ||
                  g_kb_purpose == KB_EXTRA || g_kb_purpose == KB_GOVEE_KEY ||
                  g_kb_purpose == KB_MIDEA_EMAIL ||
                  g_kb_purpose == KB_MIDEA_PASS)
                     ? SCE_IME_TYPE_BASIC_LATIN
                     : SCE_IME_TYPE_DEFAULT;
    param.option = (g_kb_numeric || g_kb_purpose == KB_MAC ||
                    g_kb_purpose == KB_TOKEN || g_kb_purpose == KB_EXTRA ||
                    g_kb_purpose == KB_GOVEE_KEY ||
                    g_kb_purpose == KB_MIDEA_EMAIL ||
                    g_kb_purpose == KB_MIDEA_PASS)
                       ? (SCE_IME_OPTION_NO_AUTO_CAPITALIZATION |
                          SCE_IME_OPTION_NO_ASSISTANCE)
                       : 0;
    param.dialogMode = SCE_IME_DIALOG_DIALOG_MODE_WITH_CANCEL;
    param.textBoxMode = SCE_IME_DIALOG_TEXTBOX_MODE_WITH_CLEAR;
    param.title = g_ime_title;
    param.maxTextLength = (SceUInt32)ime_max_len(g_kb_purpose);
    param.initialText = g_ime_initial;
    param.inputTextBuffer = g_ime_input;
    param.enterLabel = g_kb_purpose == KB_SEARCH ? SCE_IME_ENTER_LABEL_SEARCH
                     : g_kb_purpose == KB_TYPE   ? SCE_IME_ENTER_LABEL_SEND
                                                 : SCE_IME_ENTER_LABEL_DEFAULT;
    int r = sceImeDialogInit(&param);
    boot_log("ime dialog init purpose=%d type=%u max=%u: 0x%08x",
             g_kb_purpose, param.type, param.maxTextLength, r);
    return r;
}
/* Called every frame while the dialog is up (input is gated off). */
static void ime_poll(void) {
    SceCommonDialogStatus st = sceImeDialogGetStatus();
    if (st != SCE_COMMON_DIALOG_STATUS_FINISHED) return;
    SceImeDialogResult res;
    memset(&res, 0, sizeof(res));
    int gr = sceImeDialogGetResult(&res);
    int tr = sceImeDialogTerm();
    g_ime_active = 0;
    boot_log("ime finished getresult=0x%08x result=%d button=%d term=0x%08x",
             gr, res.result, res.button, tr);
    if (res.button == SCE_IME_DIALOG_BUTTON_ENTER &&
        res.result == SCE_COMMON_DIALOG_RESULT_OK) {
        utf16_to_utf8(g_ime_input, g_kb_buf, sizeof(g_kb_buf));
        boot_log("ime enter buflen=%d", (int)strlen(g_kb_buf));
        kb_done(); /* may chain-open the next IME (IP -> name) */
    } else {
        boot_log("ime cancelled, back to screen %d", g_kb_return);
        g_screen = g_kb_return;
    }
}

static void kb_open(int purpose, const char *title, const char *initial,
                    int numeric, int return_screen) {
    g_kb_purpose = purpose;
    copy_str(g_kb_title, sizeof(g_kb_title), title);
    copy_str(g_kb_buf, sizeof(g_kb_buf), initial ? initial : "");
    g_kb_numeric = numeric;
    g_kb_return = return_screen;
    g_screen = SCR_KEYBOARD;
    g_focus = 0;
    g_kb_frame_logged = 0;
    boot_log("kb_open purpose=%d title='%s' sel=%d ndevs=%d buflen=%d numeric=%d return=%d",
             purpose, g_kb_title, g_sel_dev, g_ndevs,
             (int)strlen(g_kb_buf), numeric, return_screen);
    /* System keyboard first; in-app keyboard only if IME init fails. */
    g_ime_active = (ime_try_open() >= 0);
    if (!g_ime_active)
        boot_log("ime unavailable, falling back to in-app keyboard");
}
static char g_manual_ip[48] = "";
static int sel_valid(void) { return g_sel_dev >= 0 && g_sel_dev < g_ndevs; }
static void kb_done(void) {
    boot_log("kb_done purpose=%d sel=%d ndevs=%d buflen=%d",
             g_kb_purpose, g_sel_dev, g_ndevs, (int)strlen(g_kb_buf));
    char *b = g_kb_buf;
    while (*b == ' ') b++;
    switch (g_kb_purpose) {
    case KB_MANUAL_IP:
        copy_str(g_manual_ip, sizeof(g_manual_ip), b);
        kb_open(KB_MANUAL_NAME, "Device name", PLATFORM_NAMES[g_add_platform],
                0, SCR_ADD_METHOD);
        return;
    case KB_MANUAL_NAME: {
        int idx = add_device(g_add_platform, b[0] ? b : PLATFORM_NAMES[g_add_platform],
                             g_manual_ip, "", "");
        if (idx >= 0) {
            g_sel_dev = idx;
            g_screen = g_devs[idx].kind == KIND_TV ? SCR_PAD : SCR_LIGHT;
            if (g_devs[idx].platform == PL_LG || g_devs[idx].platform == PL_SAMSUNG)
                session_open(idx);
            if (platform_is_adb(g_devs[idx].platform))
                pair_device(idx);
            g_focus = 0;
        } else g_screen = SCR_HOME;
        return;
    }
    case KB_RENAME:
        if (sel_valid() && b[0]) copy_str(g_devs[g_sel_dev].name, sizeof(g_devs[g_sel_dev].name), b);
        save_config();
        boot_log("rename saved sel=%d name='%s'",
                 g_sel_dev, sel_valid() ? g_devs[g_sel_dev].name : "(invalid)");
        g_screen = SCR_EDIT; return;
    case KB_ROOM:
        if (sel_valid()) copy_str(g_devs[g_sel_dev].room, sizeof(g_devs[g_sel_dev].room), b);
        save_config(); g_screen = SCR_EDIT; return;
    case KB_MAC:
        if (sel_valid()) copy_str(g_devs[g_sel_dev].mac, sizeof(g_devs[g_sel_dev].mac), b);
        save_config(); g_screen = SCR_EDIT; return;
    case KB_EXTRA:
        if (sel_valid()) copy_str(g_devs[g_sel_dev].extra, sizeof(g_devs[g_sel_dev].extra), b);
        save_config(); g_screen = SCR_EDIT; return;
    case KB_TOKEN:
        if (sel_valid()) copy_str(g_devs[g_sel_dev].token, sizeof(g_devs[g_sel_dev].token), b);
        save_config(); g_screen = SCR_EDIT; return;
    case KB_SEARCH:
        if (sel_valid() && b[0]) tv_search_title(g_sel_dev, b);
        g_screen = SCR_PAD; return;
    case KB_TYPE:
        if (sel_valid() && b[0]) tv_type_text(g_sel_dev, b);
        g_screen = SCR_PAD; return;
    case KB_GOVEE_KEY: {
        /* Trim whitespace; blank keeps the saved key (Square clears).
           Never log the key itself, only its length. */
        char *e = b + strlen(b);
        while (e > b && (e[-1] == ' ' || e[-1] == '\t' ||
                         e[-1] == '\r' || e[-1] == '\n')) *--e = 0;
        if (b[0]) {
            copy_str(g_govee_key, sizeof(g_govee_key), b);
            save_config();
            boot_log("govee api key saved len=%d", (int)strlen(g_govee_key));
            set_status("Govee API key saved - tap Test Govee key");
        } else {
            set_status(g_govee_key[0]
                ? "Key unchanged (Square on key row clears it)"
                : "No key entered");
        }
        g_screen = SCR_SETTINGS; g_focus = 4; return;
    }
    case KB_MIDEA_EMAIL: {
        /* Chain to password; email kept only in pending buffer
           until sign-in succeeds. */
        char *e = b + strlen(b);
        while (e > b && (e[-1] == ' ' || e[-1] == '\t')) *--e = 0;
        if (!strchr(b, '@')) {
            set_status("Enter the MSmartHome account email");
            g_screen = SCR_GHOME; g_focus = 501; return;
        }
        copy_str(g_midea_pending_email,
                 sizeof(g_midea_pending_email), b);
        kb_open(KB_MIDEA_PASS, "MSmartHome password", "", 0,
                SCR_GHOME);
        return;
    }
    case KB_MIDEA_PASS: {
        int idx = g_midea_pending_idx;
        g_screen = SCR_GHOME;
        g_focus = idx >= 0 ? 601 + idx * 10 : 501;
        /* Blocking sign-in + link (seconds, status shown); the
           password buffer is wiped immediately after. */
        midea_signin_do(g_midea_pending_email, b, idx);
        memset(g_kb_buf, 0, sizeof(g_kb_buf));
        g_midea_pending_idx = -1;
        g_midea_pending_email[0] = 0;
        return;
    }
    }
    g_screen = g_kb_return;
}
/* Start MSmartHome sign-in from a humidifier card (idx) or the
   tab header (-1: link the first FD/A1 card found, if any). */
static void midea_begin_signin(int idx) {
    if (idx < 0)
        for (int i = 0; i < g_ngh; i++)
            if ((g_gh[i].mtype == 0xFD || g_gh[i].mtype == 0xA1) &&
                g_gh[i].devid) {
                idx = i;
                break;
            }
    g_midea_pending_idx = idx;
    kb_open(KB_MIDEA_EMAIL, "MSmartHome email",
            g_midea_email, 0, SCR_GHOME);
}

/* ---------------- screens ---------------- */
static int vis_devs[MAX_DEVICES];
static int n_vis = 0;
static void collect_rooms(char rooms[][32], int *n_rooms) {
    *n_rooms = 0;
    for (int i = 0; i < g_ndevs; i++) {
        if (!g_devs[i].room[0]) continue;
        int seen = 0;
        for (int j = 0; j < *n_rooms; j++)
            if (!strcmp(rooms[j], g_devs[i].room)) seen = 1;
        if (!seen && *n_rooms < 12)
            copy_str(rooms[(*n_rooms)++], 32, g_devs[i].room);
    }
}
static void draw_gh_house(int cx, int cy) {
    draw_triangle(cx, cy - 9, 13, 0, RGBA8(0x42,0x85,0xF4,0xFF));
    drect(cx - 10, cy - 4, 7, 13, RGBA8(0xEA,0x43,0x35,0xFF));
    drect(cx - 3, cy - 4, 7, 13, RGBA8(0xFB,0xBC,0x05,0xFF));
    drect(cx + 4, cy - 4, 7, 13, RGBA8(0x34,0xA8,0x53,0xFF));
}
static void draw_home(void) {
    Palette p = pal();
    char sub[128];
    net_refresh_ip();
    snprintf(sub, sizeof(sub), "Universal Remote  -  %s",
             g_local_ip[0] ? g_local_ip : "Wi-Fi not connected");
    draw_header("Couch Commander", sub);
    /* room chips */
    static char rooms[12][32];
    int n_rooms; collect_rooms(rooms, &n_rooms);
    int x = 32, y = 102;
    int all_sel = g_room_filter[0] == 0;
    long long chip_base = g_room_start > g_screen_start ?
                          g_room_start : g_screen_start;
    for (int ci = -1; ci < n_rooms; ci++) {
        const char *name = ci < 0 ? "All" : rooms[ci];
        int sel = ci < 0 ? all_sel : !strcmp(g_room_filter, rooms[ci]);
        int id = ci < 0 ? 100 : 101 + ci;
        int w = text_w(1.0f, name) + 44;
        float ct = g_animations ?
            ease_out((float)(now_ms() - chip_base - (ci + 1) * 45) / 300.0f) : 1;
        g_local_dx = 0;
        g_local_dy = (int)(14 * (1 - ct));
        g_local_alpha = 90 + (int)(165 * ct);
        unsigned int chip_bg = sel ? accent() : p.card;
        rrect(x, y, w, 44, 22, chip_bg);
        rrect_outline(x, y, w, 44, 22, g_focus == id ? 3 : 1,
                      g_focus == id ? accent() : p.line, chip_bg);
        text_center(x + w / 2, y + 29,
                    sel ? RGBA8(8,16,8,255) : p.ink, 1.0f, name);
        g_local_dx = g_local_dy = 0; g_local_alpha = 255;
        btn_reg(x, y, w, 44, id);
        x += w + 12;
        if (x > SCR_W - 500) break; /* leave room for Google Home */
    }
    /* Google Home entry: its own pill, four-color house + name,
       like Android v7.30. Local Cast/Matter, no sign-in. */
    {
        int gx = SCR_W - 262, gy = 102, gw = 230, gh = 44;
        int focused = (g_focus == 401);
        rrect(gx, gy, gw, gh, 22, focused ? p.card2 : p.card);
        rrect_outline(gx, gy, gw, gh, 22, focused ? 3 : 1,
                      focused ? accent() : p.line,
                      focused ? p.card2 : p.card);
        /* drawn house: blue roof, red/yellow/green walls */
        draw_gh_house(gx + 26, gy + 22);
        text_at(gx + 48, gy + 30, p.ink, 1.05f, "Google Home");
        btn_reg(gx, gy, gw, gh, 401);
    }
    /* device cards */
    n_vis = 0;
    for (int i = 0; i < g_ndevs; i++)
        if (!g_room_filter[0] || !strcmp(g_devs[i].room, g_room_filter))
            vis_devs[n_vis++] = i;
    int cy = 164;
    int row_h = 86;
    int max_rows = 3;
    if (g_scroll > n_vis - max_rows) g_scroll = n_vis > max_rows ? n_vis - max_rows : 0;
    if (g_scroll < 0) g_scroll = 0;
    if (n_vis == 0) {
        text_center(SCR_W / 2, 260, p.ink, 1.35f,
                    g_ndevs == 0 ? "No devices yet" : "No devices in this room");
        text_center(SCR_W / 2, 300, p.sub, 1.05f,
                    "Press Square to add a Smart TV or smart light");
        ui_button(SCR_W / 2 - 160, 330, 320, 64, 400, "+ Add device", 1);
    }
    for (int row = 0; row < max_rows && g_scroll + row < n_vis; row++) {
        int idx = vis_devs[g_scroll + row];
        Device *d = &g_devs[idx];
        int cx = 32, cw = SCR_W - 64;
        int focused = (g_focus == 200 + idx);
        int power_focused = (g_focus == 300 + idx);
        long long card_base = g_room_start > g_screen_start ?
                              g_room_start : g_screen_start;
        float ct = g_animations ?
            ease_out((float)(now_ms() - card_base - row * 70) / 360.0f) : 1;
        g_local_dx = 0;
        g_local_dy = (int)(22 * (1 - ct));
        g_local_alpha = 70 + (int)(185 * ct);
        int dip = (int)(3 * press_dip(200 + idx));
        unsigned int card_bg = focused ? p.card2 : p.card;
        rrect(cx + dip, cy + dip, cw - dip * 2, row_h - 12 - dip * 2,
              18, card_bg);
        rrect_outline(cx + dip, cy + dip, cw - dip * 2,
                      row_h - 12 - dip * 2, 18, focused ? 3 : 1,
                      focused ? accent() : p.line, card_bg);
        /* type icon tile */
        rrect(cx + 16, cy + 12, 52, 52, 12, p.card2);
        rrect_outline(cx + 16, cy + 12, 52, 52, 12, 1, p.line, p.card2);
        if (d->kind == KIND_TV) {
            drect(cx + 26, cy + 24, 32, 22, accent());
            drect(cx + 30, cy + 28, 24, 14, p.card2);
            drect(cx + 38, cy + 50, 8, 4, accent());
        } else {
            dcircle(cx + 42, cy + 34, 13, accent());
            drect(cx + 36, cy + 48, 12, 5, accent());
            drect(cx + 36, cy + 55, 12, 4, accent());
        }
        text_at(cx + 88, cy + 36, p.ink, 1.3f, d->name);
        char meta[192];
        int theme_playing = (g_anim_theme >= 0 && g_anim_dev == idx);
        snprintf(meta, sizeof(meta), "%s%s%s%s",
                 PLATFORM_NAMES[d->platform],
                 d->room[0] ? "  -  " : "", d->room,
                 theme_playing ? "  -  theme playing" :
                 d->power_state == PWR_ON ? "  -  On" :
                 d->power_state == PWR_OFF ? "  -  Off" :
                 d->power_state == PWR_NO_REPLY ? "  -  No reply" :
                 "  -  Checking...");
        text_at(cx + 88, cy + 62, p.sub, 0.95f, meta);
        /* power button with breathing glow when on / press flash */
        int px = cx + cw - 62, py = cy + 10, pr = 27;
        /* Power state colors are FIXED, never the accent: green on /
           red off / amber no reply / grey checking. (On used to be
           accent(), so with a blue accent an active Roku showed a
           confusing blue power button.) */
        unsigned int power_c = d->power_state == PWR_ON ? RGBA8(0x35,0xD6,0x5A,0xFF)
            : d->power_state == PWR_OFF ? RGBA8(0xFF,0x2D,0x2D,0xFF)
            : d->power_state == PWR_NO_REPLY ? RGBA8(0xFF,0xB0,0x2E,0xFF)
            : RGBA8(0x8A,0x8F,0x98,0xFF);
        float pdip = press_dip(300 + idx);
        if (g_animations && ((d->power_known && d->assumed_on) || pdip > 0)) {
            int pulse = 42 + (int)(24 * sinf((float)now_ms() / 380.0f)) +
                        (int)(90 * pdip);
            dcircle(px + pr, py + pr, pr + 8 + (int)(5 * pdip),
                    color_alpha(power_c, pulse));
            dcircle(px + pr, py + pr, pr + 4,
                    color_alpha(power_c, pulse / 2));
        }
        pr -= (int)(3 * pdip);
        if (power_focused) {
            /* D-pad focus ring: unmistakable even on green/red power */
            int pulse = g_animations ?
                205 + (int)(50 * sinf((float)now_ms() / 260.0f)) : 255;
            /* White ring: distinct from every state color and from
               any accent (blue/green/red accents included). */
            dcircle(px + 27, py + 27, pr + 9, color_alpha(RGBA8(255,255,255,255), pulse));
            dcircle(px + 27, py + 27, pr + 5, card_bg);
        }
        dcircle(px + 27, py + 27, pr, power_c);
        /* power glyph: ring + stem */
        dcircle(px + 27, py + 30, 11, RGBA8(255,255,255,255));
        dcircle(px + 27, py + 30, 8, power_c);
        drect(px + 25, py + 12, 5, 16, RGBA8(255,255,255,255));
        g_local_dx = g_local_dy = 0; g_local_alpha = 255;
        btn_reg(cx, cy, cw - 84, row_h - 12, 200 + idx);
        btn_reg(px, py, 54, 54, 300 + idx);
        cy += row_h;
    }
    if (n_vis > max_rows) {
        char s[64];
        snprintf(s, sizeof(s), "%d-%d of %d  (left stick scrolls)",
                 g_scroll + 1, g_scroll + max_rows < n_vis ? g_scroll + max_rows : n_vis, n_vis);
        text_center(SCR_W / 2, cy + 24, p.sub, 0.9f, s);
    }
    draw_footer(g_focus >= 300 && g_focus < 300 + MAX_DEVICES
        ? "Cross Power on/off   Left Device   Up/Down More power buttons   Triangle Edit"
        : g_anim_theme >= 0 && (g_focus == 200 + g_anim_dev ||
                                 g_focus == 300 + g_anim_dev)
        ? "Cross Open   Right Power   Square Add   Triangle Stop theme (freeze)   Start Settings"
        : "Cross Open   Right Power   Square Add   Triangle Edit   Select Refresh   Start Settings");
}
static void home_activate(int id) {
    static char rooms[12][32];
    int n_rooms; collect_rooms(rooms, &n_rooms);
    if (id == 100) { g_room_filter[0] = 0; g_scroll = 0; g_room_start = now_ms(); }
    else if (id >= 101 && id < 101 + n_rooms) {
        copy_str(g_room_filter, sizeof(g_room_filter), rooms[id - 101]);
        g_scroll = 0; g_room_start = now_ms();
    } else if (id >= 200 && id < 200 + MAX_DEVICES) {
        int idx = id - 200;
        if (idx < g_ndevs) {
            g_sel_dev = idx;
            g_screen = g_devs[idx].kind == KIND_TV ? SCR_PAD : SCR_LIGHT;
            g_focus = g_devs[idx].kind == KIND_TV ? 10 : 0; /* OK, not Power */
            if (g_devs[idx].platform == PL_LG || g_devs[idx].platform == PL_SAMSUNG)
                session_open(idx);
            if (platform_is_adb(g_devs[idx].platform) &&
                !(g_adb_dev == idx && g_adb_sock >= 0))
                adb_connect(idx);
        }
    } else if (id >= 300 && id < 300 + MAX_DEVICES) {
        int idx = id - 300;
        if (idx < g_ndevs) {
            if (g_devs[idx].kind == KIND_TV) tv_power_toggle(idx);
            else light_power_toggle(idx);
        }
    } else if (id == 400) {
        g_screen = SCR_ADD_PLATFORM; g_focus = 0;
    } else if (id == 401) {
        g_screen = SCR_GHOME; g_focus = 500;
        /* v01.67: do NOT scan here -- gh_scan blocks, and the
           last drawn frame is still HOME, so tapping the pill
           looked like a frozen home screen. Main loop runs it
           after the Google Home screen has drawn once. */
        if (g_ngh == 0) g_gh_scan_pending = 1;
    }
}
static void cycle_room(int dir) {
    static char rooms[12][32];
    int n_rooms; collect_rooms(rooms, &n_rooms);
    int cur = -1;
    for (int i = 0; i < n_rooms; i++)
        if (!strcmp(g_room_filter, rooms[i])) cur = i;
    int nxt = cur + dir;
    if (nxt < -1) nxt = n_rooms - 1;
    if (nxt >= n_rooms) nxt = -1;
    if (nxt < 0) g_room_filter[0] = 0;
    else copy_str(g_room_filter, sizeof(g_room_filter), rooms[nxt]);
    g_scroll = 0; g_room_start = now_ms();
}


/* ---------------- Google Home screen (v01.65) ---------------- */
static void draw_gh_icon(int cat, int cx, int cy) {
    Palette p = pal();
    rrect(cx - 26, cy - 26, 52, 52, 12, p.card2);
    rrect_outline(cx - 26, cy - 26, 52, 52, 12, 1, p.line, p.card2);
    if (cat == GH_CAT_TV) {
        drect(cx - 16, cy - 14, 32, 22, accent());
        drect(cx - 12, cy - 10, 24, 14, p.card2);
        drect(cx - 4, cy + 12, 8, 4, accent());
    } else if (cat == GH_CAT_HUMID) {
        /* droplet: stacked circles narrowing to a tip */
        dcircle(cx, cy + 7, 12, accent());
        dcircle(cx, cy - 4, 8, accent());
        dcircle(cx, cy - 13, 4, accent());
        dcircle(cx - 4, cy + 5, 4, p.card2);
    } else if (cat == GH_CAT_MATTER) {
        draw_gh_house(cx, cy);
    } else if (cat == GH_CAT_GROUP) {
        dcircle(cx - 10, cy - 6, 9, accent());
        dcircle(cx + 11, cy - 6, 9, accent());
        drect(cx - 16, cy + 8, 12, 5, accent());
        drect(cx + 5, cy + 8, 12, 5, accent());
    } else if (cat == GH_CAT_DISPLAY) {
        rrect(cx - 17, cy - 15, 34, 26, 4, accent());
        rrect(cx - 13, cy - 11, 26, 18, 3, p.card2);
        drect(cx - 10, cy + 14, 20, 4, accent());
    } else { /* speaker / cast */
        dcircle(cx, cy - 4, 13, accent());
        dcircle(cx, cy - 4, 6, p.card2);
        drect(cx - 9, cy + 12, 18, 5, accent());
    }
}
static int gh_group(const GhDev *d) {
    return d->cat == GH_CAT_HUMID ? 1
           : d->cat == GH_CAT_MATTER ? 2 : 0;
}
/* v01.73 scroll fix: Justin could not scroll to the bottom of
   this tab. Root cause: focus_move() is geometric over the
   PREVIOUS frame's registered buttons, and only visible cards
   register buttons -- so D-pad Down from the last visible card
   had nowhere to go, focus never reached off-screen devices,
   and the scroll-follow below never fired. Navigation here is
   list-aware: Down/Up walk device indices (same button column,
   clamped to what that card has), Up from the first device
   returns to Scan, Left/Right walk the card's own buttons. */
static int gh_max_col(int idx) {
    if (idx < 0 || idx >= g_ngh) return 0;
    if (g_gh[idx].kind == GH_CAST) return 6;
    if (g_gh[idx].kind == GH_HUMID)
        return (g_gh[idx].mtype == 0xFD ||
                g_gh[idx].mtype == 0xA1) ? 6 : 1;
    return 0;
}
static void gh_scroll_follow(void) {
    if (g_focus < 600 || g_ngh == 0) return;
    int idx = (g_focus - 600) / 10;
    int shown = g_gh_shown > 0 ? g_gh_shown : 1;
    if (idx < g_gh_scroll) g_gh_scroll = idx;
    if (idx >= g_gh_scroll + shown)
        g_gh_scroll = idx - shown + 1;
    if (g_gh_scroll > g_ngh - 1) g_gh_scroll = g_ngh - 1;
    if (g_gh_scroll < 0) g_gh_scroll = 0;
}
static void gh_focus_move(int dx, int dy) {
    if (g_focus == 500 || g_focus == 501) {
        if (dx) g_focus = g_focus == 500 ? 501 : 500;
        else if (dy > 0 && g_ngh > 0)
            g_focus = 600 + g_gh_scroll * 10;
        if (g_ngh == 0) g_gh_shown = 0;
        return;
    }
    if (g_ngh == 0) {
        g_gh_shown = 0; g_focus = 500; return; }
    if (g_focus < 600) { g_focus = 500; return; }
    int idx = (g_focus - 600) / 10, col = (g_focus - 600) % 10;
    if (idx < 0) idx = 0;
    if (idx >= g_ngh) idx = g_ngh - 1;
    if (dy) {
        int nidx = idx + dy;
        if (nidx < 0) { g_focus = 500; return; }
        if (nidx >= g_ngh) nidx = g_ngh - 1;
        int ncol = col > gh_max_col(nidx) ? gh_max_col(nidx) : col;
        g_focus = 600 + nidx * 10 + ncol;
    } else if (dx) {
        int ncol = col + dx;
        if (ncol >= 0 && ncol <= gh_max_col(idx))
            g_focus = 600 + idx * 10 + ncol;
    }
    gh_scroll_follow();
}
static void draw_ghome(void) {
    Palette p = pal();
    draw_header("Google Home",
                "Cast + Matter + humidifiers on this Wi-Fi - local");
    ui_button(32, 98, 250, 42, 500, "Scan this Wi-Fi", 1);
    {
        char label[96];
        if (g_midea_email[0]) {
            char clean[64];
            gh_sanitize(clean, sizeof(clean), g_midea_email);
            snprintf(label, sizeof(label), "MSmartHome: %.15s",
                     clean);
        } else
            copy_str(label, sizeof(label),
                     "Sign in to MSmartHome");
        ui_button(294, 98, 250, 42, 501, label, 0);
    }
    text_at(560, 116, p.sub, 0.92f,
            "Cast + Midea humidifiers controllable");
    text_at(560, 136, p.sub, 0.92f,
            "here. Matter view-only.");
    if (g_gh_note[0])
        text_at(32, 162, accent(), 0.92f, g_gh_note);
    if (g_ngh == 0) {
        text_center(SCR_W / 2, 270, p.ink, 1.3f,
                    "No Cast, Matter or humidifier devices yet");
        text_center(SCR_W / 2, 308, p.sub, 1.0f,
                    "Same Wi-Fi as your devices, then Scan "
                    "(Midea LAN included)");
        draw_footer("Cross Select   Circle Back");
        return;
    }
    int max_rows = 3, card_h = 92, gap = 6, y = 170, shown = 0;
    if (g_gh_scroll > g_ngh - 1) g_gh_scroll = g_ngh - 1;
    if (g_gh_scroll < 0) g_gh_scroll = 0;
    static const char *group_names[3] = {
        "Cast devices", "Humidifiers & dehumidifiers",
        "Matter devices"
    };
    for (int idx = g_gh_scroll; idx < g_ngh && shown < max_rows;
         idx++) {
        GhDev *d = &g_gh[idx];
        int grp = gh_group(d);
        if (idx == g_gh_scroll ||
            grp != gh_group(&g_gh[idx - 1])) {
            if (y + 24 + card_h > SCR_H - 56 && shown) break;
            text_at(32, y + 16, accent(), 1.0f, group_names[grp]);
            y += 24;
        }
        if (y + card_h > SCR_H - 52 && shown) break;
        int cx = 32, cw = SCR_W - 64, cy = y;
        int focused = (g_focus == 600 + idx * 10);
        unsigned int card_bg = focused ? p.card2 : p.card;
        rrect(cx, cy, cw, card_h, 18, card_bg);
        rrect_outline(cx, cy, cw, card_h, 18, focused ? 3 : 1,
                      focused ? accent() : p.line, card_bg);
        draw_gh_icon(d->cat, cx + 42, cy + 34);
        text_at(cx + 88, cy + 24, p.ink, 1.25f, d->name);
        char meta[256];
        if (d->kind == GH_CAST)
            snprintf(meta, sizeof(meta), "%s%s%s  -  %s",
                     d->detail, d->model[0] ? "  -  " : "",
                     d->model, d->ip);
        else if (d->kind == GH_HUMID)
            snprintf(meta, sizeof(meta), "%s%s%s  -  %s",
                     d->detail, d->model[0] ? "  -  " : "",
                     d->model, d->ip);
        else
            snprintf(meta, sizeof(meta), "Matter  -  %s  -  %s",
                     d->detail, d->ip);
        text_at(cx + 88, cy + 43, p.sub, 0.9f, meta);
        if (d->kind == GH_CAST) {
            text_at(cx + 88, cy + 60, accent(), 0.92f,
                    d->status[0] ? d->status
                                 : "Tap Status to ask it what's on");
            static const char *labels[6] = {
                "Status", "Play/Pause", "Vol -", "Mute", "Vol +",
                "Stop"
            };
            int bw = 124, bh = 28, bx = cx + 88;
            for (int b = 0; b < 6; b++)
                ui_button(bx + b * (bw + 8), cy + card_h - bh - 6,
                          bw, bh, 601 + idx * 10 + b, labels[b],
                          b == 1 && d->cat == GH_CAT_TV);
        } else if (d->kind == GH_HUMID &&
                   (d->mtype == 0xFD || d->mtype == 0xA1)) {
            int linked = midea_linked(d);
            const char *line2 = linked
                ? "Local LAN control via MSmartHome token"
                : "Tap Sign in: MSmartHome account that owns it";
            text_at(cx + cw - 16 - text_w(0.85f, line2), cy + 24,
                    p.sub, 0.85f, line2);
            text_at(cx + 88, cy + 60, accent(), 0.92f,
                    d->status[0] ? d->status
                                 : linked
                                       ? "MSmartHome linked - "
                                         "local control ready"
                                       : "Sign in to MSmartHome "
                                         "to unlock local control");
            const char *labels[6] = {
                linked ? "Power" : "Sign in", "Status", "Hum -",
                "Hum +", "Fan", linked ? "Sign out" : "Why"
            };
            int bw = 124, bh = 28, bx = cx + 88;
            for (int b = 0; b < 6; b++)
                ui_button(bx + b * (bw + 8), cy + card_h - bh - 6,
                          bw, bh, 601 + idx * 10 + b, labels[b],
                          b == 0 && !linked);
        } else if (d->kind == GH_HUMID) {
            text_at(cx + 88, cy + 60, accent(), 0.92f,
                    d->status[0] ? d->status
                                 : "Found on this Wi-Fi - view-only");
            text_at(cx + 88, cy + 78, p.sub, 0.88f,
                    "Control in Google Home / SmartHome on your "
                    "phone");
            ui_button(cx + cw - 196, cy + 52, 180, 32,
                      601 + idx * 10, "Why no controls?", 0);
        } else {
            text_at(cx + 88, cy + 64, p.sub, 0.92f,
                    "View-only - control in Google Home");
        }
        btn_reg(cx, cy, 76, card_h, 600 + idx * 10);
        y += card_h + gap;
        shown++;
    }
    g_gh_shown = shown;
    if (g_ngh > shown) {
        char s2[80];
        snprintf(s2, sizeof(s2),
                 "%d-%d of %d  (D-pad / swipe scrolls)",
                 g_gh_scroll + 1, g_gh_scroll + shown, g_ngh);
        text_center(SCR_W / 2, SCR_H - 52, p.sub, 0.9f, s2);
        /* scrollbar: whole list is reachable, thumb shows where */
        int track_y = 170, track_h = SCR_H - 56 - track_y;
        int thumb_h = track_h * shown / g_ngh;
        if (thumb_h < 28) thumb_h = 28;
        int denom = g_ngh - shown;
        int thumb_y = track_y + (denom > 0
            ? (track_h - thumb_h) * g_gh_scroll / denom : 0);
        rrect(SCR_W - 20, track_y, 6, track_h, 3, p.card2);
        rrect(SCR_W - 20, thumb_y, 6, thumb_h, 3, accent());
    }
    draw_footer("Cross Select   L/R Volume   Square Rescan   Circle Back");
}
static void ghome_activate(int id) {
    if (id == 500) {
        g_gh_scan_pending = 1; /* after next draw, see v01.67 */
        return;
    }
    if (id == 501) {
        midea_begin_signin(-1);
        return;
    }
    if (id >= 600) {
        int idx = (id - 600) / 10;
        int b = (id - 600) % 10;
        if (idx < 0 || idx >= g_ngh) return;
        GhDev *d = &g_gh[idx];
        if (d->kind == GH_HUMID &&
            (d->mtype == 0xFD || d->mtype == 0xA1)) {
            midea_card_action(idx, b);
            return;
        }
        if (b == 0 || (b == 1 && d->kind == GH_HUMID)) {
            /* card tap: status for Cast, honest why for the rest */
            if (d->kind == GH_CAST)
                gh_cast_command(idx, GH_ACT_STATUS);
            else if (d->kind == GH_HUMID)
                set_status("View-only here - control in Google "
                           "Home / SmartHome on your phone");
            else
                set_status("Matter is view-only here - "
                           "control in Google Home");
            return;
        }
        static const int acts[6] = {
            GH_ACT_STATUS, GH_ACT_PLAYPAUSE, GH_ACT_VOLDOWN,
            GH_ACT_MUTE, GH_ACT_VOLUP, GH_ACT_STOP
        };
        if (b >= 1 && b <= 6 && d->kind == GH_CAST)
            gh_cast_command(idx, acts[b - 1]);
    }
}

static void draw_add_platform(void) {
    Palette p = pal();
    draw_header("Add device", "Smart TVs and smart lights - no IR blaster needed");
    int x0 = 32, y0 = 112, bw = 288, bh = 58, gap = 12;
    for (int i = 0; i < PL_COUNT; i++) {
        int col = i % 3, row = i / 3;
        char label[64];
        snprintf(label, sizeof(label), "%s%s", PLATFORM_NAMES[i],
                 platform_is_tv(i) ? "  (TV)" : "  (Light)");
        ui_button(x0 + col * (bw + gap), y0 + row * (bh + gap), bw, bh, i, label, 0);
    }
    text_at(32, y0 + 4 * (bh + gap) + 6, p.sub, 0.95f,
            "Fire/Android: enable ADB debugging on the TV first. Samsung uses ws:8001.");
    draw_footer("Cross Select   Circle Back");
}
static void draw_add_method(void) {
    Palette p = pal();
    char title[96];
    snprintf(title, sizeof(title), "Add %s", PLATFORM_NAMES[g_add_platform]);
    draw_header(title, "Find it on Wi-Fi or type its IP address");
    ui_button(240, 170, 480, 76, 0, "Discover on Wi-Fi", 1);
    ui_button(240, 266, 480, 76, 1, "Enter IP manually", 0);
    const char *note = "";
    if (g_add_platform == PL_GOVEE) note = "Enable LAN Control for the device in Govee Home first.";
    else if (g_add_platform == PL_YEELIGHT) note = "Enable LAN Control in the Yeelight app first.";
    else if (g_add_platform == PL_HUE) note = "You will press the bridge link button to pair after adding.";
    else if (g_add_platform == PL_NANOLEAF) note = "Pairing: hold power 5-7s, then Pair in Edit screen.";
    else if (g_add_platform == PL_LG) note = "TV will ask you to approve pairing on screen.";
    else if (g_add_platform == PL_SAMSUNG) note = "TV may ask you to allow Couch Commander.";
    else if (g_add_platform == PL_FIRE)
        note = "Enable ADB debugging: Settings > My Fire TV > Developer options.";
    else if (g_add_platform == PL_ANDROID)
        note = "Enable ADB/USB debugging in Developer options on the TV.";
    text_center(SCR_W / 2, 392, p.sub, 1.0f, note);
    if (platform_is_adb(g_add_platform))
        text_center(SCR_W / 2, 424, p.sub, 1.0f,
                    "Then on the TV: tick Always allow from this computer, tap Allow.");
    draw_footer("Cross Select   Circle Back");
}
static void draw_found(void) {
    Palette p = pal();
    char title[96];
    snprintf(title, sizeof(title), "Found %s devices", PLATFORM_NAMES[g_add_platform]);
    draw_header(title, g_nfound ? "Pick one to add it" : "Nothing found");
    if (g_nfound == 0) {
        text_center(SCR_W / 2, 240, p.ink, 1.2f, "No devices answered");
        text_center(SCR_W / 2, 280, p.sub, 1.0f,
                    "Check same Wi-Fi, device on, LAN control enabled - or enter IP manually");
    }
    int y = 120;
    int start = g_focus >= 4 && g_focus < g_nfound ? g_focus - 3 : 0;
    if (start + 4 > g_nfound) start = g_nfound > 4 ? g_nfound - 4 : 0;
    for (int i = start; i < g_nfound && i < start + 4; i++) {
        char label[192];
        const char *det = g_found[i].detail[0] ? g_found[i].detail
                                                : PLATFORM_NAMES[g_found[i].platform];
        if (!strcmp(g_found[i].name, det))
            snprintf(label, sizeof(label), "%s   (%s)", g_found[i].name, g_found[i].ip);
        else
            snprintf(label, sizeof(label), "%s - %s   (%s)",
                     g_found[i].name, det, g_found[i].ip);
        ui_button(140, y, 680, 62, i, label, 0);
        y += 76;
    }
    ui_button(140, 440, 210, 56, 90, "Search again", 0);
    ui_button(375, 440, 210, 56, 91, "Enter IP", 0);
    ui_button(610, 440, 210, 56, 92, "Back", 0);
    draw_footer("Cross Add   Circle Back");
}

/* TV pad — Android Smart TV pad, adapted to Vita landscape 960x544:
 * hero header, Power/Input/Mute/Home row, VOL+CH rockers, circular
 * D-pad with OK, Back/Menu/Info/Guide + Search/Type, playback row,
 * Numbers toggle swapping the streaming-chip grid for a number pad. */
static void draw_pad(void) {
    Palette p = pal();
    if (!sel_valid()) {
        boot_log("draw_pad: invalid sel=%d ndevs=%d, going home", g_sel_dev, g_ndevs);
        g_screen = SCR_HOME;
        draw_home();
        return;
    }
    Device *d = &g_devs[g_sel_dev];
    char sub[160];
    snprintf(sub, sizeof(sub), "Smart TV  -  %s  -  %s%s",
             PLATFORM_NAMES[d->platform], d->ip,
             (d->platform == PL_LG || d->platform == PL_SAMSUNG)
                 ? (g_session_ready ? "  -  connected" : "  -  connecting...")
             : platform_is_adb(d->platform)
                 ? ((g_adb_dev == g_sel_dev && g_adb_sock >= 0)
                        ? "  -  ADB connected" : "  -  ADB") : "");
    draw_header(d->name, sub);

    /* big top row: Power / Input / Mute / Home */
    {
        int y = 98, h = 44, gap = 12;
        int w = (SCR_W - 64 - gap * 3) / 4;
        pad_button(32, y, w, h, 0, "Power", PI_POWER, 1);
        pad_button(32 + (w + gap), y, w, h, 1, "Input", PI_INPUT, 0);
        pad_button(32 + 2 * (w + gap), y, w, h, 2, "Mute", PI_MUTE, 0);
        pad_button(32 + 3 * (w + gap), y, w, h, 3, "Home", PI_HOME, 0);
    }

    /* middle band: rockers | circular D-pad | nav/search panel */
    rrect_outline(32, 150, 304, 196, 20, 1, p.line, p.card);
    pad_rocker(52, 162, 124, 172, 4, 5, "VOL");
    pad_rocker(192, 162, 124, 172, 6, 7, "CH");
    pad_dpad(494, 248, 98);
    {
        int x = 652, w = 134, gap = 10;
        pad_button(x, 150, w, 60, 13, "Back", PI_BACK, 0);
        pad_button(x + w + gap, 150, w, 60, 14, "Menu", PI_MENU, 0);
        pad_button(x, 218, w, 60, 15, "Info", PI_INFO, 0);
        pad_button(x + w + gap, 218, w, 60, 16, "Guide", PI_GUIDE, 0);
        pad_button(x, 286, w, 60, 17, "Search", PI_SEARCH, 0);
        pad_button(x + w + gap, 286, w, 60, 18, "Type", PI_TYPE, 0);
    }

    /* playback row + numbers toggle */
    {
        int y = 354, h = 46, gap = 10;
        int w = (SCR_W - 64 - gap * 5) / 6;
        pad_button(32, y, w, h, 19, "Rew", PI_REW, 0);
        pad_button(32 + (w + gap), y, w, h, 20, "Play", PI_PLAY, 0);
        pad_button(32 + 2 * (w + gap), y, w, h, 21, "Pause", PI_PAUSE, 0);
        pad_button(32 + 3 * (w + gap), y, w, h, 22, "FF", PI_FF, 0);
        pad_button(32 + 4 * (w + gap), y, w, h, 23, "Stop", PI_STOP, 0);
        pad_button(32 + 5 * (w + gap), y, w, h, 24,
                   g_pad_numbers ? "Stream" : "Numbers", PI_NUMBERS,
                   g_pad_numbers ? 2 : 0);
    }

    /* bottom panel: streaming grid, or number pad when toggled */
    if (!g_pad_numbers) {
        text_at(32, 432, p.sub, 0.95f, "Streaming");
        int x0 = 128, y0 = 408, gap = 6;
        int w = (SCR_W - 32 - x0 - gap * 4) / 5, h = 40;
        for (int i = 0; i < N_SERVICES; i++) {
            int col = i % 5, row = i / 5;
            pad_button(x0 + col * (w + gap), y0 + row * (h + gap),
                       w, h, 100 + i, SERVICES[i].name, PI_NONE, 0);
        }
    } else {
        text_at(32, 432, p.sub, 0.95f, "Numbers");
        static const char *nums[12] = {
            "1", "2", "3", "4", "5", "6",
            "7", "8", "9", "-", "0", "Enter"
        };
        int x0 = 128, y0 = 408, gap = 6;
        int w = (SCR_W - 32 - x0 - gap * 5) / 6, h = 40;
        for (int i = 0; i < 12; i++) {
            int col = i % 6, row = i / 6;
            pad_button(x0 + col * (w + gap), y0 + row * (h + gap),
                       w, h, 150 + i, nums[i], PI_NONE, 0);
        }
    }
    draw_footer("Cross Press   D-pad Move   R-stick Vol/Ch   Square Search   Triangle Type   Circle Back");
}
static void pad_activate(int id) {
    static const char *actions[] = {
        NULL, "input", "mute", "home",          /* 0 power handled below */
        "volup", "voldown", "chup", "chdown",   /* rockers */
        "up", "left", "ok", "right", "down",    /* D-pad */
        "back", "menu", "info", "guide",        /* nav */
        NULL, NULL,                             /* search / type */
        "rew", "play", "pause", "ff", "stop",   /* playback */
        NULL                                    /* numbers toggle */
    };
    if (id == 0) { tv_power_toggle(g_sel_dev); return; }
    if (id == 17) { kb_open(KB_SEARCH, "Search title", "", 0, SCR_PAD); return; }
    if (id == 18) { kb_open(KB_TYPE, "Type on TV", "", 0, SCR_PAD); return; }
    if (id == 24) {
        g_pad_numbers = !g_pad_numbers;
        set_status(g_pad_numbers ? "Number pad" : "Streaming apps");
        return;
    }
    if (id >= 100 && id < 100 + N_SERVICES) {
        tv_launch(g_sel_dev, id - 100);
        return;
    }
    if (id >= 150 && id < 162) {
        static const char *num_actions[12] = {
            "digit1", "digit2", "digit3", "digit4", "digit5", "digit6",
            "digit7", "digit8", "digit9", "back", "digit0", "enter"
        };
        tv_key(g_sel_dev, num_actions[id - 150]);
        return;
    }
    if (id > 0 && id < 24 && actions[id])
        tv_key(g_sel_dev, actions[id]);
}


/* Explicit pad navigation map: D-pad / left stick always land on the
 * geometrically sensible neighbour (nearest-center alone jumped from
 * the top row straight to streaming chips). */
static void pad_focus_move(int dx, int dy) {
    /* v01.68 (Justin video: focus stuck on Rew). Table nav for ids
       0-24: rockers fixed (CH+ Left=VOL+, VOL+ Right=CH+), every
       row wraps at its edges, invalid focus recovers to OK.
       Grids: streaming 100-108, numbers 150-161, by formula. */
    static const signed char L[25] = {3,0,1,2,14,18,4,5,9,6,9,10,9,
                                      8,13,11,15,12,17,24,19,20,21,22,23};
    static const signed char R[25] = {1,2,3,0,6,7,9,9,11,10,11,15,11,
                                      14,4,16,5,18,5,20,21,22,23,24,19};
    static const signed char U[25] = {-1,-1,-1,-1,0,4,1,6,2,8,8,8,10,
                                      3,3,13,14,15,16,5,7,12,12,17,18};
    static const signed char D[25] = {4,6,8,14,5,19,7,20,10,12,12,12,22,
                                      15,16,17,18,23,24,-1,-1,-1,-1,-1,-1};
    int f = g_focus;
    if (g_pad_numbers && f >= 100 && f < 100 + N_SERVICES) f = 24;
    if (!g_pad_numbers && f >= 150 && f < 162) f = 24;
    if (f >= 0 && f <= 24) {
        if (dx < 0) g_focus = L[f];
        else if (dx > 0) g_focus = R[f];
        else if (dy < 0) g_focus = f <= 3 ? (g_pad_numbers ? 156 + f
                                               : 105 + f) : U[f];
        else if (dy > 0) {
            if (f >= 19) {
                static const signed char dn[6] = {100,100,101,102,103,104};
                g_focus = g_pad_numbers ? 150 + f - 19 : dn[f - 19];
            } else g_focus = D[f];
        }
        return;
    }
    if (f >= 100 && f < 100 + N_SERVICES) {     /* 5-wide, rows 5+4 */
        int c = f - 100, row = c / 5, col = c % 5, cols = row ? 4 : 5;
        if (dx) g_focus = 100 + row * 5 + (col + dx + cols) % cols;
        else if (dy < 0) g_focus = row ? f - 5
            : (int[]){19,21,22,23,24}[col];
        else if (dy > 0) g_focus = row ? col : 100 + 5 + (col > 3 ? 3 : col);
        return;
    }
    if (f >= 150 && f < 162) {                  /* 6-wide, 2 rows */
        int c = f - 150, row = c / 6, col = c % 6;
        if (dx) g_focus = 150 + row * 6 + (col + dx + 6) % 6;
        else if (dy < 0) g_focus = row ? f - 6 : 19 + col;
        else if (dy > 0) g_focus = row ? (int[]){0,0,1,2,3,3}[col]
                                       : f + 6;
        return;
    }
    g_focus = 10;
}


/* Brightness slider (light screen, id 3): focusable, D-pad/stick
   Left/Right + L/R adjust when focused, touch drag sets live with
   throttled sends + final send/save on release. */
#define SLIDER_ID 3
#define SL_X 566
#define SL_W 362
#define SL_TRACK_Y 142
#define SL_HIT_X 552
#define SL_HIT_Y 100
#define SL_HIT_W 390
#define SL_HIT_H 88
static int g_slider_dragging = 0;
static int g_bri_pending = 0;
static long long g_bri_last_send_ms = 0;
static int brightness_send_interval(Device *d) {
    if (d->platform == PL_GOVEE && !d->ip[0]) return 1100; /* cloud */
    if (d->platform == PL_HUE || d->platform == PL_NANOLEAF) return 350;
    if (d->platform == PL_YEELIGHT) return 300;
    return 120; /* UDP lights */
}
static void set_brightness(int idx, int pct, int force) {
    if (idx < 0 || idx >= g_ndevs) return;
    if (g_anim_dev == idx && g_anim_theme >= 0) theme_stop(0);
    Device *d = &g_devs[idx];
    d->brightness = clampi(pct, 1, 100);
    d->assumed_on = 1;
    long long t = now_ms();
    if (force || t - g_bri_last_send_ms >= brightness_send_interval(d)) {
        light_apply(idx, 1);
        g_bri_last_send_ms = now_ms();
        g_bri_pending = 0;
    } else {
        g_bri_pending = 1;
    }
}
static void brightness_pump(void) {
    if (!g_bri_pending || !sel_valid()) return;
    Device *d = &g_devs[g_sel_dev];
    if (now_ms() - g_bri_last_send_ms >= brightness_send_interval(d)) {
        light_apply(g_sel_dev, 1);
        g_bri_last_send_ms = now_ms();
        g_bri_pending = 0;
    }
}
static int slider_pct_at(int touch_x) {
    int pct = (touch_x - SL_X) * 100 / SL_W;
    return clampi(pct, 1, 100);
}
static int slider_hit(int touch_x, int touch_y) {
    return touch_x >= SL_HIT_X && touch_x < SL_HIT_X + SL_HIT_W &&
           touch_y >= SL_HIT_Y && touch_y < SL_HIT_Y + SL_HIT_H;
}

/* Light screen */
static const int SWATCHES[][3] = {
    {255,255,255}, {255,180,90}, {255,60,60}, {255,140,0},
    {255,220,0}, {60,220,90}, {0,200,255}, {60,90,255},
    {160,60,255}, {255,60,180}, {0,255,200}, {255,90,140},
};
#define N_SWATCHES 12
static void draw_screen(void); /* fwd: loading frames */
static void draw_light(void) {
    Palette p = pal();
    if (!sel_valid()) {
        boot_log("draw_light: invalid sel=%d ndevs=%d, going home", g_sel_dev, g_ndevs);
        g_screen = SCR_HOME;
        draw_home();
        return;
    }
    Device *d = &g_devs[g_sel_dev];
    char sub[160];
    snprintf(sub, sizeof(sub), "%s  -  %s%s%s", PLATFORM_NAMES[d->platform],
             d->ip[0] ? d->ip : "(cloud)", d->extra[0] ? "  -  " : "", d->extra);
    draw_header(d->name, sub);
    ui_button(32, 110, 250, 68, 0, d->assumed_on ? "Turn off" : "Turn on",
              d->assumed_on);
    ui_button(298, 110, 118, 68, 1, "Bright -", 0);
    ui_button(432, 110, 118, 68, 2, "Bright +", 0);
    /* brightness slider: focusable + touch-draggable */
    {
        int focused = (g_focus == SLIDER_ID) || g_slider_dragging;
        if (focused)
            rrect_outline(SL_HIT_X, SL_HIT_Y, SL_HIT_W, SL_HIT_H, 18, 3,
                          accent(), p.bg);
        text_at(SL_X, 128, p.sub, 0.95f, "Brightness");
        char pct[32];
        snprintf(pct, sizeof(pct), "%d%%", d->brightness);
        text_at(SL_X + SL_W - text_w(1.15f, pct), 130,
                focused ? accent() : p.ink, 1.15f, pct);
        rrect(SL_X, SL_TRACK_Y, SL_W, 16, 8, p.card2);
        int fill = SL_W * clampi(d->brightness, 0, 100) / 100;
        if (fill > 0) rrect(SL_X, SL_TRACK_Y, fill, 16, 8, accent());
        int tx = SL_X + fill;
        dcircle(tx, SL_TRACK_Y + 8, focused ? 17 : 14, p.card2);
        dcircle(tx, SL_TRACK_Y + 8, focused ? 13 : 10, accent());
        btn_reg(SL_HIT_X, SL_HIT_Y, SL_HIT_W, SL_HIT_H, SLIDER_ID);
    }
    text_at(32, 210, p.sub, 1.0f, "Color");
    for (int i = 0; i < N_SWATCHES; i++) {
        int col = i % 6, row = i / 6;
        int x = 32 + col * 152, y = 222 + row * 68;
        unsigned int c = RGBA8(SWATCHES[i][0], SWATCHES[i][1], SWATCHES[i][2], 255);
        int sdip = (int)(3 * press_dip(10 + i));
        rrect(x + sdip, y + sdip, 136 - sdip * 2, 58 - sdip * 2, 16, c);
        rrect_outline(x + sdip, y + sdip, 136 - sdip * 2, 58 - sdip * 2,
                      16, g_focus == 10 + i ? 4 : 1,
                      g_focus == 10 + i ? accent() : p.line, c);
        btn_reg(x, y, 136, 58, 10 + i);
    }
    int playing = (g_anim_theme >= 0 && g_anim_dev == g_sel_dev);
    if (playing) {
        char line[160];
        snprintf(line, sizeof(line), "Playing %s (%s) - Triangle stops, Circle back keeps playing",
                 CC_THEMES[g_anim_theme].name,
                 theme_anim_name(CC_THEMES[g_anim_theme].anim));
        text_at(32, 370, accent(), 1.0f, line);
    } else if (d->platform == PL_GOVEE) {
        text_at(32, 370, p.sub, 0.95f, g_govee_key[0]
            ? "Themes run over LAN - cloud scenes use your API key"
            : "Themes run over LAN, no key needed - cloud scenes need a key (Settings)");
    } else {
        text_at(32, 370, p.sub, 0.95f,
                "Animated themes cycle this light's color");
    }
    if (d->platform == PL_GOVEE) {
        ui_button(32, 384, 290, 54, 30, "Themes", playing);
        ui_button(338, 384, 290, 54, 31, "Cloud scenes", 0);
        ui_button(644, 384, 284, 54, 32, "Stop animation", 0);
    } else if (d->platform == PL_HUE || d->platform == PL_NANOLEAF) {
        ui_button(32, 384, 290, 54, 30, "Themes", playing);
        ui_button(338, 384, 180, 54, 31, "Warm white", 0);
        ui_button(534, 384, 180, 54, 32, "Cool white", 0);
        ui_button(730, 384, 198, 54, 33, "Pair", 0);
    } else {
        ui_button(32, 384, 340, 54, 30, "Themes", playing);
        ui_button(388, 384, 260, 54, 31, "Warm white", 0);
        ui_button(664, 384, 264, 54, 32, "Cool white", 0);
    }
    draw_footer(playing
        ? "Cross Select   Triangle Stop (freeze)   Circle Back (keeps playing)"
        : "Cross Select   Slider Left/Right or drag   L/R (Settings)   Circle Back");
}
static void light_activate(int id) {
    Device *d = &g_devs[g_sel_dev];
    if (id == 0) light_power_toggle(g_sel_dev);
    else if (id == 1 || id == 2) {
        set_brightness(g_sel_dev, d->brightness + (id == 2 ? 10 : -10), 1);
        save_config();
    } else if (id == SLIDER_ID) {
        /* Cross on the focused slider: step up, wrap at the top */
        int next = d->brightness >= 100 ? 10 : d->brightness + 10;
        set_brightness(g_sel_dev, next, 1);
        save_config();
    } else if (id >= 10 && id < 10 + N_SWATCHES) {
        if (g_anim_dev == g_sel_dev) theme_stop(0);
        d->r = SWATCHES[id - 10][0]; d->g = SWATCHES[id - 10][1]; d->b = SWATCHES[id - 10][2];
        d->assumed_on = 1;
        light_apply(g_sel_dev, 2);
        save_config();
    } else if (id == 30) {
        g_screen = SCR_THEMES;
        g_focus = g_anim_theme >= 0 ? g_anim_theme : 0;
    } else if (d->platform == PL_GOVEE && id == 31) {
        g_screen = SCR_SCENES;
        g_focus = 90;
        g_scenes_note[0] = 0;
        copy_str(g_scenes_note, sizeof(g_scenes_note),
                 "Loading your Govee scenes...");
        draw_screen(); /* show loading frame before blocking HTTPS */
        govee_load_scenes(g_sel_dev);
        g_focus = g_nscenes ? 0 : 90;
    } else if (d->platform == PL_GOVEE && id == 32) {
        if (g_anim_dev == g_sel_dev) theme_stop(1);
        else set_status("No animation playing");
    } else if (id == 31) {
        if (g_anim_dev == g_sel_dev) theme_stop(0);
        d->r = 255; d->g = 180; d->b = 90; d->assumed_on = 1;
        light_apply(g_sel_dev, 2); save_config();
    } else if (id == 32) {
        if (g_anim_dev == g_sel_dev) theme_stop(0);
        d->r = 220; d->g = 235; d->b = 255; d->assumed_on = 1;
        light_apply(g_sel_dev, 2); save_config();
    } else if (id == 33) pair_device(g_sel_dev);
}

/* Themes selector: Android 2-column grid, palette-strip previews
   that animate live, Stop + Speed on top. */
static void draw_themes(void) {
    Palette p = pal();
    if (!sel_valid()) { g_screen = SCR_HOME; draw_home(); return; }
    Device *d = &g_devs[g_sel_dev];
    char sub[128];
    snprintf(sub, sizeof(sub), "Scenes & themes - %s", d->name);
    draw_header("Themes", sub);
    int playing = (g_anim_theme >= 0 && g_anim_dev == g_sel_dev);
    if (playing) {
        char line[128];
        snprintf(line, sizeof(line), "Playing %s (%s)",
                 CC_THEMES[g_anim_theme].name,
                 theme_anim_name(CC_THEMES[g_anim_theme].anim));
        text_at(32, 128, accent(), 1.05f, line);
    } else {
        text_at(32, 128, p.sub, 1.0f, d->platform == PL_GOVEE
            ? "Segment themes over LAN - no API key needed"
            : "Animated themes cycle this light's color");
    }
    ui_button(560, 102, 170, 42, 20, "Stop", 0);
    {
        static const char *speeds[3] = { "Slow", "Normal", "Fast" };
        char label[64];
        snprintf(label, sizeof(label), "Speed: %s",
                 speeds[clampi(g_theme_speed, 0, 2)]);
        ui_button(746, 102, 182, 42, 21, label, 0);
    }
    int tick = (int)(now_ms() / 140); /* live preview animation */
    for (int i = 0; i < N_CC_THEMES; i++) {
        const CcTheme *t = &CC_THEMES[i];
        int col = i % 2, row = i / 2;
        int x = 32 + col * 456, y = 154 + row * 42, w = 440, h = 38;
        int focused = (g_focus == i);
        int is_playing = playing && g_anim_theme == i;
        int dip = (int)(3 * press_dip(i));
        rrect_outline(x + dip, y + dip, w - dip * 2, h - dip * 2, 12,
                      focused ? 3 : 1,
                      focused || is_playing ? accent() : p.line,
                      focused ? p.card2 : p.card);
        /* palette strip: 12 mini segments from the live frame */
        int cols[12];
        theme_frame(t, 12, tick, cols);
        for (int k = 0; k < 12; k++) {
            unsigned int c = RGBA8((cols[k] >> 16) & 255,
                                   (cols[k] >> 8) & 255, cols[k] & 255, 255);
            drect(x + 12 + k * 13, y + 10, 11, 18, c);
        }
        text_at(x + 180, y + 26, p.ink, 1.05f, t->name);
        const char *anim = is_playing ? "Playing" : theme_anim_name(t->anim);
        text_at(x + w - 14 - text_w(0.9f, anim), y + 25,
                is_playing ? accent() : p.sub, 0.9f, anim);
        btn_reg(x, y, w, h, i);
    }
    draw_footer(playing
        ? "Cross Play theme   Triangle Stop (freeze)   Circle Back (keeps playing)"
        : "Cross Play theme   Circle Back");
}
static void themes_activate(int id) {
    if (id >= 0 && id < N_CC_THEMES) theme_start(g_sel_dev, id);
    else if (id == 20) {
        if (g_anim_dev == g_sel_dev) theme_stop(1);
        else set_status("No animation playing");
    } else if (id == 21) {
        g_theme_speed = (g_theme_speed + 1) % 3;
        save_config();
        static const char *speeds[3] = { "Slow", "Normal", "Fast" };
        set_status("Theme speed: %s", speeds[g_theme_speed]);
    }
}

/* Govee cloud scenes list (dynamic + DIY), scrollable. */
static int g_scenes_scroll = 0;
static void draw_scenes(void) {
    Palette p = pal();
    if (!sel_valid()) { g_screen = SCR_HOME; draw_home(); return; }
    Device *d = &g_devs[g_sel_dev];
    char sub[128];
    snprintf(sub, sizeof(sub), "My Govee scenes (cloud) - %s", d->name);
    draw_header("Cloud scenes", sub);
    ui_button(728, 102, 200, 42, 90, "Reload", 0);
    if (g_nscenes == 0) {
        text_at(32, 160, p.ink, 1.05f,
                g_scenes_note[0] ? g_scenes_note : "No scenes loaded.");
        if (!g_govee_key[0])
            text_at(32, 196, p.sub, 0.95f,
                    "Get a key: Govee Home > profile > Settings > Apply for API key");
        draw_footer("Cross Reload   Circle Back");
        return;
    }
    text_at(32, 128, p.sub, 0.95f,
            "Dynamic + DIY scenes from Govee Home (Share Space may not appear)");
    if (g_focus >= 0 && g_focus < g_nscenes) {
        if (g_focus < g_scenes_scroll) g_scenes_scroll = g_focus;
        if (g_focus >= g_scenes_scroll + 6) g_scenes_scroll = g_focus - 5;
    }
    const char *last_instance = "";
    int y = 146;
    for (int i = g_scenes_scroll;
         i < g_nscenes && i < g_scenes_scroll + 6; i++) {
        CloudScene *sc = &g_scenes[i];
        if (strcmp(sc->instance, last_instance)) {
            last_instance = sc->instance;
            text_at(32, y + 16, p.sub, 0.9f,
                    !strcmp(sc->instance, "diyScene")
                        ? "DIY scenes (yours, from Govee Home)"
                        : "Govee dynamic scenes");
            y += 22;
        }
        char label[96];
        snprintf(label, sizeof(label), "%s  (%s)", sc->name,
                 !strcmp(sc->instance, "diyScene") ? "DIY" : "Dynamic");
        ui_button(32, y, 896, 40, i, label, 0);
        y += 46;
        if (y > 440) break;
    }
    draw_footer("Cross Apply scene   Circle Back");
}
static void scenes_activate(int id) {
    if (id == 90) {
        copy_str(g_scenes_note, sizeof(g_scenes_note),
                 "Loading your Govee scenes...");
        g_nscenes = 0;
        draw_screen();
        govee_load_scenes(g_sel_dev);
        g_scenes_scroll = 0;
        g_focus = g_nscenes ? 0 : 90;
    } else if (id >= 0 && id < g_nscenes) {
        if (g_anim_dev == g_sel_dev) theme_stop(0);
        govee_apply_scene(g_sel_dev, id);
    }
}

/* Word-wrap draw: honors \n, hard-breaks overlong words (URLs).
   Returns lines drawn. */
static int draw_wrapped(int x, int y, int max_w, float scale,
                        unsigned int color, const char *text,
                        int max_lines, int line_h) {
    char line[160];
    int lines = 0;
    const char *p = text ? text : "";
    while (*p && lines < max_lines) {
        if (*p == '\n') { p++; lines++; y += line_h; continue; }
        int len = 0, last_space = -1;
        while (p[len] && p[len] != '\n' && len < (int)sizeof(line) - 1) {
            if (p[len] == ' ') last_space = len;
            line[len] = p[len]; line[len + 1] = 0;
            if (text_w(scale, line) > max_w) break;
            len++;
        }
        int take;
        if (!p[len] || p[len] == '\n') take = len;
        else if (last_space > 0 && len > 0 &&
                 text_w(scale, line) > max_w) take = last_space;
        else take = len > 0 ? len : 1;
        /* trim trailing spaces of the shown line */
        int show = take;
        while (show > 0 && p[show - 1] == ' ') show--;
        snprintf(line, sizeof(line), "%.*s", show, p);
        if (show > 0) text_at(x, y, color, scale, line);
        p += take;
        while (*p == ' ') p++;
        if (*p == '\n') p++;
        lines++; y += line_h;
    }
    return lines;
}
/* ---- Scrollable release-notes view (v01.19) ----
   Latest notes first ("what's new"), previous release notes
   underneath, pre-wrapped once when the panel opens. Markdown
   is flattened for the PGF font: heading #'s, **bold**, `code`,
   [link](url) -> link, HTML tags and code fences are stripped;
   bullets and blank lines survive. */
static void upd_add_line(int kind, const char *text) {
    if (g_upd_nlines >= UPD_NOTES_MAX_LINES) return;
    if (!text[0] && (g_upd_nlines == 0 ||
                     !g_upd_lines[g_upd_nlines - 1][0]))
        return; /* no leading / doubled blank lines */
    copy_str(g_upd_lines[g_upd_nlines],
             sizeof(g_upd_lines[g_upd_nlines]), text);
    g_upd_line_kind[g_upd_nlines] = (unsigned char)kind;
    g_upd_nlines++;
}
static void upd_clean_notes(const char *src, char *dst, int cap) {
    int o = 0, line_start = 1;
    const char *p = src ? src : "";
    while (*p && o < cap - 1) {
        if (line_start) {
            while (*p == ' ' || *p == '\t') p++;
            if (p[0] == '`' && p[1] == '`' && p[2] == '`') {
                while (*p && *p != '\n') p++; /* code fence line */
                continue;
            }
            if (*p == '#') {
                while (*p == '#') p++;
                if (*p == ' ') p++;
            } else if (*p == '>' && p[1] == ' ') {
                p += 2;
            } else if ((*p == '-' || *p == '*' || *p == '+') &&
                       p[1] == ' ') {
                if (o < cap - 2) { dst[o++] = '-'; dst[o++] = ' '; }
                p += 2;
            }
            line_start = 0;
            if (!*p) break;
        }
        if (*p == '\r') { p++; continue; }
        if (*p == '\n') { dst[o++] = '\n'; p++; line_start = 1; continue; }
        if ((p[0] == '*' && p[1] == '*') ||
            (p[0] == '_' && p[1] == '_')) { p += 2; continue; }
        if (*p == '`') { p++; continue; }
        if (*p == '!' && p[1] == '[') p++; /* image: keep alt text */
        if (*p == '[') {
            const char *close = strstr(p, "](");
            const char *endp = NULL;
            if (close) { /* matching ')', URLs may contain () */
                int depth = 0;
                for (const char *q = close + 1; *q && q - p < 300; q++) {
                    if (*q == '(') depth++;
                    else if (*q == ')' && --depth == 0) { endp = q; break; }
                }
            }
            if (close && endp) {
                for (const char *q = p + 1; q < close && o < cap - 1; q++)
                    dst[o++] = *q;
                p = endp + 1;
                continue;
            }
        }
        if (*p == '<') {
            const char *gt = strchr(p, '>');
            if (gt && gt - p < 80 && !memchr(p, '\n', gt - p)) {
                if (p[1] == 'b' && p[2] == 'r' && o < cap - 1)
                    dst[o++] = '\n';
                p = gt + 1;
                continue;
            }
        }
        dst[o++] = *p++;
    }
    dst[o] = 0;
}
/* Wrap one release body into display lines at UPD_NOTES_W. */
static void upd_wrap_notes(const char *raw, int truncated) {
    static char clean[UPD_NOTES_CAP + 64];
    upd_clean_notes(raw, clean, sizeof(clean));
    const char *p = clean;
    while (*p) {
        const char *eol = strchr(p, '\n');
        if (!eol) eol = p + strlen(p);
        /* one source line [p, eol), trimmed */
        const char *a = p, *b = eol;
        while (a < b && (*a == ' ' || *a == '\t')) a++;
        while (b > a && (b[-1] == ' ' || b[-1] == '\t')) b--;
        if (a == b) {
            upd_add_line(0, "");
        } else {
            int bullet = b - a > 2 && a[0] == '-' && a[1] == ' ';
            char cur[128] = "";
            const char *w = a;
            while (w < b) {
                while (w < b && *w == ' ') w++;
                if (w >= b) break;
                const char *we = w;
                while (we < b && *we != ' ') we++;
                int wlen = (int)(we - w);
                char cand[160];
                snprintf(cand, sizeof(cand), "%s%s%.*s", cur,
                         cur[0] ? " " : "", wlen, w);
                if (text_w(0.92f, cand) <= UPD_NOTES_W) {
                    copy_str(cur, sizeof(cur), cand);
                    w = we;
                    continue;
                }
                if (cur[0]) { /* flush, retry word on a fresh line */
                    upd_add_line(0, cur);
                    copy_str(cur, sizeof(cur), bullet ? "  " : "");
                    continue;
                }
                /* single word wider than the viewport (URL):
                   hard-break it by characters */
                int take = 0;
                char chunk[128];
                while (take < wlen && take < (int)sizeof(chunk) - 1) {
                    snprintf(chunk, sizeof(chunk), "%.*s", take + 1, w);
                    if (text_w(0.92f, chunk) > UPD_NOTES_W) break;
                    take++;
                }
                if (take == 0) take = 1;
                snprintf(chunk, sizeof(chunk), "%.*s", take, w);
                if (w + take < we) {
                    upd_add_line(0, chunk);
                    w += take;
                } else {
                    copy_str(cur, sizeof(cur), chunk);
                    w = we;
                }
            }
            /* a lone bullet indent is not a line */
            if (cur[0] && strcmp(cur, "  ")) upd_add_line(0, cur);
        }
        p = *eol ? eol + 1 : eol;
    }
    if (truncated)
        upd_add_line(2, "... (notes truncated - View URL for the rest)");
}
static void update_notes_build(void) {
    g_upd_nlines = 0;
    char head[96];
    if (g_upd_dialog_mode == UPD_DLG_UPTODATE)
        snprintf(head, sizeof(head), "Latest release: v%s",
                 g_upd_new_version);
    else
        snprintf(head, sizeof(head), "What's new in v%s (latest)",
                 g_upd_new_version);
    upd_add_line(1, head);
    upd_wrap_notes(g_upd_notes,
                   (int)strlen(g_upd_notes) >= UPD_NOTES_CAP - 1);
    upd_add_line(0, "");
    if (g_upd_has_prev) {
        snprintf(head, sizeof(head), "Previous release: v%s",
                 g_upd_prev_version);
        upd_add_line(1, head);
        upd_wrap_notes(g_upd_prev_notes,
                       (int)strlen(g_upd_prev_notes) >= UPD_NOTES_CAP - 1);
    } else {
        upd_add_line(1, "Previous release: none yet");
        upd_add_line(0, "(only one release published so far)");
    }
    while (g_upd_nlines > 0 && !g_upd_lines[g_upd_nlines - 1][0])
        g_upd_nlines--; /* no trailing blanks to scroll into */
    g_upd_scroll = clampi(g_upd_scroll, 0, update_scroll_max());
    boot_log("update notes view: %d lines (latest v%s, previous %s)",
             g_upd_nlines, g_upd_new_version,
             g_upd_has_prev ? g_upd_prev_version : "none");
}
/* Notes viewport + scrollbar, shared by both notes modes. */
static void draw_upd_notes(Palette p) {
    g_upd_scroll = clampi(g_upd_scroll, 0, update_scroll_max());
    for (int i = 0; i < UPD_NOTES_VISIBLE; i++) {
        int idx = g_upd_scroll + i;
        if (idx >= g_upd_nlines) break;
        int kind = g_upd_line_kind[idx];
        unsigned int color = kind == 1 ? accent()
                             : kind == 2 ? p.sub : p.ink;
        float scale = kind == 1 ? 1.0f : 0.92f;
        text_at(UPD_NOTES_X,
                UPD_NOTES_TOP + 18 + i * UPD_NOTES_LINE_H,
                color, scale, g_upd_lines[idx]);
    }
    if (g_upd_nlines > UPD_NOTES_VISIBLE) {
        int tx = UPD_PANEL_X + UPD_PANEL_W - 30;
        int ty = UPD_NOTES_TOP + 2;
        int th = UPD_NOTES_VISIBLE * UPD_NOTES_LINE_H;
        rrect(tx, ty, 6, th, 3, p.card2);
        int thumb = th * UPD_NOTES_VISIBLE / g_upd_nlines;
        if (thumb < 28) thumb = 28;
        int maxs = update_scroll_max();
        int off = maxs > 0 ? (th - thumb) * g_upd_scroll / maxs : 0;
        rrect(tx, ty + off, 6, thumb, 3, accent());
    }
}
/* Update panel overlay, drawn over whatever screen is up. */
static void draw_update_dialog(void) {
    Palette p = pal();
    int save_dx = g_draw_dx, save_dy = g_draw_dy;
    int save_lx = g_local_dx, save_ly = g_local_dy, save_a = g_local_alpha;
    g_draw_dx = g_draw_dy = g_local_dx = g_local_dy = 0; g_local_alpha = 255;
    drect(0, 0, SCR_W, SCR_H, RGBA8(0, 0, 0, 175)); /* dim backdrop */
    int px = UPD_PANEL_X, py = UPD_PANEL_Y;
    int pw = UPD_PANEL_W, ph = UPD_PANEL_H;
    rrect_outline(px, py, pw, ph, 18, 2, accent(), p.card);
    char title[96], sub[160];
    if (g_upd_dialog_mode == UPD_DLG_URL) {
        snprintf(title, sizeof(title), "Release page");
        snprintf(sub, sizeof(sub),
                 "Open this on your phone or PC to read / download:");
    } else if (g_upd_dialog_mode == UPD_DLG_PROGRESS) {
        snprintf(title, sizeof(title), "Downloading v%s",
                 g_upd_new_version);
        snprintf(sub, sizeof(sub), "%s", g_upd_asset_name);
    } else if (g_upd_dialog_mode == UPD_DLG_INSTALLING) {
        snprintf(title, sizeof(title), "Installing v%s...",
                 g_upd_new_version);
        snprintf(sub, sizeof(sub), "Extracting and promoting - "
                 "do not power off");
    } else if (g_upd_dialog_mode == UPD_DLG_INSTALLED) {
        snprintf(title, sizeof(title), "Update installed: v%s",
                 g_upd_new_version);
        snprintf(sub, sizeof(sub), "Close and relaunch Couch "
                 "Commander to run it");
    } else if (g_upd_dialog_mode == UPD_DLG_DONE) {
        snprintf(title, sizeof(title), "Download complete");
        snprintf(sub, sizeof(sub), "Install it now, right here?");
    } else if (g_upd_dialog_mode == UPD_DLG_UPTODATE) {
        snprintf(title, sizeof(title), "You're up to date: v%s",
                 CC_VERSION_STR);
        snprintf(sub, sizeof(sub),
                 "Latest release is v%s - its notes, and the previous "
                 "release's, below", g_upd_new_version);
    } else {
        snprintf(title, sizeof(title), "Update available: v%s",
                 g_upd_new_version);
        snprintf(sub, sizeof(sub),
                 "You have v%s - Couch Commander for PS Vita",
                 CC_VERSION_STR);
    }
    text_center(SCR_W / 2, py + 44, p.ink, 1.45f, title);
    text_center(SCR_W / 2, py + 74, p.sub, 0.95f, sub);
    drect(px + 36, py + 90, pw - 72, 1, p.line);
    if (g_upd_dialog_mode == UPD_DLG_OPTIONS ||
        g_upd_dialog_mode == UPD_DLG_UPTODATE) {
        draw_upd_notes(p);
        char info[192];
        if (g_upd_dialog_mode == UPD_DLG_OPTIONS) {
            if (g_upd_asset_url[0] && g_upd_asset_size > 0)
                snprintf(info, sizeof(info), "Download: %s (%.1f MB)",
                         g_upd_asset_name,
                         g_upd_asset_size / 1048576.0);
            else if (g_upd_asset_url[0])
                snprintf(info, sizeof(info), "Download: %s",
                         g_upd_asset_name);
            else
                snprintf(info, sizeof(info),
                         "No .vpk asset in this release - use View URL.");
        } else if (g_upd_has_prev) {
            snprintf(info, sizeof(info),
                     "Latest v%s  |  Previous v%s",
                     g_upd_new_version, g_upd_prev_version);
        } else {
            snprintf(info, sizeof(info), "Latest v%s  |  No previous "
                     "release yet", g_upd_new_version);
        }
        text_center(SCR_W / 2, py + 338, p.sub, 0.9f, info);
        if (g_upd_dialog_mode == UPD_DLG_OPTIONS) {
            ui_button(px + 36, py + 356, 208, 48, 900,
                      g_upd_asset_url[0] ? "Download VPK" :
                                           "Download VPK (none)", 1);
            ui_button(px + 256, py + 356, 208, 48, 901, "View URL", 0);
            ui_button(px + 476, py + 356, 208, 48, 902, "Later", 0);
            text_center(SCR_W / 2, py + 430, p.sub, 0.9f,
                        "Up/Down Scroll notes   Left/Right Choose   "
                        "Cross Select   Circle Later");
        } else {
            ui_button(px + 146, py + 356, 208, 48, 901, "View URL", 0);
            ui_button(px + 366, py + 356, 208, 48, 902, "Close", 1);
            text_center(SCR_W / 2, py + 430, p.sub, 0.9f,
                        "Up/Down Scroll notes   Left/Right Choose   "
                        "Cross Select   Circle Close");
        }
    } else if (g_upd_dialog_mode == UPD_DLG_URL) {
        draw_wrapped(px + 60, py + 150, pw - 120, 1.05f, accent(),
                     g_upd_release_url, 4, 28);
        text_center(SCR_W / 2, py + 300, p.sub, 0.95f,
                    "Or download the .vpk here and install it");
        text_center(SCR_W / 2, py + 326, p.sub, 0.95f,
                    "from ux0:data/couchcommander/update.vpk in VitaShell.");
        ui_button(SCR_W / 2 - 110, py + 356, 220, 48, 902, "Back", 0);
        text_center(SCR_W / 2, py + 430, p.sub, 0.9f,
                    "Cross Back   Circle Back");
    } else if (g_upd_dialog_mode == UPD_DLG_PROGRESS) {
        int pct = g_upd_dl_percent;
        char line[128];
        if (pct >= 0 && g_upd_dl_kb_total > 0)
            snprintf(line, sizeof(line), "%d%%  (%d / %d KB)",
                     pct, g_upd_dl_kb_done, g_upd_dl_kb_total);
        else if (pct >= 0)
            snprintf(line, sizeof(line), "%d%%  (%d KB)",
                     pct, g_upd_dl_kb_done);
        else
            snprintf(line, sizeof(line), "%d KB downloaded...",
                     g_upd_dl_kb_done);
        text_center(SCR_W / 2, py + 180, p.ink, 1.6f, line);
        int bx = px + 80, bw = pw - 160;
        rrect(bx, py + 210, bw, 22, 11, p.card2);
        if (pct > 0)
            rrect(bx, py + 210, bw * clampi(pct, 0, 100) / 100, 22, 11,
                  accent());
        text_center(SCR_W / 2, py + 268, p.sub, 0.95f,
                    "Saving to ux0:data/couchcommander/update.vpk");
        text_center(SCR_W / 2, py + 294, p.sub, 0.95f,
                    "Later hides this - the download keeps running.");
        ui_button(SCR_W / 2 - 110, py + 356, 220, 48, 902, "Later", 0);
        text_center(SCR_W / 2, py + 430, p.sub, 0.9f,
                    "Cross / Circle Later");
    } else if (g_upd_dialog_mode == UPD_DLG_INSTALLING) {
        text_center(SCR_W / 2, py + 200, p.ink, 1.3f,
                    "Installing update...");
        text_center(SCR_W / 2, py + 240, p.sub, 0.95f,
                    "Later hides this - install keeps running.");
        ui_button(SCR_W / 2 - 110, py + 356, 220, 48, 902, "Later", 0);
        text_center(SCR_W / 2, py + 430, p.sub, 0.9f,
                    "Cross / Circle Later");
    } else if (g_upd_dialog_mode == UPD_DLG_INSTALLED) {
        text_center(SCR_W / 2, py + 190, p.ink, 1.2f,
                    "Installed. Relaunch to finish.");
        text_center(SCR_W / 2, py + 230, p.sub, 0.95f,
                    "Devices and settings are kept.");
        ui_button(SCR_W / 2 - 110, py + 356, 220, 48, 902, "Close", 1);
        text_center(SCR_W / 2, py + 430, p.sub, 0.9f,
                    "Cross / Circle Close");
    } else { /* UPD_DLG_DONE */
        const char *steps[] = {
            "Install now updates Couch Commander in place.",
            "It exits, installs, and reopens itself.",
            "",
            "Your devices and settings are kept",
            "(they live in ux0:data/couchcommander).",
            "Manual fallback: install update.vpk in VitaShell.",
        };
        int y = py + 150;
        for (unsigned i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
            text_at(px + 90, y, p.ink, 1.05f, steps[i]);
            y += 30;
        }
        ui_button(px + 146, py + 356, 208, 48, 900, "Install now", 1);
        ui_button(px + 366, py + 356, 208, 48, 902, "Later", 0);
        text_center(SCR_W / 2, py + 430, p.sub, 0.9f,
                    "Left/Right Choose   Cross Select   Circle Later");
    }
    g_draw_dx = save_dx; g_draw_dy = save_dy;
    g_local_dx = save_lx; g_local_dy = save_ly; g_local_alpha = save_a;
}

/* ---- v01.70 Report an issue (GitHub) ----
 * Justin: "have it upload any of the issues that it has to the
 * GitHub as well too if you can like within the app ... Just in
 * case other people won't do it". Creating a GitHub issue needs a
 * login token, and a token baked into a public VPK can be pulled
 * out and abused by anyone - so NO token is embedded, ever. The
 * slick honest route: this screen shows a QR code of a PREFILLED
 * GitHub issue (title + body with version + device/power
 * diagnostics auto-attached); the user scans it with a phone and
 * taps Submit on GitHub. Square saves the full untruncated
 * report to ux0:data/couchcommander/report.txt for VitaShell/FTP.
 * Diagnostics deliberately exclude pairing tokens, the Govee API
 * key, device extras (SKU/serial) and MACs; names/IPs/power-diag
 * lines are included and the screen says so. */
#define REPORT_PATH DATA_DIR "/report.txt"
static char g_report_url[440] = "";
static unsigned char g_report_qr[QR_MAX_SIZE * QR_MAX_SIZE];
static int g_report_qr_size = 0, g_report_qr_ver = 0;
static char g_report_full[8192] = "";
static int g_report_saved = 0;

/* Append src URL-encoded to dst (cap incl NUL); returns new length.
 * Space -> '+', unreserved kept, everything else %XX. */
static int report_url_append(char *dst, int cap, int len, const char *src) {
    static const char hex[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
        char enc[4]; int n;
        if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
            (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' ||
            *p == '.' || *p == '~') {
            enc[0] = (char)*p; n = 1;
        } else if (*p == ' ') {
            enc[0] = '+'; n = 1;
        } else {
            enc[0] = '%'; enc[1] = hex[*p >> 4]; enc[2] = hex[*p & 15];
            n = 3;
        }
        if (len + n >= cap) break;
        memcpy(dst + len, enc, n); len += n; dst[len] = 0;
    }
    return len;
}
/* Sanitized, truncated copy for the QR body: keeps the encoded
 * URL short (punctuation costs 3 chars each) and readable. */
static void report_sanitize(char *dst, int cap, const char *src, int max) {
    int o = 0;
    for (const char *p = src; *p && o < max && o < cap - 1; p++) {
        char c = *p;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-' ||
              c == '_' || c == ' '))
            c = ' ';
        if (c == ' ' && (o == 0 || dst[o - 1] == ' ')) continue;
        dst[o++] = c;
    }
    while (o > 0 && dst[o - 1] == ' ') o--;
    dst[o] = 0;
}

static void report_build(void) {
    /* Prefilled-issue URL. Target <= ~400 chars so the QR stays
     * at version <= 15, ECC M, with big scannable modules. */
    int len = snprintf(g_report_url, sizeof(g_report_url),
        "https://github.com/" CC_GITHUB_REPO "/issues/new?title=");
    char title[64];
    snprintf(title, sizeof(title), "[Vita v%s] Issue report",
             CC_VERSION_STR);
    len = report_url_append(g_report_url, sizeof(g_report_url), len, title);
    len += snprintf(g_report_url + len, sizeof(g_report_url) - len,
                    "&body=");
    char head[128];
    snprintf(head, sizeof(head),
             "What happened:\n\n\nDiagnostics (auto) v%s:\n",
             CC_VERSION_STR);
    len = report_url_append(g_report_url, sizeof(g_report_url), len, head);
    /* Problem devices first (No reply, Off, Checking, On) so the
     * QR truncation drops healthy devices, not the broken one. */
    static const char *short_platform[PL_COUNT] = {
        "Roku", "LG", "Samsung", "FireTV", "AndroidTV",
        "Govee", "WiZ", "Hue", "Yeelight", "Nanoleaf", "LIFX"
    };
    int order[MAX_DEVICES];
    for (int i = 0; i < g_ndevs; i++) order[i] = i;
    for (int i = 1; i < g_ndevs; i++) {
        int v = order[i], j = i - 1;
        int pv = g_devs[v].power_state == PWR_NO_REPLY ? 0 :
                 g_devs[v].power_state == PWR_OFF ? 1 :
                 g_devs[v].power_state == PWR_CHECKING ? 2 : 3;
        while (j >= 0) {
            int pj = g_devs[order[j]].power_state == PWR_NO_REPLY ? 0 :
                     g_devs[order[j]].power_state == PWR_OFF ? 1 :
                     g_devs[order[j]].power_state == PWR_CHECKING ? 2 : 3;
            if (pj <= pv) break;
            order[j + 1] = order[j]; j--;
        }
        order[j + 1] = v;
    }
    int diag_cap = g_ndevs <= 2 ? 48 : g_ndevs <= 3 ? 36 :
                   g_ndevs <= 6 ? 24 : 16;
    int shown = 0;
    for (int oi = 0; oi < g_ndevs; oi++) {
        Device *d = &g_devs[order[oi]];
        char name[28], diag[64], line[224];
        report_sanitize(name, sizeof(name), d->name, 20);
        report_sanitize(diag, sizeof(diag),
                        d->power_diag[0] ? d->power_diag
                                         : "not checked yet", diag_cap);
        snprintf(line, sizeof(line), "- %s %s %s %s %s\n",
                 name[0] ? name : "(unnamed)",
                 short_platform[d->platform], d->ip,
                 power_state_name(d->power_state), diag);
        /* reserve room for the truncation note if more remain */
        char probe[440];
        int plen = report_url_append(probe, sizeof(probe), 0, line);
        int reserve = (oi + 1 < g_ndevs) ? 32 : 0;
        if (len + plen + reserve > 400 && shown > 0) break;
        len = report_url_append(g_report_url, sizeof(g_report_url),
                                len, line);
        shown++;
    }
    if (shown < g_ndevs) {
        char note[96];
        snprintf(note, sizeof(note),
                 "...and %d more in report.txt\n", g_ndevs - shown);
        len = report_url_append(g_report_url, sizeof(g_report_url),
                                len, note);
    }
    g_report_qr_size = g_report_qr_ver = 0;
    if (qr_encode_m(g_report_url, g_report_qr,
                    &g_report_qr_size, &g_report_qr_ver) != 0)
        boot_log("report: QR encode failed url_len=%d", len);

    /* Full untruncated report for report.txt (Square). */
    int o = snprintf(g_report_full, sizeof(g_report_full),
        "Couch Commander Vita v%s - issue report\n"
        "What happened: (describe here)\n\n"
        "Diagnostics (auto-attached; pairing tokens, Govee API key, "
        "SKUs/serials and MACs are never included):\n"
        "Devices: %d\n", CC_VERSION_STR, g_ndevs);
    for (int i = 0; i < g_ndevs && o < (int)sizeof(g_report_full) - 320;
         i++) {
        Device *d = &g_devs[i];
        o += snprintf(g_report_full + o, sizeof(g_report_full) - o,
                      "- %s | %s | %s | %s | %s\n", d->name,
                      PLATFORM_NAMES[d->platform], d->ip,
                      power_state_name(d->power_state),
                      d->power_diag[0] ? d->power_diag
                                       : "not checked yet");
    }
    if (o < (int)sizeof(g_report_full) - 480)
        snprintf(g_report_full + o, sizeof(g_report_full) - o,
                 "\nPrefilled GitHub issue URL:\n%s\n"
                 "Open it, type what happened, tap Submit.\n",
                 g_report_url);
    g_report_saved = 0;
    boot_log("report built: devices=%d shown=%d url_len=%d qr_v=%d",
             g_ndevs, shown, len, g_report_qr_ver);
}
static void report_open(void) {
    report_build();
    g_screen = SCR_REPORT;
    g_focus = 0;
}
static void report_save(void) {
    sceIoMkdir("ux0:data", 0777);
    sceIoMkdir(DATA_DIR, 0777);
    SceUID fd = sceIoOpen(REPORT_PATH,
                          SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (fd < 0) {
        set_status("Could not save report.txt (0x%08x)", fd);
        boot_log("report save open failed 0x%08x", fd);
        return;
    }
    int n = (int)strlen(g_report_full);
    int w = sceIoWrite(fd, g_report_full, n);
    sceIoClose(fd);
    if (w == n) {
        g_report_saved = 1;
        set_status("Saved ux0:data/couchcommander/report.txt");
        boot_log("report saved %d bytes", n);
    } else {
        set_status("report.txt write failed");
        boot_log("report save write %d/%d", w, n);
    }
}
static void draw_report(void) {
    Palette p = pal();
    draw_header("Report an issue", "GitHub - scan with your phone");
    if (g_report_qr_size > 0) {
        int modules = g_report_qr_size + 8; /* + quiet zone */
        int scale = 344 / modules;
        if (scale < 3) scale = 3;
        int dim = modules * scale;
        int qx = 32 + (360 - dim) / 2, qy = 102;
        drect(qx, qy, dim, dim, RGBA8(0xFF, 0xFF, 0xFF, 0xFF));
        for (int y = 0; y < g_report_qr_size; y++) {
            int x = 0;
            while (x < g_report_qr_size) {
                if (!g_report_qr[y * g_report_qr_size + x]) { x++; continue; }
                int x0 = x;
                while (x < g_report_qr_size &&
                       g_report_qr[y * g_report_qr_size + x]) x++;
                drect(qx + (x0 + 4) * scale, qy + (y + 4) * scale,
                      (x - x0) * scale, scale,
                      RGBA8(0x00, 0x00, 0x00, 0xFF));
            }
        }
        text_center(qx + dim / 2, qy + dim + 24, p.ink, 1.0f,
                    "Scan, then tap Submit on GitHub");
    } else {
        text_center(212, 270, p.ink, 1.1f, "QR unavailable -");
        text_center(212, 300, p.ink, 1.1f, "use Square / URL right");
    }
    static const char *lines[] = {
        "1. Scan the QR with your phone camera.",
        "2. It opens a prefilled GitHub issue with",
        "   version + diagnostics attached.",
        "3. Type what happened, tap Submit on GitHub.",
        "   That tap is the upload.",
        "",
        "Why not upload from the Vita itself? GitHub",
        "needs a login token to create issues, and",
        "a token baked into the app could be stolen",
        "by anyone who unpacks it. So the QR hands",
        "it to your phone, signed in as you.",
        "",
        "Diagnostics: device names, IPs, power-diag",
        "lines - never tokens/keys. Edit them out",
        "on the phone before Submit if you want.",
    };
    int y = 114;
    for (unsigned i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        if (lines[i][0]) text_at(424, y, p.ink, 0.98f, lines[i]);
        y += 20;
    }
    ui_button(424, y + 4, 496, 40, 0,
              g_report_saved ? "Saved report.txt - Square saves again"
                             : "Save full report.txt (Square)", 0);
    text_at(424, y + 68, p.sub, 0.9f,
            "No camera? github.com/" CC_GITHUB_REPO "/issues");
    draw_footer("Square Save report.txt   Circle Back");
}

/* Settings / edit / about */
static void draw_settings(void) {
    Palette p = pal();
    char subtitle[96];
    snprintf(subtitle, sizeof(subtitle),
             "Couch Commander for PS Vita v%s", CC_VERSION_STR);
    draw_header("Settings", subtitle);
    const char *themes[3] = { "OLED true black (Vita 1000)", "LCD dark (Vita 2000)", "Light" };
    char label[192];
    int y = 88, bh = 27, gap = 1; /* 13 rows fit above footer */
    snprintf(label, sizeof(label), "Theme: %s", themes[clampi(g_theme, 0, 2)]);
    ui_button(180, y, 600, bh, 0, label, 0); y += bh + gap;
    snprintf(label, sizeof(label), "Accent: %s", ACCENT_NAMES[clampi(g_accent, 0, N_ACCENTS - 1)]);
    ui_button(180, y, 600, bh, 1, label, 0);
    /* accent preview dots inside the accent row */
    for (int i = 0; i < N_ACCENTS; i++)
        dcircle(616 + i * 24, y + bh / 2, i == g_accent ? 11 : 8, ACCENTS[i]);
    y += bh + gap;
    snprintf(label, sizeof(label), "Animations: %s",
             g_animations ? "On" : "Off (reduced motion)");
    ui_button(180, y, 600, bh, 2, label, 0); y += bh + gap;
    /* Govee API key: masked display, entered via system IME */
    if (g_govee_key[0]) {
        int len = strlen(g_govee_key);
        snprintf(label, sizeof(label), "Govee API key: ........%s (saved)",
                 len > 4 ? g_govee_key + len - 4 : "");
    } else {
        snprintf(label, sizeof(label),
                 "Govee API key: (none) - tap to enter");
    }
    ui_button(180, y, 600, bh, 3, label, 0); y += bh + gap;
    ui_button(180, y, 600, bh, 4, "Test Govee key", 0); y += bh + gap;
    ui_button(180, y, 600, bh, 5, "About / help", 0); y += bh + gap;
    /* ADB identity fingerprint: display only, never generates here.
       Compare with the TV Allow prompt: same MD5 = same key. */
    if (!g_adb_key_loaded) adb_key_ensure(0);
    if (g_adb_fingerprint[0])
        snprintf(label, sizeof(label), "ADB key: %s", g_adb_fingerprint);
    else
        snprintf(label, sizeof(label),
                 "ADB key: (none yet - tap to create)");
    ui_button(120, y, 720, bh, 7, label, 0); y += bh + gap;
    snprintf(label, sizeof(label), "L/R buttons: %s",
             LR_MODE_NAMES[clampi(g_lr_mode, 0, 3)]);
    ui_button(180, y, 600, bh, 8, label, 0); y += bh + gap;
    /* GitHub update check: manual row shows last-checked time,
       auto row is the persisted toggle (default on). */
    if (g_upd_busy == 1)
        snprintf(label, sizeof(label), "Check for updates: checking...");
    else if (g_upd_busy == 2 && g_upd_dl_percent >= 0)
        snprintf(label, sizeof(label),
                 "Downloading update v%s: %d%%",
                 g_upd_new_version, g_upd_dl_percent);
    else if (g_upd_busy == 2)
        snprintf(label, sizeof(label), "Downloading update v%s...",
                 g_upd_new_version);
    else {
        char when[32];
        update_last_checked_str(when, sizeof(when));
        snprintf(label, sizeof(label),
                 "Check for updates (v%s, last: %s)",
                 CC_VERSION_STR, when);
    }
    ui_button(180, y, 600, bh, 9, label, 0); y += bh + gap;
    snprintf(label, sizeof(label), "Auto-check for updates: %s",
             g_auto_update ? "On (40s after launch)" : "Off");
    ui_button(180, y, 600, bh, 10, label, 0); y += bh + gap;
    ui_button(180, y, 600, bh, 11, "Power diagnostics", 0); y += bh + gap;
    ui_button(180, y, 600, bh, 12, "Report an issue (GitHub)", 0); y += bh + gap;
    ui_button(180, y, 600, bh, 6, "Exit app", 0);
    text_center(SCR_W / 2, y + bh + 20, p.sub, 0.9f,
                "Updates: github.com/" CC_GITHUB_REPO " releases");
    draw_footer("Cross Change   Square Clear key   Circle Back");
}
static void draw_diag(void) {
    Palette p = pal();
    draw_header("Power diagnostics",
                "Network-only state - Select refreshes, Circle back");
    int y = 108;
    if (g_ndevs == 0)
        text_center(SCR_W / 2, 260, p.ink, 1.2f, "No devices yet");
    for (int i = 0; i < g_ndevs && y < SCR_H - 70; i++) {
        Device *d = &g_devs[i];
        unsigned int c = d->power_state == PWR_ON ? RGBA8(0x35,0xD6,0x5A,0xFF)
            : d->power_state == PWR_OFF ? RGBA8(0xFF,0x2D,0x2D,0xFF)
            : d->power_state == PWR_NO_REPLY ? RGBA8(0xFF,0xB0,0x2E,0xFF)
            : p.sub;
        char line[256];
        snprintf(line, sizeof(line), "%s (%s %s) - %s",
                 d->name, PLATFORM_NAMES[d->platform], d->ip,
                 power_state_name(d->power_state));
        text_at(40, y, c, 1.0f, line);
        snprintf(line, sizeof(line), "    MAC %s  |  %s",
                 d->mac[0] ? d->mac : "(none)",
                 d->power_diag[0] ? d->power_diag : "not checked yet");
        text_at(40, y + 20, p.sub, 0.88f, line);
        y += 46;
    }
    draw_footer("Select Refresh power states   Circle Back");
}
static void draw_edit(void) {
    Palette p = pal();
    if (!sel_valid()) {
        boot_log("draw_edit: invalid sel=%d ndevs=%d, going home", g_sel_dev, g_ndevs);
        g_screen = SCR_HOME;
        draw_home();
        return;
    }
    Device *d = &g_devs[g_sel_dev];
    draw_header("Edit device", d->name);
    char label[256];
    int y = 116, bh = 54, gap = 10;
    snprintf(label, sizeof(label), "Name: %s", d->name);
    ui_button(140, y, 680, bh, 0, label, 0); y += bh + gap;
    snprintf(label, sizeof(label), "Room: %s", d->room[0] ? d->room : "(none)");
    ui_button(140, y, 680, bh, 1, label, 0); y += bh + gap;
    if (d->kind == KIND_TV) {
        snprintf(label, sizeof(label), "MAC for Wake-on-LAN: %s",
                 d->mac[0] ? d->mac : "(not set)");
        ui_button(140, y, 680, bh, 2, label, 0); y += bh + gap;
    } else {
        const char *what = d->platform == PL_HUE ? "Hue light id" :
                           d->platform == PL_LIFX ? "LIFX serial (hex)" :
                           d->platform == PL_GOVEE ? "Govee SKU" : "Extra";
        snprintf(label, sizeof(label), "%s: %s", what, d->extra[0] ? d->extra : "(not set)");
        ui_button(140, y, 680, bh, 2, label, 0); y += bh + gap;
    }
    snprintf(label, sizeof(label), "Pairing token/key: %s",
             d->token[0] ? "(saved)" : "(none)");
    ui_button(140, y, 680, bh, 3, label, 0); y += bh + gap;
    ui_button(140, y, 330, bh, 4, "Pair / re-pair", 0);
    ui_button(490, y, 330, bh, 5, "Delete device", 0);
    text_center(SCR_W / 2, y + bh + 34, p.sub, 0.95f,
                "IP changes? Delete and re-add, or edit config.txt");
    draw_footer("Cross Select   Circle Back");
}
static void draw_about(void) {
    Palette p = pal();
    draw_header("About", "Couch Commander - Vita edition");
    const char *lines[] = {
        "The PS Vita has no IR blaster, so this is the network half",
        "of Couch Commander: Smart TVs + smart lights over Wi-Fi.",
        "Works: Roku, LG webOS, Samsung (ws:8001), Fire TV and",
        "Android/Google TV via ADB (enable ADB debugging, tick",
        "Always allow + Allow once), Govee LAN + cloud (API key",
        "in Settings: dynamic/DIY scenes), WiZ, Hue, Yeelight,",
        "Nanoleaf, LIFX, streaming launch, rooms, WoL, all 14",
        "animated themes (Christmas, Halloween, ...).",
        "Not yet: Samsung wss:8002 TLS pairing, IR anything",
        "(no blaster hardware). Deep sleep kills ADB: wake may",
        "need WoL (MAC in Edit) or the TV remote once.",
        "Controls: D-pad / left stick move, Cross select/play,",
        "Circle back (themes keep playing), Triangle stop theme /",
        "edit/type, Square add/search, L/R volume",
        "or rooms, right stick volume/channel or brightness/hue.",
        "Touch works everywhere too.",
        "Updates: Settings > Check for updates (auto-checks once",
        "40s after launch if enabled). The panel shows the latest",
        "and previous release notes - Up/Down or drag to scroll.",
        "Downloads land in ux0:data/couchcommander/update.vpk -",
        "install in VitaShell.",
    };
    int y = 118;
    for (unsigned i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        text_at(120, y, p.ink, 0.95f, lines[i]);
        y += 19;
    }
    draw_footer("Circle Back");
}
static void draw_keyboard(void) {
    if (!g_kb_frame_logged) {
        g_kb_frame_logged = 1;
        boot_log("keyboard first frame purpose=%d buflen=%d pool_free=%u",
                 g_kb_purpose, (int)strlen(g_kb_buf),
                 vita2d_pool_free_space());
    }
    Palette p = pal();
    draw_header(g_kb_title, g_kb_numeric ? "D-pad + Cross, or touch" : "D-pad + Cross, or touch");
    rrect(120, 104, 720, 60, 14, p.card);
    char shown[180];
    if (g_kb_purpose == KB_MIDEA_PASS) {
        int n = (int)strlen(g_kb_buf);
        if (n > 40) n = 40;
        memset(shown, '*', n);
        shown[n] = '_';
        shown[n + 1] = 0;
    } else
        snprintf(shown, sizeof(shown), "%s_", g_kb_buf);
    text_at(144, 144, p.ink, 1.35f, shown);
    if (g_kb_numeric) {
        const char *keys = "123456789.0";
        for (int i = 0; i < 12; i++) {
            int col = i % 4, row = i / 4;
            char lbl[2] = { keys[i], 0 };
            ui_button(280 + col * 108, 190 + row * 72, 96, 62, i, lbl, 0);
        }
        ui_button(280, 190 + 3 * 72, 200, 56, 90, "Delete", 0);
        ui_button(492, 190 + 3 * 72, 200, 56, 91, "Done", 1);
        ui_button(704, 190 + 3 * 72, 140, 56, 92, "Cancel", 0);
    } else {
        const char *rows[4] = {
            "1234567890",
            "qwertyuiop",
            "asdfghjkl-",
            "zxcvbnm._@",
        };
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 10; c++) {
                char lbl[2] = { rows[r][c], 0 };
                ui_button(72 + c * 84, 186 + r * 62, 74, 54, r * 10 + c, lbl, 0);
            }
        ui_button(72, 186 + 4 * 62, 240, 54, 90, "Space", 0);
        ui_button(328, 186 + 4 * 62, 200, 54, 91, "Delete", 0);
        ui_button(544, 186 + 4 * 62, 200, 54, 92, "Done", 1);
        ui_button(760, 186 + 4 * 62, 128, 54, 93, "Cancel", 0);
    }
    draw_footer("Cross Type   Square Delete   Start Done   Circle Cancel");
}
static void kb_activate(int id) {
    int len = strlen(g_kb_buf);
    if (g_kb_numeric) {
        const char *keys = "123456789.0";
        if (id >= 0 && id < 12 && len < 150) {
            g_kb_buf[len] = keys[id]; g_kb_buf[len + 1] = 0;
        } else if (id == 90 && len > 0) g_kb_buf[len - 1] = 0;
        else if (id == 91) kb_done();
        else if (id == 92) g_screen = g_kb_return;
        return;
    }
    const char *rows[4] = { "1234567890", "qwertyuiop", "asdfghjkl-", "zxcvbnm._@" };
    if (id >= 0 && id < 40 && len < 150) {
        g_kb_buf[len] = rows[id / 10][id % 10]; g_kb_buf[len + 1] = 0;
    } else if (id == 90 && len < 150) { g_kb_buf[len] = ' '; g_kb_buf[len + 1] = 0; }
    else if (id == 91 && len > 0) g_kb_buf[len - 1] = 0;
    else if (id == 92) kb_done();
    else if (id == 93) g_screen = g_kb_return;
}

/* ---------------- main ---------------- */
static void go_home(void) {
    g_screen = SCR_HOME;
    power_refresh_all(); /* fresh on/off every time Home shows */
    g_focus = n_vis > 0 ? 200 + vis_devs[0] : 400;
}
/* Explicit Home navigation: Right from a device card lands on its
 * power button, Left returns to the card, Up/Down stays in the same
 * column (cards or power buttons). Chips/Add use generic movement. */
static void home_focus_move(int dx, int dy) {
    int is_card = g_focus >= 200 && g_focus < 200 + MAX_DEVICES;
    int is_power = g_focus >= 300 && g_focus < 300 + MAX_DEVICES;
    if (!is_card && !is_power) { focus_move(dx, dy); return; }
    int idx = is_power ? g_focus - 300 : g_focus - 200;
    if (dx > 0) { if (is_card) g_focus = 300 + idx; return; }
    if (dx < 0) { if (is_power) g_focus = 200 + idx; return; }
    if (dy) {
        int pos = -1;
        for (int i = 0; i < n_vis; i++) if (vis_devs[i] == idx) pos = i;
        if (pos < 0) { if (n_vis) g_focus = 200 + vis_devs[0]; return; }
        int np = pos + dy;
        if (np >= 0 && np < n_vis)
            g_focus = (is_power ? 300 : 200) + vis_devs[np];
        else if (np < 0)
            focus_move(0, -1); /* up to room chips */
    }
}
/* L/R shoulder action per Settings mapping. dir -1 = L, +1 = R.
   Modes 0/2 are context volume/brightness (TV volume, light
   brightness; on Home they act on the focused device). Mode 1
   cycles rooms (from pad/light it returns Home first). Mode 3 off. */
static void lr_action(int dir) {
    if (g_lr_mode == 3) return;
    if (g_lr_mode == 1) {
        if (g_screen != SCR_HOME) go_home();
        cycle_room(dir);
        return;
    }
    int idx = -1;
    if (g_screen == SCR_PAD || g_screen == SCR_LIGHT) idx = g_sel_dev;
    else if (g_screen == 0 /* SCR_HOME */ && g_focus >= 200 &&
             g_focus < 200 + g_ndevs) idx = g_focus - 200;
    else if (g_screen == 0 && g_focus >= 300 &&
             g_focus < 300 + g_ndevs) idx = g_focus - 300;
    if (idx < 0 || idx >= g_ndevs) return;
    Device *d = &g_devs[idx];
    if (d->kind == KIND_TV) tv_key(idx, dir > 0 ? "volup" : "voldown");
    else { set_brightness(idx, d->brightness + dir * 10, 0); save_config(); }
}
static void handle_input(Input *in) {
    if (g_input_swallow_release) {
        if ((in->held & (SCE_CTRL_CROSS | SCE_CTRL_CIRCLE |
                         SCE_CTRL_SQUARE | SCE_CTRL_TRIANGLE |
                         SCE_CTRL_UP | SCE_CTRL_DOWN |
                         SCE_CTRL_LEFT | SCE_CTRL_RIGHT)) ||
            in->touch_down)
            return; /* dismiss press still down: eat it */
        if (now_ms() < g_input_swallow_until) return;
        g_input_swallow_release = 0;
    }
    if (g_upd_dialog_open) { update_dialog_input(in); return; }
    /* Brightness slider touch drag: capture on touch-down inside the
       (generous) hit rect, track x live, final send + save on release.
       Runs before tap/focus handling so drags never activate buttons. */
    if (g_screen == SCR_LIGHT && sel_valid()) {
        if (!g_slider_dragging && in->touch_tapped &&
            slider_hit(in->touch_x, in->touch_y)) {
            g_slider_dragging = 1;
            g_focus = SLIDER_ID;
            set_brightness(g_sel_dev, slider_pct_at(in->touch_x), 0);
            return;
        }
        if (g_slider_dragging && in->touch_down) {
            set_brightness(g_sel_dev, slider_pct_at(in->touch_x), 0);
            return;
        }
        if (g_slider_dragging && in->touch_released) {
            g_slider_dragging = 0;
            set_brightness(g_sel_dev, g_devs[g_sel_dev].brightness, 1);
            save_config();
            return;
        }
    } else {
        g_slider_dragging = 0;
    }
    /* v01.73: Google Home touch swipe. A touch starting on the
       card list is a potential swipe, so its tap is deferred to
       release: drag up/down scrolls a card per ~98px (focus
       follows to the first visible card so scroll-follow cannot
       snap back), a still touch activates the tapped button on
       release exactly as before. Scan button (above the list)
       keeps instant tap. */
    static int gh_dragging = 0, gh_drag_last_y = 0;
    static int gh_drag_accum = 0, gh_drag_total = 0;
    static int gh_tap_candidate = -1;
    int gh_deferred_tap = -1;
    if (g_screen == SCR_GHOME && g_ngh > 0) {
        if (in->touch_tapped && in->touch_y >= 160) {
            gh_dragging = 1;
            gh_drag_last_y = in->touch_y;
            gh_drag_accum = 0; gh_drag_total = 0;
            gh_tap_candidate = tapped_id(in);
        } else if (gh_dragging && in->touch_down) {
            int delta = gh_drag_last_y - in->touch_y;
            gh_drag_last_y = in->touch_y;
            gh_drag_accum += delta;
            gh_drag_total += delta < 0 ? -delta : delta;
            while (gh_drag_accum >= 98) {
                if (g_gh_scroll < g_ngh - 1) g_gh_scroll++;
                gh_drag_accum -= 98;
            }
            while (gh_drag_accum <= -98) {
                if (g_gh_scroll > 0) g_gh_scroll--;
                gh_drag_accum += 98;
            }
            if (gh_drag_total > 24)
                g_focus = 600 + g_gh_scroll * 10;
        } else if (gh_dragging && in->touch_released) {
            gh_dragging = 0;
            if (gh_drag_total <= 24 && gh_tap_candidate >= 0)
                gh_deferred_tap = gh_tap_candidate;
            gh_tap_candidate = -1;
        }
    } else {
        gh_dragging = 0; gh_tap_candidate = -1;
    }
    int tap = (g_screen == SCR_GHOME && in->touch_tapped &&
               in->touch_y >= 160 && g_ngh > 0)
                  ? -1 : tapped_id(in);
    if (gh_deferred_tap >= 0) tap = gh_deferred_tap;
    if (tap >= 0) g_focus = tap;
    int activate = -1;
    if (in->pressed & SCE_CTRL_CROSS) activate = g_focus;
    if (tap >= 0) activate = tap;
    if (activate >= 0) {
        g_press_id = activate;
        g_press_screen = g_screen;
        g_press_start = now_ms();
    }

    /* focus navigation (all screens) */
    int dx = 0, dy = 0;
    if (in->pressed & SCE_CTRL_LEFT) dx = -1;
    if (in->pressed & SCE_CTRL_RIGHT) dx = 1;
    if (in->pressed & SCE_CTRL_UP) dy = -1;
    if (in->pressed & SCE_CTRL_DOWN) dy = 1;
    if (in->lstick_x) dx = in->lstick_x;
    if (in->lstick_y) dy = in->lstick_y;
    if ((dx || dy) && g_screen == SCR_HOME) home_focus_move(dx, dy);
    else if ((dx || dy) && g_screen == SCR_PAD) pad_focus_move(dx, dy);
    else if ((dx || dy) && g_screen == SCR_GHOME)
        gh_focus_move(dx, dy); /* v01.73 list-aware, see above */
    else if (dx && g_screen == SCR_LIGHT && g_focus == SLIDER_ID &&
             sel_valid()) {
        /* Focused slider: D-pad / left stick Left/Right adjusts.
           Up/Down still moves focus away (handled below). */
        set_brightness(g_sel_dev,
                       g_devs[g_sel_dev].brightness + dx * 5, 0);
        if (dy) focus_move(0, dy);
    }
    else if (dx || dy) focus_move(dx, dy);
    /* home scrolling follows focus */
    if (g_screen == 0 /* SCR_HOME */ &&
        ((g_focus >= 200 && g_focus < 200 + MAX_DEVICES) ||
         (g_focus >= 300 && g_focus < 300 + MAX_DEVICES))) {
        int idx = g_focus >= 300 ? g_focus - 300 : g_focus - 200;
        for (int i = 0; i < n_vis; i++)
            if (vis_devs[i] == idx) {
                if (i < g_scroll) g_scroll = i;
                if (i >= g_scroll + 3) g_scroll = i - 2;
            }
    }
    /* v01.73: right stick pages the Google Home list a screenful
       at a time (focus moves with it, clamped to the ends). */
    if (g_screen == SCR_GHOME && in->rstick_y && g_ngh > 0) {
        int page = g_gh_shown > 0 ? g_gh_shown : 3;
        int idx = g_focus >= 600 ? (g_focus - 600) / 10
                                 : g_gh_scroll;
        int col = g_focus >= 600 ? (g_focus - 600) % 10 : 0;
        idx += in->rstick_y * page;
        if (idx < 0) idx = 0;
        if (idx >= g_ngh) idx = g_ngh - 1;
        if (col > gh_max_col(idx)) col = gh_max_col(idx);
        g_focus = 600 + idx * 10 + col;
        gh_scroll_follow();
    }
    if (g_screen == SCR_GHOME && (dx || dy))
        gh_scroll_follow();
    int back = (in->pressed & SCE_CTRL_CIRCLE) != 0;

    switch (g_screen) {
    case SCR_HOME:
        if (in->pressed & SCE_CTRL_SELECT) {
            power_refresh_all();
            set_status("Refreshing device power states...");
        }
        else if (in->pressed & SCE_CTRL_SQUARE) { g_screen = SCR_ADD_PLATFORM; g_focus = 0; }
        else if (in->pressed & SCE_CTRL_START) { g_screen = SCR_SETTINGS; g_focus = 0; }
        else if (in->pressed & SCE_CTRL_TRIANGLE) {
            if (g_anim_theme >= 0 && (g_focus == 200 + g_anim_dev ||
                                      g_focus == 300 + g_anim_dev)) {
                theme_stop(1); /* freeze; Triangle again = Edit */
            } else if ((g_focus >= 200 && g_focus < 200 + MAX_DEVICES && g_focus - 200 < g_ndevs) ||
                       (g_focus >= 300 && g_focus < 300 + MAX_DEVICES && g_focus - 300 < g_ndevs)) {
                g_sel_dev = g_focus >= 300 ? g_focus - 300 : g_focus - 200;
                g_screen = SCR_EDIT; g_focus = 0;
            }
        }
        else if (in->pressed & SCE_CTRL_LTRIGGER) lr_action(-1);
        else if (in->pressed & SCE_CTRL_RTRIGGER) lr_action(1);
        else if (activate >= 0) home_activate(activate);
        break;
    case SCR_GHOME:
        if (back) { go_home(); g_focus = 401; }
        else if (in->pressed & SCE_CTRL_SQUARE) {
            g_gh_scan_pending = 1;
        }
        else if ((in->pressed & SCE_CTRL_LTRIGGER) ||
                 (in->pressed & SCE_CTRL_RTRIGGER)) {
            if (g_focus >= 600) {
                int idx = (g_focus - 600) / 10;
                if (idx >= 0 && idx < g_ngh &&
                    g_gh[idx].kind == GH_CAST)
                    gh_cast_command(idx,
                        (in->pressed & SCE_CTRL_RTRIGGER)
                            ? GH_ACT_VOLUP : GH_ACT_VOLDOWN);
            }
        }
        else if (activate >= 0) ghome_activate(activate);
        break;
    case SCR_ADD_PLATFORM:
        if (back) go_home();
        else if (activate >= 0 && activate < PL_COUNT) {
            g_add_platform = activate;
            g_screen = SCR_ADD_METHOD; g_focus = 0;
        }
        break;
    case SCR_ADD_METHOD:
        if (back) { g_screen = SCR_ADD_PLATFORM; g_focus = g_add_platform; }
        else if (activate == 0) {
            discover(g_add_platform);
            g_screen = SCR_FOUND; g_focus = g_nfound ? 0 : 90;
        } else if (activate == 1) {
            kb_open(KB_MANUAL_IP, "IP address (e.g. 192.168.1.50)", "", 1, SCR_ADD_METHOD);
        }
        break;
    case SCR_FOUND:
        if (back) { g_screen = SCR_ADD_METHOD; g_focus = 0; }
        else if (activate >= 0 && activate < g_nfound) {
            Found *f = &g_found[activate];
            int idx = add_device(f->platform, f->name, f->ip, f->extra, f->token);
            if (idx >= 0) {
                g_sel_dev = idx;
                g_screen = g_devs[idx].kind == KIND_TV ? SCR_PAD : SCR_LIGHT;
                g_focus = 0;
                if (f->platform == PL_LG || f->platform == PL_SAMSUNG)
                    session_open(idx);
                if (platform_is_adb(f->platform))
                    pair_device(idx);
                if (f->platform == PL_HUE)
                    set_status("Press bridge link button, then Pair (Edit screen)");
                if (f->platform == PL_NANOLEAF)
                    set_status("Hold power 5-7s, then Pair (Edit screen)");
            }
        } else if (activate == 90) {
            discover(g_add_platform);
            g_focus = g_nfound ? 0 : 90;
        } else if (activate == 91) {
            kb_open(KB_MANUAL_IP, "IP address (e.g. 192.168.1.50)", "", 1, SCR_FOUND);
        } else if (activate == 92) {
            g_screen = SCR_ADD_METHOD; g_focus = 0;
        }
        break;
    case SCR_PAD:
        if (back) { session_close(); go_home(); }
        else if (in->pressed & SCE_CTRL_SQUARE)
            kb_open(KB_SEARCH, "Search title", "", 0, SCR_PAD);
        else if (in->pressed & SCE_CTRL_TRIANGLE)
            kb_open(KB_TYPE, "Type on TV", "", 0, SCR_PAD);
        else if (in->pressed & SCE_CTRL_LTRIGGER) lr_action(-1);
        else if (in->pressed & SCE_CTRL_RTRIGGER) lr_action(1);
        else if (in->rstick_y) tv_key(g_sel_dev, in->rstick_y < 0 ? "volup" : "voldown");
        else if (in->rstick_x) tv_key(g_sel_dev, in->rstick_x > 0 ? "chup" : "chdown");
        else if (activate >= 0) pad_activate(activate);
        break;
    case SCR_LIGHT:
        if (back) go_home(); /* theme keeps playing */
        else if (in->pressed & SCE_CTRL_TRIANGLE) {
            if (g_anim_theme >= 0 && g_anim_dev == g_sel_dev) theme_stop(1);
            else { g_screen = SCR_EDIT; g_focus = 0; }
        }
        else if (in->pressed & SCE_CTRL_LTRIGGER) lr_action(-1);
        else if (in->pressed & SCE_CTRL_RTRIGGER) lr_action(1);
        else if (in->rstick_y) {
            Device *d = &g_devs[g_sel_dev];
            int delta = in->rstick_y < 0 ? 10 : -10;
            set_brightness(g_sel_dev, d->brightness + delta, 0);
            save_config();
        } else if (g_focus == SLIDER_ID && sel_valid() &&
                   (in->held & (SCE_CTRL_LEFT | SCE_CTRL_RIGHT))) {
            /* held D-pad repeat while slider focused */
            static int hold_frames = 0;
            if (++hold_frames % 7 == 0) {
                int delta = (in->held & SCE_CTRL_RIGHT) ? 2 : -2;
                set_brightness(g_sel_dev,
                               g_devs[g_sel_dev].brightness + delta, 0);
            }
        } else if (in->rstick_x) {
            if (g_anim_dev == g_sel_dev) theme_stop(0);
            Device *d = &g_devs[g_sel_dev];
            int h, s, v; rgb_to_hsv(d->r, d->g, d->b, &h, &s, &v);
            if (s < 20) s = 100;
            hsv_to_rgb(h + in->rstick_x * 24, s, 100, &d->r, &d->g, &d->b);
            d->assumed_on = 1;
            light_apply(g_sel_dev, 2);
            save_config();
        } else if (activate >= 0) light_activate(activate);
        break;
    case SCR_SETTINGS:
        if (back) go_home();
        else if (activate == 0) { g_theme = (g_theme + 1) % 3; save_config(); }
        else if (activate == 1) { g_accent = (g_accent + 1) % N_ACCENTS; save_config(); }
        else if (activate == 2) {
            g_animations = !g_animations;
            if (!g_animations) { g_draw_dx = g_draw_dy = 0; }
            save_config();
            set_status(g_animations ? "Animations on" :
                       "Reduced motion: animations off");
        }
        else if ((in->pressed & SCE_CTRL_SQUARE) && g_focus == 3) {
            g_govee_key[0] = 0;
            save_config();
            boot_log("govee api key cleared");
            set_status("Govee API key cleared");
        }
        else if (activate == 3)
            kb_open(KB_GOVEE_KEY, "Govee API key", "", 0, SCR_SETTINGS);
        else if (activate == 4) {
            set_status("Testing Govee key...");
            draw_screen(); /* loading frame before blocking HTTPS */
            govee_test_key();
        }
        else if (activate == 5) g_screen = SCR_ABOUT;
        else if (activate == 7) {
            if (adb_key_ensure(1) == 0)
                set_status("ADB key fingerprint matches TV Allow prompt");
            else
                set_status("ADB key unavailable - see boot.log");
        }
        else if (activate == 8) {
            g_lr_mode = (g_lr_mode + 1) % 4;
            save_config();
            set_status("L/R buttons: %s (Vita volume keys are system-only)",
                       LR_MODE_NAMES[g_lr_mode]);
        }
        else if (activate == 9) update_check_start(1);
        else if (activate == 10) {
            g_auto_update = !g_auto_update;
            save_config();
            boot_log("update auto-check %s", g_auto_update ? "on" : "off");
            set_status(g_auto_update
                ? "Auto-check on - once per launch, 40s in"
                : "Auto-check off - manual check still works");
        }
        else if (activate == 11) { g_screen = SCR_DIAG; g_focus = 0; }
        else if (activate == 12) report_open();
        else if (activate == 6) {
            /* Two-step: scrolling to the bottom of Settings lands
               on Exit app; one stray Cross must not quit (the
               reported Settings-scroll "crash"). */
            static long long exit_armed_ms = 0;
            if (exit_armed_ms && now_ms() - exit_armed_ms < 3000) {
                boot_log("exit app confirmed");
                save_config_now(); sceKernelExitProcess(0);
            }
            exit_armed_ms = now_ms();
            set_status("Exit app? Press Cross again to exit");
        }
        break;
    case SCR_DIAG:
        if (back) { g_screen = SCR_SETTINGS; g_focus = 11; }
        else if (in->pressed & SCE_CTRL_SELECT) {
            power_refresh_all();
            set_status("Refreshing power states...");
        }
        break;
    case SCR_REPORT:
        if (back) { g_screen = SCR_SETTINGS; g_focus = 12; }
        else if ((in->pressed & SCE_CTRL_SQUARE) || activate == 0)
            report_save();
        break;
    case SCR_THEMES:
        if (back) { g_screen = SCR_LIGHT; g_focus = 30; } /* keeps playing */
        else if (in->pressed & SCE_CTRL_TRIANGLE) {
            if (g_anim_theme >= 0 && g_anim_dev == g_sel_dev) theme_stop(1);
            else set_status("No animation playing");
        }
        else if (activate >= 0) themes_activate(activate);
        break;
    case SCR_SCENES:
        if (back) { g_screen = SCR_LIGHT; g_focus = 31; }
        else if (activate >= 0) scenes_activate(activate);
        break;
    case SCR_ABOUT:
        if (back || activate >= 0) { g_screen = SCR_SETTINGS; g_focus = 5; }
        break;
    case SCR_EDIT: {
        if (!sel_valid()) { go_home(); break; }
        Device *d = &g_devs[g_sel_dev];
        if (back) go_home();
        else if (activate == 0) kb_open(KB_RENAME, "Device name", d->name, 0, SCR_EDIT);
        else if (activate == 1) kb_open(KB_ROOM, "Room (blank = none)", d->room, 0, SCR_EDIT);
        else if (activate == 2) {
            if (d->kind == KIND_TV) kb_open(KB_MAC, "MAC aa:bb:cc:dd:ee:ff", d->mac, 0, SCR_EDIT);
            else kb_open(KB_EXTRA, "Extra (light id / serial / SKU)", d->extra, 0, SCR_EDIT);
        }
        else if (activate == 3) kb_open(KB_TOKEN, "Pairing token / key", d->token, 0, SCR_EDIT);
        else if (activate == 4) pair_device(g_sel_dev);
        else if (activate == 5) {
            session_close();
            if (g_adb_dev == g_sel_dev) adb_close();
            else if (g_adb_dev > g_sel_dev) g_adb_dev--;
            if (g_anim_dev == g_sel_dev) theme_stop(0);
            else if (g_anim_dev > g_sel_dev) g_anim_dev--;
            memmove(&g_devs[g_sel_dev], &g_devs[g_sel_dev + 1],
                    (g_ndevs - g_sel_dev - 1) * sizeof(Device));
            g_ndevs--;
            save_config();
            set_status("Device deleted");
            go_home();
        }
        break;
    }
    case SCR_KEYBOARD:
        if (back) g_screen = g_kb_return;
        else if (in->pressed & SCE_CTRL_SQUARE) {
            int len = strlen(g_kb_buf);
            if (len > 0) g_kb_buf[len - 1] = 0;
        }
        else if (in->pressed & SCE_CTRL_START) kb_done();
        else if (activate >= 0) kb_activate(activate);
        break;
    }
}
static void draw_screen(void) {
    Palette p = pal();
    long long t = now_ms();
    if (g_screen != g_anim_screen) {
        if (g_anim_screen >= 0)
            g_transition_dir =
                screen_depth(g_screen) >= screen_depth(g_anim_screen) ? 1 : -1;
        g_anim_screen = g_screen;
        g_screen_start = t;
        if (g_screen == 0 /* SCR_HOME */) g_room_start = t;
    }
    float tt = g_animations ?
        ease_out((float)(t - g_screen_start) / 280.0f) : 1;
    g_draw_dx = (int)(g_transition_dir * 56 * (1 - tt));
    g_draw_dy = (int)(10 * (1 - tt));
    g_local_dx = g_local_dy = 0; g_local_alpha = 255;
    vita2d_set_clear_color(p.bg);
    vita2d_start_drawing();
    vita2d_clear_screen();
    vita2d_draw_rectangle(0, 0, SCR_W, SCR_H, p.bg);
    if (g_ime_active) g_draw_dx = g_draw_dy = 0; /* steady behind dialog */
    g_nbtns = 0;
    /* While the system IME is up, keep drawing the screen we came
       from underneath it; the dialog composites over the frame. */
    int draw_scr = (g_screen == SCR_KEYBOARD && g_ime_active)
                       ? g_kb_return : g_screen;
    switch (draw_scr) {
    case SCR_HOME: draw_home(); break;
    case SCR_ADD_PLATFORM: draw_add_platform(); break;
    case SCR_ADD_METHOD: draw_add_method(); break;
    case SCR_FOUND: draw_found(); break;
    case SCR_PAD: draw_pad(); break;
    case SCR_LIGHT: draw_light(); break;
    case SCR_THEMES: draw_themes(); break;
    case SCR_SCENES: draw_scenes(); break;
    case SCR_SETTINGS: draw_settings(); break;
    case SCR_DIAG: draw_diag(); break;
    case SCR_EDIT: draw_edit(); break;
    case SCR_KEYBOARD: draw_keyboard(); break;
    case SCR_ABOUT: draw_about(); break;
    case SCR_GHOME: draw_ghome(); break;
    case SCR_REPORT: draw_report(); break;
    default: draw_home(); break;
    }
    if (g_upd_dialog_open) draw_update_dialog();
    /* No translucent fade veil: it blended the new screen with the
       stale back buffer and produced double/ghosted text (footer
       especially). The push offset alone is the transition; only
       the new screen is ever drawn, on an opaque background. */
    (void)tt;
    g_draw_dx = g_draw_dy = 0;
    vita2d_end_drawing();
    /* Composite the system IME dialog over this frame. Must run
       between end_drawing and swap_buffers, every frame it is up. */
    if (g_ime_active) vita2d_common_dialog_update();
    vita2d_swap_buffers();
    memcpy(g_prev_btns, g_btns, sizeof(Btn) * g_nbtns);
    g_prev_nbtns = g_nbtns;
}
int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    boot_log("Couch Commander Vita boot v%s", CC_VERSION_STR);
    srand((unsigned)time(NULL));
    sceCtrlSetSamplingMode(SCE_CTRL_MODE_ANALOG);
    sceTouchSetSamplingState(SCE_TOUCH_PORT_FRONT, SCE_TOUCH_SAMPLING_STATE_START);
    boot_log("ctrl/touch ok");
    net_init();
    boot_log("net ready=%d", g_net_ready);
    load_config();
    boot_log("config loaded: %d devices theme=%d accent=%d animations=%d "
             "theme_speed=%d govee_key=%s auto_update=%d "
             "last_update_check=%lld",
             g_ndevs, g_theme, g_accent, g_animations, g_theme_speed,
             g_govee_key[0] ? "(saved)" : "(none)",
             g_auto_update, g_last_update_check);
    /* Advanced init with a 4 MB temp vertex pool. The in-app keyboard
       (rename) is the heaviest screen: 44 buttons, each built from
       rounded rects (filled circles) plus PGF glyph quads. With the
       default pool that frame can overflow vita2d's temp pool and
       crash on opening rename, while lighter screens survive. */
    int vr = vita2d_init_advanced(4 * 1024 * 1024);
    boot_log("vita2d_init_advanced(4MB): %d pool_free=%u", vr,
             vita2d_pool_free_space());
    int pr = sceSysmoduleLoadModule(SCE_SYSMODULE_PGF);
    boot_log("sysmodule PGF load: 0x%08x", pr);
    g_font = vita2d_load_default_pgf();
    boot_log("default pgf font: %p", (void *)g_font);
    go_home();
    boot_log("first frame");
    /* prime button list so first-frame focus/touch works */
    draw_screen();
    boot_log("first frame drawn, entering loop");
    if (g_ndevs > 0) g_focus = 200;
    update_cleanup_start(); /* post-update result, no promoter */
    g_launch_ms = now_ms(); /* auto update-check counts from here */
    if (g_auto_update)
        boot_log("update auto-check scheduled in %ds (repo %s)",
                 UPDATE_AUTO_DELAY_MS / 1000, CC_GITHUB_REPO);
    while (1) {
        Input in = poll_input();
        if (g_ime_active) ime_poll(); /* dialog owns input */
        else handle_input(&in);
        session_pump();
        power_pump();
        adb_flush_keys();
        theme_anim_pump();
        brightness_pump();
        update_pump(); /* nonblocking: polls worker result flag */
        config_pump(); /* debounced config write, off input path */
        if (g_status_ttl > 0) g_status_ttl--;
        draw_screen();
        if (g_gh_scan_pending && g_screen == SCR_GHOME) {
            g_gh_scan_pending = 0;
            gh_scan();
            g_focus = g_ngh ? 601 : 500;
        }
        sceKernelDelayThread(1000); /* ~vsync via swap; tiny yield */
    }
    return 0;
}
