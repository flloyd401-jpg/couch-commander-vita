/* Couch Commander updater helper (CCMDUPD01).
 * The promoter refuses to install over the RUNNING title
 * (0x80101114 -- same reason VitaShell cannot install a new
 * VitaShell.vpk from itself). So Couch Commander installs this
 * tiny helper, launches it and exits; the helper promotes the
 * downloaded update.vpk over CCMD00001 while it is not running,
 * writes update_result.txt, relaunches Couch Commander and
 * exits. Couch Commander then deletes this helper bubble.
 * Pattern matches PSVitaAlive (PSVAUPDT1) / NFSU2 updater. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <psp2/appmgr.h>
#include <psp2/io/dirent.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/promoterutil.h>
#include <psp2/sysmodule.h>
#include <vita2d.h>
#include <mbedtls/sha1.h>
#include <zlib.h>
#define DATA_DIR "ux0:data/couchcommander"
#define UPDATE_VPK_PATH DATA_DIR "/update.vpk"
static void copy_str(char *dst, int cap, const char *src) {
    if (cap <= 0) return;
    int i = 0;
    if (src) for (; src[i] && i < cap - 1; i++) dst[i] = src[i];
    dst[i] = 0;
}
/* v01.61 verbose on-screen stage log. Justin's v01.59->v01.60
 * video showed only "Installing update - do not close..." for
 * ~25s, then failure -- no way to tell which stage hung or
 * failed. Every stage now draws on screen (last 16 lines, with
 * elapsed seconds) AND appends to updater.log, and the final
 * screen holds a few seconds before relaunch so it can be
 * photographed. */
static vita2d_pgf *g_font;
#define STAGE_LINES 16
static char g_stage[STAGE_LINES][128];
static int g_stage_n;
static unsigned int g_boot_us;
static void draw_stage(void) {
    if (!g_font) return;
    vita2d_start_drawing();
    vita2d_clear_screen();
    vita2d_pgf_draw_text(g_font, 40, 44, RGBA8(255,255,255,255), 1.4f,
                         "Couch Commander - CC Updater v01.65");
    int first = g_stage_n > STAGE_LINES ? g_stage_n - STAGE_LINES : 0;
    for (int i = first; i < g_stage_n; i++) {
        unsigned int col = (i == g_stage_n - 1)
            ? RGBA8(140,255,170,255) : RGBA8(200,220,255,255);
        vita2d_pgf_draw_text(g_font, 40, 84 + (i - first) * 27,
                             col, 0.95f, g_stage[i % STAGE_LINES]);
    }
    vita2d_end_drawing();
    vita2d_swap_buffers();
}
static void boot_log(const char *fmt, ...) {
    char line[512];
    va_list ap; va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    sceIoMkdir("ux0:data", 0777);
    sceIoMkdir(DATA_DIR, 0777);
    SceUID fd = sceIoOpen(DATA_DIR "/updater.log",
                          SCE_O_WRONLY | SCE_O_CREAT | SCE_O_APPEND, 0666);
    if (fd >= 0) {
        sceIoWrite(fd, line, strlen(line));
        sceIoWrite(fd, "\n", 1);
        sceIoClose(fd);
    }
    unsigned int el = g_boot_us
        ? (sceKernelGetProcessTimeLow() - g_boot_us) / 1000000 : 0;
    snprintf(g_stage[g_stage_n % STAGE_LINES],
             sizeof(g_stage[0]), "[%us] %.110s", el, line);
    g_stage_n++;
    draw_stage();
}
static void draw_msg(const char *msg) { boot_log("%s", msg); }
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
        "ux0:app/CCMDUPD01/sce_sys/package/head.bin", &head_size);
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
        /* PSVitaAlive rule: soft scePromoterUtilityExit only;
           aggressive PAF/promoter unload after promote was
           linked to hangs on device. We exit right after. */
        scePromoterUtilityExit();
    }
    return r;
}
static void write_result(int ok, const char *stage, int err) {
    SceUID fd = sceIoOpen(DATA_DIR "/update_result.txt",
                          SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (fd < 0) return;
    char buf[256];
    int n = snprintf(buf, sizeof(buf), "%s %s 0x%08x\n",
                     ok ? "ok" : "err", stage, err);
    sceIoWrite(fd, buf, n);
    sceIoClose(fd);
}
/* v01.63: VitaShell/VHBB helper promote, verbatim shape.
   Every hardware-proven helper self-update (VitaShell
   VSUPDATER, VHBB VHBBUPDT1, EasyVPK) does exactly this:
   PAF argp {0x180000,-1,-1,1,-1,-1}, load promoter, Init,
   SYNC scePromoterUtilityPromotePkgWithRif(staged, 1), Exit,
   unload promoter, unload PAF. No async PromotePkg in the
   helper (proven only from a main app installing OTHER
   titles), no GetState poll needed (sync), no in-place copy
   before it. PSVitaAlive async variant also exists; sync
   WithRif is the majority-proven helper path. */
static int promoter_run_sync_withrif(const char *path) {
    static uint32_t argp[] = { 0x180000, 0xFFFFFFFF, 0xFFFFFFFF,
                               1, 0xFFFFFFFF, 0xFFFFFFFF };
    int result = 0;
    SceSysmoduleOpt opt;
    memset(&opt, 0, sizeof(opt));
    opt.flags = sizeof(opt);
    opt.result = &result;
    opt.unused[0] = -1; opt.unused[1] = -1;
    int r = sceSysmoduleLoadModuleInternalWithArg(
        SCE_SYSMODULE_INTERNAL_PAF, sizeof(argp), argp, &opt);
    boot_log("helper ScePaf load 0x%08x", r);
    if (r < 0) return r;
    r = sceSysmoduleLoadModuleInternal(
        SCE_SYSMODULE_INTERNAL_PROMOTER_UTIL);
    boot_log("helper promoter module load 0x%08x", r);
    if (r < 0) return r;
    r = scePromoterUtilityInit();
    boot_log("helper promoter init 0x%08x", r);
    if (r < 0) return r;
    draw_msg("Installing update - do not close...");
    r = scePromoterUtilityPromotePkgWithRif(path, 1);
    boot_log("helper PromotePkgWithRif(%s,1) sync rc=0x%08x", path, r);
    int er = scePromoterUtilityExit();
    boot_log("helper promoter exit 0x%08x", er);
    sceSysmoduleUnloadModuleInternal(
        SCE_SYSMODULE_INTERNAL_PROMOTER_UTIL);
    SceSysmoduleOpt opt2;
    memset(&opt2, 0, sizeof(opt2));
    sceSysmoduleUnloadModuleInternalWithArg(
        SCE_SYSMODULE_INTERNAL_PAF, 0, NULL, &opt2);
    return r;
}
/* Promote the staged new main. Main staged it at
   ux0:data/cc_pkg (extract + head.bin) before launching us,
   VitaShell-style; if staging is missing (old main), extract
   update.vpk there ourselves. Verify TITLE_ID before promote
   (VitaShell/VHBB helpers all check), verify eboot after. */
static int try_promote_staged(const char **stage_out) {
    const char *pkg = "ux0:data/cc_pkg";
    *stage_out = "helper stage";
    SceIoStat st;
    int r = 0;
    if (sceIoGetstat("ux0:data/cc_pkg/sce_sys/param.sfo", &st) < 0) {
        boot_log("staged pkg missing - extracting update.vpk");
        r = vpk_extract(UPDATE_VPK_PATH, pkg);
        if (r >= 0) { *stage_out = "helper head.bin"; r = make_head_bin(pkg); }
        if (r < 0) return r;
    }
    int sfo_size = 0;
    unsigned char *sfo = read_file_alloc(
        "ux0:data/cc_pkg/sce_sys/param.sfo", &sfo_size);
    char tid[16] = "";
    if (sfo) sfo_get_string(sfo, sfo_size, "TITLE_ID", tid, sizeof(tid));
    free(sfo);
    boot_log("staged TITLE_ID=%s", tid);
    if (strcmp(tid, "CCMD00001")) return -321;
    *stage_out = "helper promote-rif";
    r = promoter_run_sync_withrif(pkg);
    if (r >= 0) {
        if (sceIoGetstat("ux0:app/CCMD00001/eboot.bin", &st) < 0
            || st.st_size <= 0) {
            boot_log("promote ok but eboot missing!");
            return -320;
        }
        boot_log("promote verified eboot=%lld bytes",
                 (long long)st.st_size);
    }
    return r;
}

/* In-place install fallback (v01.54). If main LoadExec'd us, this
   process still occupies the CCMD00001 slot, so the promoter may
   refuse over the "running" title exactly as before. Copying the
   extracted VPK file-by-file over ux0:app/CCMD00001 needs no
   promoter and no shell (vita_loader self-update pattern: app dir
   cannot be swapped while mounted, but files can be rewritten).
   eboot.bin is written before param.sfo so APP_VER only flips
   once the new binary is fully in place; old eboot/param are
   backed up first and restored on any failure. sce_sys/package
   (installed head.bin/registration) is left untouched. */
static int copy_file_verify(const char *src, const char *dst) {
    SceUID in = sceIoOpen(src, SCE_O_RDONLY, 0);
    if (in < 0) return in;
    long long sz = sceIoLseek(in, 0, SCE_SEEK_END);
    sceIoLseek(in, 0, SCE_SEEK_SET);
    mkdirs_for(dst);
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.ccnew", dst);
    sceIoRemove(tmp);
    SceUID out = sceIoOpen(tmp, SCE_O_WRONLY | SCE_O_CREAT |
                           SCE_O_TRUNC, 0666);
    if (out < 0) { sceIoClose(in); return out; }
    char buf[32768];
    long long done = 0;
    int r = 0;
    while (done < sz) {
        int want = (int)((sz - done) > (long long)sizeof(buf)
                         ? sizeof(buf) : (sz - done));
        int n = sceIoRead(in, buf, want);
        if (n <= 0) { r = n < 0 ? n : -300; break; }
        if (sceIoWrite(out, buf, n) != n) { r = -301; break; }
        done += n;
    }
    sceIoClose(in);
    sceIoClose(out);
    if (r < 0) { sceIoRemove(tmp); return r; }
    sceIoRemove(dst);
    r = sceIoRename(tmp, dst);
    if (r < 0) { /* rename across mount may fail: direct copy */
        in = sceIoOpen(tmp, SCE_O_RDONLY, 0);
        out = sceIoOpen(dst, SCE_O_WRONLY | SCE_O_CREAT |
                        SCE_O_TRUNC, 0666);
        if (in < 0 || out < 0) return -302;
        done = 0; r = 0;
        while (done < sz) {
            int want = (int)((sz - done) > (long long)sizeof(buf)
                             ? sizeof(buf) : (sz - done));
            int n = sceIoRead(in, buf, want);
            if (n <= 0) { r = -303; break; }
            if (sceIoWrite(out, buf, n) != n) { r = -304; break; }
            done += n;
        }
        sceIoClose(in); sceIoClose(out);
        sceIoRemove(tmp);
        if (r < 0) return r;
    }
    SceIoStat st;
    if (sceIoGetstat(dst, &st) < 0 || st.st_size != sz) return -305;
    return 0;
}
static int inplace_copy_tree(const char *src_dir, const char *dst_dir,
                             const char *rel) {
    char src[512];
    snprintf(src, sizeof(src), "%s%s", src_dir, rel);
    SceUID d = sceIoDopen(src);
    if (d < 0) return d;
    SceIoDirent ent;
    int r = 0;
    while (sceIoDread(d, &ent) > 0) {
        if (!strcmp(ent.d_name, ".") || !strcmp(ent.d_name, ".."))
            continue;
        char child_rel[512];
        snprintf(child_rel, sizeof(child_rel), "%s/%s", rel,
                 ent.d_name);
        if (!strcmp(child_rel, "/eboot.bin") ||
            !strcmp(child_rel, "/sce_sys/param.sfo") ||
            !strcmp(child_rel, "/sce_sys/package"))
            continue; /* handled last / installed registration
               preserved. v01.61: in-place only ever runs from
               the helper BUBBLE (a different title), so writing
               ux0:app/CCMD00001 is allowed -- from the main slot
               it was 0x8001000d (own directory) every time. */
        if (SCE_S_ISDIR(ent.d_stat.st_mode)) {
            r = inplace_copy_tree(src_dir, dst_dir, child_rel);
        } else {
            char s2[512], d2[512];
            snprintf(s2, sizeof(s2), "%s%s", src_dir, child_rel);
            snprintf(d2, sizeof(d2), "%s%s", dst_dir, child_rel);
            r = copy_file_verify(s2, d2);
            boot_log("inplace copy %s rc=0x%08x", child_rel, r);
        }
        if (r < 0) break;
    }
    sceIoDclose(d);
    return r;
}
static int try_inplace(const char **stage_out) {
    *stage_out = "helper in-place";
    const char *pkg = DATA_DIR "/update_pkg";
    int r = vpk_extract(UPDATE_VPK_PATH, pkg);
    if (r < 0) return r;
    /* sanity: extracted param.sfo must be our title */
    int sfo_size = 0;
    unsigned char *sfo = read_file_alloc(
        DATA_DIR "/update_pkg/sce_sys/param.sfo", &sfo_size);
    if (!sfo) return -310;
    char tid[16] = "";
    sfo_get_string(sfo, sfo_size, "TITLE_ID", tid, sizeof(tid));
    free(sfo);
    if (strcmp(tid, "CCMD00001")) return -311;
    draw_msg("Installing update - do not close...");
    /* backup current eboot/param for restore-on-failure */
    ensure_dir(DATA_DIR "/app_backup_files");
    copy_file_verify("ux0:app/CCMD00001/eboot.bin",
                     DATA_DIR "/app_backup_files/eboot.bin");
    copy_file_verify("ux0:app/CCMD00001/sce_sys/param.sfo",
                     DATA_DIR "/app_backup_files/param.sfo");
    r = inplace_copy_tree(pkg, "ux0:app/CCMD00001", "");
    if (r >= 0)
        r = copy_file_verify(DATA_DIR "/update_pkg/eboot.bin",
                             "ux0:app/CCMD00001/eboot.bin");
    if (r >= 0)
        r = copy_file_verify(
            DATA_DIR "/update_pkg/sce_sys/param.sfo",
            "ux0:app/CCMD00001/sce_sys/param.sfo");
    boot_log("in-place install rc=0x%08x", r);
    if (r < 0) {
        copy_file_verify(DATA_DIR "/app_backup_files/eboot.bin",
                         "ux0:app/CCMD00001/eboot.bin");
        copy_file_verify(DATA_DIR "/app_backup_files/param.sfo",
                         "ux0:app/CCMD00001/sce_sys/param.sfo");
        boot_log("inplace failed - old eboot/param restored");
    }
    return r;
}
int main(int argc, char *argv[]) {
    /* v01.61: this helper ONLY installs as its own bubble title
       (CCMDUPD01). If an old main LoadExec'd us into the
       CCMD00001 slot (argv "from-main", v01.54-v01.60 path), we
       can neither write our own directory (0x8001000d) nor
       promote over the running title (0x80101114) -- so hand
       straight off to the bubble and exit that slot. */
    int from_main = argc > 1 && argv[1] &&
                    !strcmp(argv[1], "from-main");
    g_boot_us = sceKernelGetProcessTimeLow();
    vita2d_init_advanced(1024 * 1024);
    sceSysmoduleLoadModule(SCE_SYSMODULE_PGF);
    g_font = vita2d_load_default_pgf();
    boot_log("CC Updater v01.66 boot argc=%d argv1=%s%s", argc,
             argc > 1 && argv[1] ? argv[1] : "(none)",
             from_main ? " (main slot!)" : " (bubble)");
    if (from_main) {
        boot_log("main slot cannot install - launching bubble");
        int lr = sceAppMgrLaunchAppByUri(
            0xFFFFF, "psgm:play?titleid=CCMDUPD01");
        boot_log("bubble launch by-uri rc=0x%08x", lr);
        if (lr < 0) {
            lr = sceAppMgrLaunchAppByName(0x60000,
                                          "CCMDUPD01", NULL);
            boot_log("bubble launch by-name rc=0x%08x", lr);
        }
        if (lr >= 0) {
            sceKernelExitProcess(0);
            return 0;
        }
        boot_log("bubble launch FAILED - cannot install here");
        write_result(0, "helper bubble launch", lr);
        sceKernelDelayThread(4000 * 1000);
        sceKernelExitProcess(0);
        return 0;
    }
    /* Bubble title. v01.63 pure proven flow (VitaShell /
       VHBB / EasyVPK / PSVitaAlive research): DestroyOtherApp
       FIRST (guarantees old main dead before promote -- the
       missing piece in every 0x80101114 failure; no
       wait-closed poll, no DestroyAppByName in any proven
       helper), then sync PromotePkgWithRif of the staged
       pkg. In-place copy is ONLY a fallback if promote
       fails -- never before it (v01.61 copy-then-promote
       hybrid appears in no proven app, and a failing
       promote-sync could destroy the good in-place install
       while reporting ok). */
    {
        int dr = sceAppMgrDestroyOtherApp();
        boot_log("DestroyOtherApp rc=0x%08x", dr);
    }
    const char *stage = "helper promote-rif";
    int r = try_promote_staged(&stage);
    if (r < 0) {
        boot_log("promote failed rc=0x%08x - in-place fallback", r);
        r = try_inplace(&stage);
    }
    boot_log("finished stage=%s rc=0x%08x", stage, r);
    write_result(r >= 0, stage, r);
    boot_log(r >= 0 ? "UPDATE INSTALLED - reopening in 3s"
                    : "UPDATE FAILED - reopening in 6s (photo this)");
    /* Hold the stage log on screen so Justin can photograph it,
       longer on failure. Then relaunch main hands-off
       (by-name 0x60000 was proven helper->main; URI fallback)
       and exit immediately. No LoadExec. */
    sceKernelDelayThread((r >= 0 ? 3000 : 6000) * 1000);
    /* Proven helper->main: LaunchAppByUri 0xFFFFF (VitaShell/
       VHBB/PSVitaAlive both directions), 250ms settle (VHBB),
       ExitProcess. ByName 0x60000 only as fallback. */
    sceKernelDelayThread(250 * 1000);
    /* v01.66 verified relaunch, same rule as main->helper:
       never exit blind into LiveArea. Launch, confirm the
       main process exists, retry in-app for ~16s; only then
       exit (or give up after every try, stage log held). */
    for (int t = 0; t < 8; t++) {
        int lr;
        if (t == 2 || t == 5) {
            lr = sceAppMgrLaunchAppByName(0x60000, "CCMD00001", NULL);
            boot_log("relaunch main try %d by-name rc=0x%08x",
                     t + 1, lr);
        } else {
            lr = sceAppMgrLaunchAppByUri(
                0xFFFFF, "psgm:play?titleid=CCMD00001");
            boot_log("relaunch main try %d by-uri 0xFFFFF "
                     "rc=0x%08x", t + 1, lr);
        }
        for (int w = 0; w < 20; w++) {
            sceKernelDelayThread(100 * 1000);
            SceUID mpid = 0;
            int gr = sceAppMgrGetIdByName(&mpid, "CCMD00001");
            if (gr >= 0 && mpid > 0) {
                boot_log("main confirmed running pid=0x%08x "
                         "after %d relaunch tr%s - exiting",
                         mpid, t + 1, t == 0 ? "y" : "ies");
                sceKernelExitProcess(0);
                return 0;
            }
        }
    }
    boot_log("relaunch main FAILED after 8 tries - exiting");
    sceKernelExitProcess(0);
    return 0;
}
