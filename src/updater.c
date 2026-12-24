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
}
static vita2d_pgf *g_font;
static void draw_msg(const char *msg) {
    if (!g_font) return;
    vita2d_start_drawing();
    vita2d_clear_screen();
    vita2d_pgf_draw_text(g_font, 240, 250, RGBA8(255,255,255,255), 1.6f,
                         "Couch Commander");
    vita2d_pgf_draw_text(g_font, 240, 300, RGBA8(180,220,255,255), 1.2f,
                         msg);
    vita2d_end_drawing();
    vita2d_swap_buffers();
}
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
        scePromoterUtilityExit();
    }
    sceSysmoduleUnloadModuleInternal(
        SCE_SYSMODULE_INTERNAL_PROMOTER_UTIL);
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
/* One full attempt: fresh extract + generated head.bin + promote.
   op: 0=PromotePkg (VitaShell's op), 1=PromotePkgWithRif. */
static int try_promote(int op, const char **stage_out) {
    const char *pkg = "ux0:ptmp/pkg";
    *stage_out = "helper extract";
    int r = vpk_extract(UPDATE_VPK_PATH, pkg);
    if (r < 0) {
        pkg = DATA_DIR "/update_pkg";
        r = vpk_extract(UPDATE_VPK_PATH, pkg);
    }
    if (r < 0) return r;
    *stage_out = "helper head.bin";
    r = make_head_bin(pkg);
    if (r < 0) return r;
    *stage_out = op ? "helper promote-rif" : "helper promote";
    draw_msg("Installing update - do not close...");
    r = promoter_run(op, pkg);
    boot_log("updater try_promote op=%d pkg=%s rc=0x%08x", op, pkg, r);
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
            !strcmp(child_rel, "/sce_sys/package") ||
            !strcmp(child_rel, "/updater.self"))
            continue; /* handled last / preserved / RUNNING self:
               v01.59 hardware root cause -- in-place copy tried to
               overwrite the executing updater.self first, the
               remove/rename/truncate of a running SELF failed, and
               the whole in-place stage aborted before eboot.bin.
               updater.self is staged as updater.self.ccnew and
               swapped in by the new main on its next boot, when it
               is not running. */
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
    if (r >= 0) {
        /* Stage (never overwrite) the new helper SELF: if we were
           LoadExec'd from main, ux0:app/CCMD00001/updater.self is
           the running image. New main swaps .ccnew in on boot. */
        int sr = copy_file_verify(
            DATA_DIR "/update_pkg/updater.self",
            "ux0:app/CCMD00001/updater.self.ccnew");
        boot_log("inplace stage updater.self.ccnew rc=0x%08x", sr);
        /* Non-fatal: old helper still works for the next update,
           and a later promote refreshes it properly. */
    }
    boot_log("inplace install rc=0x%08x", r);
    if (r < 0) {
        copy_file_verify(DATA_DIR "/app_backup_files/eboot.bin",
                         "ux0:app/CCMD00001/eboot.bin");
        copy_file_verify(DATA_DIR "/app_backup_files/param.sfo",
                         "ux0:app/CCMD00001/sce_sys/param.sfo");
        boot_log("inplace failed - old eboot/param restored");
    }
    return r;
}
/* v01.59: promote ONLY after the main title process is gone.
   Hardware: main LoadExec'd the helper, so the helper occupied
   the CCMD00001 slot -- promoter refused over the "running"
   title 0x80101114 at every escalation including
   rename+promote (app0: is mounted from ux0:app/CCMD00001, so
   renaming it out from under the running process cannot clear
   the running-title registration either). The bubble helper
   (CCMDUPD01, its own title) therefore polls
   sceAppMgrGetIdByName("CCMD00001") until it reports
   not-found, destroying a lingering main title with
   sceAppMgrDestroyAppByName (VitaShell deleteApp pattern) if
   it has not exited on its own. Only then does it promote. */
static int main_title_running(SceUID *pid_out) {
    SceUID pid = 0;
    int r = sceAppMgrGetIdByName(&pid, "CCMD00001");
    if (pid_out) *pid_out = pid;
    if (r >= 0) return 1;
    if (r == (int)0x80802012) return 0; /* SCE_APPMGR_ERROR_NOT_FOUND */
    boot_log("wait main closed: GetIdByName rc=0x%08x", r);
    return -1; /* unknown: caller treats as closed after delay */
}
static void wait_main_closed(void) {
    draw_msg("Waiting for Couch Commander to close...");
    for (int i = 0; i < 32; i++) { /* up to ~8s for clean exit */
        SceUID pid = 0;
        int run = main_title_running(&pid);
        if (run == 0) {
            boot_log("wait main closed: gone after %dms", i * 250);
            return;
        }
        if (run < 0) break;
        if (i == 0)
            boot_log("wait main closed: CCMD00001 still running pid=0x%08x",
                     pid);
        sceKernelDelayThread(250 * 1000);
    }
    SceUID pid = 0;
    if (main_title_running(&pid) == 1) {
        int dr = sceAppMgrDestroyAppByName("CCMD00001");
        boot_log("wait main closed: DestroyAppByName rc=0x%08x", dr);
        for (int i = 0; i < 60; i++) { /* up to ~15s teardown */
            if (main_title_running(NULL) != 1) {
                boot_log("wait main closed: gone after destroy %dms",
                         i * 250);
                return;
            }
            sceKernelDelayThread(250 * 1000);
        }
        boot_log("wait main closed: STILL running after destroy");
    }
    /* Small settle so shell/app.db teardown lands before promote. */
    sceKernelDelayThread(1000 * 1000);
}
int main(int argc, char *argv[]) {
    /* v01.56: main LoadExecs us from app0:updater.self with
       argv[1]="from-main"; then app0: is Couch Commander's dir
       and app0:eboot.bin is the (newly installed) main. Opened
       as the helper bubble, app0: is our own dir instead. */
    int from_main = argc > 1 && argv[1] &&
                    !strcmp(argv[1], "from-main");
    boot_log("updater helper boot v01.60 argc=%d argv1=%s", argc,
             argc > 1 && argv[1] ? argv[1] : "(none)");
    vita2d_init_advanced(1024 * 1024);
    sceSysmoduleLoadModule(SCE_SYSMODULE_PGF);
    g_font = vita2d_load_default_pgf();
    draw_msg("Installing update - do not close...");
    const char *stage = "helper promote";
    int r = -1;
    if (from_main) {
        /* We occupy the CCMD00001 slot (main LoadExec'd us):
           promoting now is guaranteed 0x80101114, rename or not.
           In-place first -- it needs no promoter and no shell
           dialog, and v01.59 fixes its running-self abort.
           Only if in-place fails do we hand off to the helper
           BUBBLE and exit this process, so the bubble can wait
           for CCMD00001 to close and then promote cleanly. */
        const char *st_ip = stage;
        r = try_inplace(&st_ip);
        if (r >= 0) {
            stage = st_ip;
        } else {
            boot_log("from-main inplace failed rc=0x%08x - handing "
                     "off to helper bubble, exiting main slot", r);
            draw_msg("Installing update - do not close...");
            int lr = sceAppMgrLaunchAppByName(0x60000,
                                              "CCMDUPD01", NULL);
            boot_log("helper bubble launch by-name rc=0x%08x", lr);
            if (lr < 0) {
                lr = sceAppMgrLaunchAppByUri(
                    0x20000, "psgm:play?titleid=CCMDUPD01");
                boot_log("helper bubble launch by-uri rc=0x%08x", lr);
            }
            if (lr >= 0) {
                /* Exit the main-title process BEFORE any promote.
                   Bubble helper waits for CCMD00001 to close
                   (wait_main_closed) and owns result + relaunch.
                   Pending flag stays set; no result written here. */
                sceKernelDelayThread(700 * 1000);
                sceKernelExitProcess(0);
                return 0;
            }
            boot_log("helper bubble launch failed - falling through "
                     "to promote escalations in main slot");
        }
    }
    if (!from_main) {
        /* Bubble helper, own title: main must be fully closed
           before promote (see wait_main_closed). */
        wait_main_closed();
        r = try_promote(0, &stage);            /* VitaShell op */
        if (r < 0) {
            sceKernelDelayThread(3000 * 1000);
            r = try_promote(1, &stage);        /* WithRif variant */
        }
        if (r < 0) {
            const char *st_ip = stage;
            r = try_inplace(&st_ip);
            if (r >= 0) stage = st_ip;
        }
    }
    if (r < 0 && !from_main) {
        /* Delete the old title first, then promote fresh: bypasses
           update-over-existing refusal entirely. Config/devices in
           DATA_DIR are untouched; staged update.vpk + this helper
           bubble survive a failure here for manual retry. */
        stage = "helper delete+promote";
        int dr = promoter_run(2, "CCMD00001");
        boot_log("updater delete old title rc=0x%08x", dr);
        remove_tree("ux0:patch/CCMD00001");
        remove_tree("ux0:addcont/CCMD00001");
        sceKernelDelayThread(2000 * 1000);
        const char *st2 = stage;
        r = try_promote(0, &st2);
        if (r < 0) stage = "helper delete+promote";
    }
    if (r < 0 && !from_main) {
        /* Last resort (main title already closed, so the rename
           can actually clear the registration): rename the old
           app dir to a reversible
           backup (works even if the title is somehow still
           registered/running), promote fresh, restore on failure
           so the bubble survives. */
        stage = "helper rename+promote";
        remove_tree(DATA_DIR "/app_backup");
        int rr = sceIoRename("ux0:app/CCMD00001",
                             DATA_DIR "/app_backup");
        boot_log("updater rename old app rc=0x%08x", rr);
        remove_tree("ux0:patch/CCMD00001");
        remove_tree("ux0:addcont/CCMD00001");
        const char *st2 = stage;
        r = try_promote(0, &st2);
        if (r < 0) {
            stage = "helper rename+promote";
            SceIoStat st;
            if (sceIoGetstat("ux0:app/CCMD00001", &st) < 0 &&
                sceIoGetstat(DATA_DIR "/app_backup", &st) >= 0) {
                int br = sceIoRename(DATA_DIR "/app_backup",
                                     "ux0:app/CCMD00001");
                boot_log("updater restore backup rc=0x%08x", br);
            }
        } else {
            remove_tree(DATA_DIR "/app_backup");
        }
    }
    boot_log("updater finished stage=%s rc=0x%08x", stage, r);
    write_result(r >= 0, stage, r);
    draw_msg(r >= 0 ? "Update installed - reopening..."
                    : "Update failed - reopening...");
    /* Fully automatic reopen (v01.40): launch by name with the
       usual 0x60000 flags (LiveArea-off + exit-to) and exit
       immediately. URI launch at 0x20000 while the helper was
       still running made SceShell ask Justin to click Close
       before Couch Commander would reopen (hardware v01.39). */
    sceKernelDelayThread(300 * 1000);
    /* Relaunch v01.54: LoadExec main eboot in-place first (same
       process slot whether we were LoadExec'd from main or opened
       as the helper bubble -- no SceShell switch either way);
       by-name/URI fallbacks keep the proven hands-off path. */
    int lr = -1;
    if (from_main) {
        char *margv[] = { "eboot.bin", NULL };
        lr = sceAppMgrLoadExec("app0:eboot.bin", margv, NULL);
        boot_log("updater relaunch main LoadExec app0 rc=0x%08x", lr);
    }
    lr = sceAppMgrLaunchAppByName(0x60000, "CCMD00001", NULL);
    boot_log("updater relaunch main by-name rc=0x%08x", lr);
    if (lr < 0) {
        lr = sceAppMgrLaunchAppByUri(
            0x20000, "psgm:play?titleid=CCMD00001");
        boot_log("updater relaunch main by-uri rc=0x%08x", lr);
    }
    sceKernelDelayThread(700 * 1000);
    sceKernelExitProcess(0);
    return 0;
}
