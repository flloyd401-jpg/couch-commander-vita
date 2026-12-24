/* qr.h - compact byte-mode QR encoder, ECC level M, versions 1..15.
 * Written for Couch Commander Vita v01.70 "Report an issue": the
 * report screen shows a QR of a prefilled GitHub issue URL (no
 * token is ever embedded in the app - the user scans with a phone
 * and taps Submit there). Algorithm follows the QR spec structure
 * (Reed-Solomon over GF(256)/0x11D, block interleaving, mask
 * penalty selection, BCH format/version info), in the same shape
 * as Nayuki's public-domain-style qrcodegen. No dependencies beyond
 * string.h, so it host-compiles standalone for decode testing.
 *
 * qr_encode_m(text, out, &size, &version): out must hold
 * QR_MAX_SIZE*QR_MAX_SIZE bytes, row-major, 1 = dark module.
 * Returns 0 on success, -1 if text exceeds version 15-M capacity
 * (412 bytes). Picks the smallest version that fits. */
#ifndef CC_QR_H
#define CC_QR_H
#include <string.h>

#define QR_MAX_VER 15
#define QR_MAX_SIZE (4 * QR_MAX_VER + 17) /* 77 */

static const signed char qr_ecc_per_block_m[QR_MAX_VER] = {
    10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24
};
static const signed char qr_num_blocks_m[QR_MAX_VER] = {
    1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10
};
/* Alignment pattern centers, versions 2..15 (0 = end). */
static const signed char qr_align[QR_MAX_VER - 1][4] = {
    {6, 18, 0, 0}, {6, 22, 0, 0}, {6, 26, 0, 0}, {6, 30, 0, 0},
    {6, 34, 0, 0}, {6, 22, 38, 0}, {6, 24, 42, 0}, {6, 26, 46, 0},
    {6, 28, 50, 0}, {6, 30, 54, 0}, {6, 32, 58, 0}, {6, 34, 62, 0},
    {6, 26, 46, 66}, {6, 26, 48, 70}
};

static unsigned char qr_mod[QR_MAX_SIZE][QR_MAX_SIZE];
static unsigned char qr_func[QR_MAX_SIZE][QR_MAX_SIZE];
static unsigned char qr_best[QR_MAX_SIZE][QR_MAX_SIZE];
static int qr_size;

static int qr_raw_codewords(int ver) {
    int result = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
        int num_align = ver / 7 + 2;
        result -= (25 * num_align - 10) * num_align - 55;
        if (ver >= 7) result -= 36;
    }
    return result / 8;
}
static int qr_data_codewords(int ver) {
    return qr_raw_codewords(ver) -
           qr_ecc_per_block_m[ver - 1] * qr_num_blocks_m[ver - 1];
}

static unsigned char qr_gf_mul(unsigned char x, unsigned char y) {
    int z = 0;
    for (int i = 7; i >= 0; i--) {
        z = (z << 1) ^ ((z >> 7) * 0x11D);
        if (((y >> i) & 1) != 0) z ^= x;
    }
    return (unsigned char)z;
}
/* Reed-Solomon ECC for one block; ecc_out holds degree bytes. */
static void qr_rs_ecc(const unsigned char *data, int len, int degree,
                      unsigned char *ecc_out) {
    unsigned char divisor[30];
    memset(divisor, 0, sizeof(divisor));
    divisor[degree - 1] = 1;
    int root = 1;
    for (int i = 0; i < degree; i++) {
        for (int j = 0; j < degree; j++) {
            divisor[j] = qr_gf_mul(divisor[j], (unsigned char)root);
            if (j + 1 < degree) divisor[j] ^= divisor[j + 1];
        }
        root = qr_gf_mul((unsigned char)root, 0x02);
    }
    memset(ecc_out, 0, degree);
    for (int i = 0; i < len; i++) {
        int factor = data[i] ^ ecc_out[0];
        memmove(ecc_out, ecc_out + 1, degree - 1);
        ecc_out[degree - 1] = 0;
        for (int j = 0; j < degree; j++)
            ecc_out[j] ^= qr_gf_mul(divisor[j], (unsigned char)factor);
    }
}

static void qr_set_func(int x, int y, int dark) {
    if (x >= 0 && x < qr_size && y >= 0 && y < qr_size) {
        qr_mod[y][x] = (unsigned char)(dark != 0);
        qr_func[y][x] = 1;
    }
}
static int qr_get_bit(int x, int i) { return (x >> i) & 1; }

static void qr_draw_format(int mask) {
    int data = (0 << 3) | mask; /* ECC M format indicator = 00 */
    int rem = data;
    for (int i = 0; i < 10; i++)
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    int bits = ((data << 10) | rem) ^ 0x5412;
    for (int i = 0; i <= 5; i++) qr_set_func(8, i, qr_get_bit(bits, i));
    qr_set_func(8, 7, qr_get_bit(bits, 6));
    qr_set_func(8, 8, qr_get_bit(bits, 7));
    qr_set_func(7, 8, qr_get_bit(bits, 8));
    for (int i = 9; i < 15; i++)
        qr_set_func(14 - i, 8, qr_get_bit(bits, i));
    for (int i = 0; i < 8; i++)
        qr_set_func(qr_size - 1 - i, 8, qr_get_bit(bits, i));
    for (int i = 8; i < 15; i++)
        qr_set_func(8, qr_size - 15 + i, qr_get_bit(bits, i));
    qr_set_func(8, qr_size - 8, 1); /* dark module */
}

static void qr_draw_function_patterns(int ver) {
    for (int i = 0; i < qr_size; i++) {
        qr_set_func(6, i, i % 2 == 0);
        qr_set_func(i, 6, i % 2 == 0);
    }
    for (int f = 0; f < 3; f++) {
        int cx = f == 1 ? qr_size - 4 : 3;
        int cy = f == 2 ? qr_size - 4 : 3;
        for (int dy = -4; dy <= 4; dy++)
            for (int dx = -4; dx <= 4; dx++) {
                int dist = dx < 0 ? -dx : dx;
                int ady = dy < 0 ? -dy : dy;
                if (ady > dist) dist = ady;
                qr_set_func(cx + dx, cy + dy, dist != 2 && dist != 4);
            }
    }
    if (ver >= 2) {
        const signed char *pos = qr_align[ver - 2];
        int n = 0;
        while (n < 4 && pos[n]) n++;
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++) {
                if ((i == 0 && j == 0) || (i == 0 && j == n - 1) ||
                    (i == n - 1 && j == 0))
                    continue; /* overlaps a finder */
                for (int dy = -2; dy <= 2; dy++)
                    for (int dx = -2; dx <= 2; dx++) {
                        int dist = dx < 0 ? -dx : dx;
                        int ady = dy < 0 ? -dy : dy;
                        if (ady > dist) dist = ady;
                        qr_set_func(pos[j] + dx, pos[i] + dy, dist != 1);
                    }
            }
    }
    qr_draw_format(0); /* reserve format modules */
    if (ver >= 7) {
        int rem = ver;
        for (int i = 0; i < 12; i++)
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        int bits = (ver << 12) | rem;
        for (int i = 0; i < 18; i++) {
            int bit = qr_get_bit(bits, i);
            qr_set_func(qr_size - 11 + i % 3, i / 3, bit);
            qr_set_func(i / 3, qr_size - 11 + i % 3, bit);
        }
    }
}

static int qr_mask_bit(int mask, int x, int y) {
    switch (mask) {
    case 0: return (x + y) % 2 == 0;
    case 1: return y % 2 == 0;
    case 2: return x % 3 == 0;
    case 3: return (x + y) % 3 == 0;
    case 4: return (y / 2 + x / 3) % 2 == 0;
    case 5: return (x * y) % 2 + (x * y) % 3 == 0;
    case 6: return ((x * y) % 2 + (x * y) % 3) % 2 == 0;
    default: return ((x + y) % 2 + (x * y) % 3) % 2 == 0;
    }
}
static void qr_apply_mask(int mask) {
    for (int y = 0; y < qr_size; y++)
        for (int x = 0; x < qr_size; x++)
            if (!qr_func[y][x] && qr_mask_bit(mask, x, y))
                qr_mod[y][x] ^= 1;
}

/* Mask penalty (spec rules, simplified finder-like scan): lower is
 * better. Any mask yields a valid symbol; this picks the most
 * scannable one. */
static int qr_penalty(void) {
    int result = 0, dark = 0;
    for (int y = 0; y < qr_size; y++) {
        int run_color = -1, run_len = 0;
        for (int x = 0; x < qr_size; x++) {
            int c = qr_mod[y][x];
            dark += c;
            if (c == run_color) run_len++;
            else {
                if (run_len >= 5) result += run_len - 2;
                run_color = c; run_len = 1;
            }
            if (x > 0 && y > 0 && c == qr_mod[y][x - 1] &&
                c == qr_mod[y - 1][x] && c == qr_mod[y - 1][x - 1])
                result += 3;
        }
        if (run_len >= 5) result += run_len - 2;
    }
    for (int x = 0; x < qr_size; x++) {
        int run_color = -1, run_len = 0;
        for (int y = 0; y < qr_size; y++) {
            int c = qr_mod[y][x];
            if (c == run_color) run_len++;
            else {
                if (run_len >= 5) result += run_len - 2;
                run_color = c; run_len = 1;
            }
        }
        if (run_len >= 5) result += run_len - 2;
    }
    /* finder-like 1011101 with four light modules on either side */
    static const unsigned char pat1[11] = {1,0,1,1,1,0,1,0,0,0,0};
    static const unsigned char pat2[11] = {0,0,0,0,1,0,1,1,1,0,1};
    for (int y = 0; y < qr_size; y++)
        for (int x = 0; x + 11 <= qr_size; x++) {
            if (!memcmp(&qr_mod[y][x], pat1, 11) ||
                !memcmp(&qr_mod[y][x], pat2, 11))
                result += 40;
        }
    for (int x = 0; x < qr_size; x++)
        for (int y = 0; y + 11 <= qr_size; y++) {
            int m1 = 1, m2 = 1;
            for (int i = 0; i < 11; i++) {
                if (qr_mod[y + i][x] != pat1[i]) m1 = 0;
                if (qr_mod[y + i][x] != pat2[i]) m2 = 0;
            }
            if (m1 || m2) result += 40;
        }
    int total = qr_size * qr_size;
    int k = (dark * 20 - total * 10);
    if (k < 0) k = -k;
    k = (k + total - 1) / total - 1;
    if (k > 0) result += k * 40;
    return result;
}

static int qr_encode_m(const char *text, unsigned char *out,
                       int *out_size, int *out_version) {
    int len = (int)strlen(text);
    int ver = 0;
    for (int v = 1; v <= QR_MAX_VER; v++) {
        int cap_bits = qr_data_codewords(v) * 8;
        int need = 4 + (v <= 9 ? 8 : 16) + len * 8;
        if (need <= cap_bits) { ver = v; break; }
    }
    if (!ver) return -1;
    qr_size = ver * 4 + 17;
    int datacw = qr_data_codewords(ver);

    /* data bitstream: byte mode + length + bytes + terminator/pad */
    static unsigned char data[420];
    memset(data, 0, datacw);
    int bitpos = 0;
    /* append bits helper inlined via macro-free loop below */
    {
        int vals[3] = {0x4, len, 0};
        int widths[3] = {4, ver <= 9 ? 8 : 16, 0};
        for (int s = 0; s < 2; s++)
            for (int i = widths[s] - 1; i >= 0; i--, bitpos++)
                if ((vals[s] >> i) & 1)
                    data[bitpos >> 3] |= 0x80 >> (bitpos & 7);
        for (int b = 0; b < len; b++)
            for (int i = 7; i >= 0; i--, bitpos++)
                if (((unsigned char)text[b] >> i) & 1)
                    data[bitpos >> 3] |= 0x80 >> (bitpos & 7);
    }
    int cap_bits = datacw * 8;
    int term = cap_bits - bitpos;
    if (term > 4) term = 4;
    bitpos += term; /* terminator zeros already in place */
    while (bitpos % 8) bitpos++;
    for (int pad = 0xEC; bitpos < cap_bits; pad ^= 0xEC ^ 0x11) {
        data[bitpos >> 3] = (unsigned char)pad;
        bitpos += 8;
    }

    /* split into blocks, ECC each, interleave */
    int ecc_len = qr_ecc_per_block_m[ver - 1];
    int nblocks = qr_num_blocks_m[ver - 1];
    int rawcw = qr_raw_codewords(ver);
    int short_len = rawcw / nblocks;
    int long_blocks = rawcw % nblocks;
    static unsigned char result[660];
    static unsigned char block_ecc[10][30];
    static int block_data_len[10];
    int k = 0;
    for (int i = 0; i < nblocks; i++) {
        int dlen = short_len - ecc_len +
                   (i >= nblocks - long_blocks ? 1 : 0);
        block_data_len[i] = dlen;
        qr_rs_ecc(data + k, dlen, ecc_len, block_ecc[i]);
        k += dlen;
    }
    int rp = 0;
    int max_dlen = short_len - ecc_len + (long_blocks ? 1 : 0);
    for (int i = 0; i < max_dlen; i++) {
        int off = 0;
        for (int b = 0; b < nblocks; b++) {
            if (i < block_data_len[b]) result[rp++] = data[off + i];
            off += block_data_len[b];
        }
    }
    for (int i = 0; i < ecc_len; i++)
        for (int b = 0; b < nblocks; b++)
            result[rp++] = block_ecc[b][i];

    memset(qr_mod, 0, sizeof(qr_mod));
    memset(qr_func, 0, sizeof(qr_func));
    qr_draw_function_patterns(ver);

    /* place data bits in the zigzag, skipping column 6 */
    int total_bits = rp * 8;
    int bi = 0;
    for (int right = qr_size - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (int vert = 0; vert < qr_size; vert++)
            for (int j = 0; j < 2; j++) {
                int x = right - j;
                int upward = ((right + 1) & 2) == 0;
                int y = upward ? qr_size - 1 - vert : vert;
                if (!qr_func[y][x] && bi < total_bits) {
                    qr_mod[y][x] =
                        (result[bi >> 3] >> (7 - (bi & 7))) & 1;
                    bi++;
                }
            }
    }

    int best_mask = 0, best_penalty = -1;
    for (int mask = 0; mask < 8; mask++) {
        qr_apply_mask(mask);
        qr_draw_format(mask);
        int pen = qr_penalty();
        if (best_penalty < 0 || pen < best_penalty) {
            best_penalty = pen;
            best_mask = mask;
            memcpy(qr_best, qr_mod, sizeof(qr_best));
        }
        qr_apply_mask(mask); /* undo */
    }
    (void)best_mask;
    for (int y = 0; y < qr_size; y++)
        memcpy(out + y * qr_size, qr_best[y], qr_size);
    if (out_size) *out_size = qr_size;
    if (out_version) *out_version = ver;
    return 0;
}
#endif
