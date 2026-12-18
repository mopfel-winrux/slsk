//  inflate.c: zlib inflate for urwasm, built freestanding for wasm32
//
//    the caller asks +inbuf for somewhere to write the stream, then
//    calls +inflate, then reads its length of bytes from +outbuf.
//    output sits after the input and memory grows as it does.
//    the decoder follows zlib's contrib/puff
//
typedef unsigned char  u8;
typedef unsigned short u16;
typedef unsigned int   u32;

extern u8 __heap_base;
#define PAGE 65536u

void* memset(void* d, int c, unsigned long n) {
  u8* p = d; while (n--) *p++ = (u8)c; return d;
}
void* memcpy(void* d, const void* s, unsigned long n) {
  u8* p = d; const u8* q = s; while (n--) *p++ = *q++; return d;
}

static int fit(u32 end) {
  u32 have = (u32)__builtin_wasm_memory_size(0) * PAGE;
  if (end <= have) return 1;
  u32 need = (end - have + PAGE - 1) / PAGE;
  return __builtin_wasm_memory_grow(0, need) != (unsigned long)-1;
}

struct st {
  const u8* in; u32 inlen, incnt;
  u32 bitbuf; int bitcnt;
  u8* out; u32 outcnt, outcap, outmax;
  int err;
};
struct huff { u16* count; u16* symbol; };

static u8* g_out;

static int room(struct st* s, u32 n) {
  if (s->outcnt + n <= s->outcap) return 1;
  if (s->outcnt + n > s->outmax) { s->err = 2; return 0; }
  u32 want = s->outcnt + n + (4u << 20);
  if (want > s->outmax) want = s->outmax;
  if (!fit((u32)s->out + want)) { s->err = 3; return 0; }
  s->outcap = want;
  return 1;
}

static int bits(struct st* s, int need) {
  u32 val = s->bitbuf;
  while (s->bitcnt < need) {
    if (s->incnt == s->inlen) { s->err = 1; return 0; }
    val |= (u32)s->in[s->incnt++] << s->bitcnt;
    s->bitcnt += 8;
  }
  s->bitbuf = val >> need;
  s->bitcnt -= need;
  return (int)(val & ((1u << need) - 1));
}

static int decode(struct st* s, const struct huff* h) {
  int code = 0, first = 0, index = 0;
  for (int len = 1; len <= 15; len++) {
    code |= bits(s, 1);
    if (s->err) return -1;
    int count = h->count[len];
    if (code - count < first) return h->symbol[index + (code - first)];
    index += count; first += count; first <<= 1; code <<= 1;
  }
  s->err = 4;
  return -1;
}

static int construct(struct huff* h, const u16* length, int n) {
  int sym, len, left; u16 offs[16];
  for (len = 0; len <= 15; len++) h->count[len] = 0;
  for (sym = 0; sym < n; sym++) h->count[length[sym]]++;
  if (h->count[0] == n) return 0;
  left = 1;
  for (len = 1; len <= 15; len++) {
    left <<= 1; left -= h->count[len];
    if (left < 0) return left;
  }
  offs[1] = 0;
  for (len = 1; len < 15; len++) offs[len + 1] = offs[len] + h->count[len];
  for (sym = 0; sym < n; sym++)
    if (length[sym] != 0) h->symbol[offs[length[sym]]++] = (u16)sym;
  return left;
}

static void codes(struct st* s, const struct huff* lit, const struct huff* dis) {
  static const u16 lens[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
    35,43,51,59,67,83,99,115,131,163,195,227,258};
  static const u16 lext[29] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
    3,3,3,3,4,4,4,4,5,5,5,5,0};
  static const u16 dists[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
    257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
  static const u16 dext[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
    7,7,8,8,9,9,10,10,11,11,12,12,13,13};
  for (;;) {
    int sym = decode(s, lit);
    if (sym < 0) return;
    if (sym < 256) {
      if (!room(s, 1)) return;
      s->out[s->outcnt++] = (u8)sym;
    } else if (sym == 256) {
      return;
    } else {
      sym -= 257;
      if (sym >= 29) { s->err = 5; return; }
      u32 len = lens[sym] + (u32)bits(s, lext[sym]);
      int d = decode(s, dis);
      if (d < 0) return;
      if (d >= 30) { s->err = 5; return; }
      u32 dist = dists[d] + (u32)bits(s, dext[d]);
      if (s->err) return;
      if (dist > s->outcnt) { s->err = 6; return; }
      if (!room(s, len)) return;
      while (len--) { s->out[s->outcnt] = s->out[s->outcnt - dist]; s->outcnt++; }
    }
  }
}

static void stored(struct st* s) {
  s->bitbuf = 0; s->bitcnt = 0;
  if (s->incnt + 4 > s->inlen) { s->err = 1; return; }
  u32 len = s->in[s->incnt] | ((u32)s->in[s->incnt + 1] << 8);
  u32 nen = s->in[s->incnt + 2] | ((u32)s->in[s->incnt + 3] << 8);
  s->incnt += 4;
  if (len != (~nen & 0xffff)) { s->err = 7; return; }
  if (s->incnt + len > s->inlen) { s->err = 1; return; }
  if (!room(s, len)) return;
  while (len--) s->out[s->outcnt++] = s->in[s->incnt++];
}

static void fixed(struct st* s) {
  u16 lcnt[16], lsym[288], dcnt[16], dsym[30], lengths[288];
  struct huff lit = {lcnt, lsym}, dis = {dcnt, dsym};
  int sym;
  for (sym = 0; sym < 144; sym++) lengths[sym] = 8;
  for (; sym < 256; sym++) lengths[sym] = 9;
  for (; sym < 280; sym++) lengths[sym] = 7;
  for (; sym < 288; sym++) lengths[sym] = 8;
  construct(&lit, lengths, 288);
  for (sym = 0; sym < 30; sym++) lengths[sym] = 5;
  construct(&dis, lengths, 30);
  codes(s, &lit, &dis);
}

static void dynamic(struct st* s) {
  static const u16 order[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
  u16 lcnt[16], lsym[286], dcnt[16], dsym[30], lengths[316];
  struct huff lit = {lcnt, lsym}, dis = {dcnt, dsym};
  int nlen = bits(s, 5) + 257, ndist = bits(s, 5) + 1, ncode = bits(s, 4) + 4;
  int index, err;
  if (s->err) return;
  if (nlen > 286 || ndist > 30) { s->err = 8; return; }
  for (index = 0; index < ncode; index++) lengths[order[index]] = (u16)bits(s, 3);
  for (; index < 19; index++) lengths[order[index]] = 0;
  if (s->err) return;
  if (construct(&lit, lengths, 19) != 0) { s->err = 9; return; }
  index = 0;
  while (index < nlen + ndist) {
    int sym = decode(s, &lit);
    if (sym < 0) return;
    if (sym < 16) lengths[index++] = (u16)sym;
    else {
      int len = 0, rep;
      if (sym == 16) {
        if (index == 0) { s->err = 10; return; }
        len = lengths[index - 1]; rep = 3 + bits(s, 2);
      } else if (sym == 17) rep = 3 + bits(s, 3);
      else rep = 11 + bits(s, 7);
      if (s->err) return;
      if (index + rep > nlen + ndist) { s->err = 11; return; }
      while (rep--) lengths[index++] = (u16)len;
    }
  }
  if (lengths[256] == 0) { s->err = 12; return; }
  err = construct(&lit, lengths, nlen);
  if (err < 0 || (err > 0 && nlen - lit.count[0] != 1)) { s->err = 13; return; }
  err = construct(&dis, lengths + nlen, ndist);
  if (err < 0 || (err > 0 && ndist - dis.count[0] != 1)) { s->err = 14; return; }
  codes(s, &lit, &dis);
}

//  +inbuf: where to write an .n-byte stream, or 0
__attribute__((export_name("inbuf")))
u32 inbuf(u32 n) {
  u8* in = &__heap_base;
  if (n > (1u << 30) || !fit((u32)in + n)) return 0;
  return (u32)in;
}

//  +outbuf: where the output of the last +inflate is
__attribute__((export_name("outbuf")))
u32 outbuf(void) { return (u32)g_out; }

//  +inflate: inflate the .n-byte zlib stream at +inbuf, giving the
//  output's length, or 0xffffffff if it is bad or longer than .max
__attribute__((export_name("inflate")))
u32 inflate(u32 n, u32 max) {
  struct st s;
  u8* in = &__heap_base;
  if (n < 2 || (in[0] & 0x0f) != 8 || (in[1] & 0x20)) return (u32)-1;
  if (max > (1u << 30)) return (u32)-1;
  s.in = in + 2; s.inlen = n - 2; s.incnt = 0;
  s.bitbuf = 0; s.bitcnt = 0;
  s.out = in + ((n + 7) & ~7u); s.outcnt = 0; s.outcap = 0; s.outmax = max;
  s.err = 0;
  g_out = s.out;
  int last;
  do {
    last = bits(&s, 1);
    int type = bits(&s, 2);
    if (s.err) break;
    if (type == 0) stored(&s);
    else if (type == 1) fixed(&s);
    else if (type == 2) dynamic(&s);
    else s.err = 15;
  } while (!last && !s.err);
  return s.err ? (u32)-1 : s.outcnt;
}
