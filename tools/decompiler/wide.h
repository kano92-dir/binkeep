// Values wider than 8 bytes (SSE, AVX, NEON) and x87 extended precision. The
// emulator that comes with the engine works on 8 bytes and would silently cut them.
struct Wide {
  uint8_t b[64];
  Wide() { memset(b, 0, sizeof b); }
  uint64_t get(int at, int n) const { uint64_t v = 0; for (int i = n - 1; i >= 0; i--) v = v << 8 | (at + i < 64 ? b[at + i] : 0); return v; }
  void put(int at, int n, uint64_t v) { for (int i = 0; i < n && at + i < 64; i++, v >>= 8) b[at + i] = (uint8_t)v; }
};
typedef unsigned __int128 u128;
typedef __int128 i128;
inline u128 num(const Wide &w, int n) { u128 v = 0; for (int i = min(n, 16) - 1; i >= 0; i--) v = v << 8 | w.b[i]; return v; }
inline i128 snum(const Wide &w, int n) { u128 v = num(w, n); int s = 128 - n * 8; return s > 0 ? (i128)(v << s) >> s : (i128)v; }
inline Wide wide(u128 v, int n = 16) { Wide w; for (int i = 0; i < min(n, 16); i++, v >>= 8) w.b[i] = (uint8_t)v; return w; }
inline int64_t sx(uint64_t v, int n) { int s = 64 - n * 8; return (int64_t)(v << s) >> s; }

inline long double roundEven(long double v) { long double f = floorl(v), d = v - f; if (d > 0.5L || (d == 0.5L && fmodl(f, 2) != 0)) f += 1; return f; }
inline long double fromFloat(const Wide &w, int n) {
  if (n == 4) { float f; memcpy(&f, w.b, 4); return f; }
  if (n == 8) { double d; memcpy(&d, w.b, 8); return d; }
  if (n != 10) throw LowlevelError("Unusual floating point size");
  uint64_t m = w.get(0, 8);
  int e = (int)w.get(8, 2), neg = e >> 15;
  e &= 0x7fff;
  long double v;
  if (e == 0x7fff) v = m << 1 ? __builtin_nanl("") : __builtin_infl();
  else v = ldexpl((long double)m, (e ? e : 1) - 16383 - 63);
  return neg ? -v : v;
}
inline Wide toFloat(long double v, int n) {
  Wide w;
  if (n == 4) { float f = (float)v; memcpy(w.b, &f, 4); return w; }
  if (n == 8) { double d = (double)v; memcpy(w.b, &d, 8); return w; }
  if (n != 10) throw LowlevelError("Unusual floating point size");
  int neg = signbit(v) ? 0x8000 : 0, e = 0;
  if (v != v) { w.put(0, 8, 0xc000000000000000ull); w.put(8, 2, 0x7fff); return w; }
  if (neg) v = -v;
  if (v == 0) { w.put(8, 2, neg); return w; }
  if (isinf(v)) { w.put(0, 8, 0x8000000000000000ull); w.put(8, 2, 0x7fff | neg); return w; }
  long double m = roundEven(ldexpl(frexpl(v, &e), 64));
  if (m >= 18446744073709551616.0L) { m /= 2; e++; }
  if (e + 16382 <= 0) { w.put(8, 2, neg); return w; }
  if (e + 16382 >= 0x7fff) { w.put(0, 8, 0x8000000000000000ull); w.put(8, 2, 0x7fff | neg); return w; }
  w.put(0, 8, (uint64_t)m);
  w.put(8, 2, (e + 16382) | neg);
  return w;
}

// AES rounds, for programs that use the processor's AES instructions.
struct Aes {
  uint8_t s[256], inv[256];
  static uint8_t mul(uint8_t a, uint8_t b) { uint8_t r = 0; for (; b; b >>= 1) { if (b & 1) r ^= a; a = a << 1 ^ (a & 0x80 ? 0x1b : 0); } return r; }
  Aes() { for (int i = 0; i < 256; i++) { uint8_t q = 0; for (int j = 1; i && j < 256; j++) if (mul(i, j) == 1) { q = j; break; } uint8_t r = 0x63; for (int k = 0; k < 5; k++) r ^= (uint8_t)(q << k | q >> (8 - k)); s[i] = r; inv[r] = i; } }
  static Wide mix(const Wide &a, bool back) { static const uint8_t F[4] = { 2, 3, 1, 1 }, B[4] = { 14, 11, 13, 9 }; const uint8_t *m = back ? B : F; Wide o; for (int c = 0; c < 4; c++) for (int r = 0; r < 4; r++) for (int k = 0; k < 4; k++) o.b[c * 4 + r] ^= mul(a.b[c * 4 + k], m[(k - r + 4) & 3]); return o; }
  Wide round(const Wide &a, bool back, bool last) const { Wide o; for (int c = 0; c < 4; c++) for (int r = 0; r < 4; r++) o.b[c * 4 + r] = (back ? inv : s)[a.b[(((back ? c - r : c + r) + 4) & 3) * 4 + r]]; return last ? o : mix(o, back); }
  uint32_t word(uint32_t v) const { return s[v & 255] | s[v >> 8 & 255] << 8 | s[v >> 16 & 255] << 16 | (uint32_t)s[v >> 24] << 24; }
};
inline const Aes &aes() { static Aes a; return a; }

// Ordinary operations on wide values. Returns false when it does not apply.
inline bool wideOp(OpCode op, Wide &o, int on, const Wide &a, int an, const Wide &b, int bn) {
  const u128 x = num(a, an), y = num(b, bn);
  const i128 sa = snum(a, an), sb = snum(b, bn);
  const bool big = an > 16 || on > 16;
  const auto same = [&]() { return !memcmp(a.b, b.b, an); };
  const uint64_t shift = bn > 8 && (b.get(8, 8) | (bn > 16 ? b.get(16, 8) : 0)) ? ~0ull : b.get(0, min(bn, 8));
  switch (op) {
    case CPUI_COPY: case CPUI_INT_ZEXT: case CPUI_CAST: o = a; return true;
    case CPUI_INT_SEXT: o = a; memset(o.b + an, a.b[an - 1] & 0x80 ? 0xff : 0, 64 - an); return true;
    case CPUI_INT_AND: for (int i = 0; i < 64; i++) o.b[i] = a.b[i] & b.b[i]; return true;
    case CPUI_INT_OR: for (int i = 0; i < 64; i++) o.b[i] = a.b[i] | b.b[i]; return true;
    case CPUI_INT_XOR: for (int i = 0; i < 64; i++) o.b[i] = a.b[i] ^ b.b[i]; return true;
    case CPUI_INT_NEGATE: for (int i = 0; i < 64; i++) o.b[i] = ~a.b[i]; return true;
    case CPUI_SUBPIECE: for (int i = 0; i < on; i++) o.b[i] = shift + i < (uint64_t)an ? a.b[shift + i] : 0; return true;
    case CPUI_PIECE: o = b; for (int i = 0; i < an && bn + i < 64; i++) o.b[bn + i] = a.b[i]; return true;
    case CPUI_INT_EQUAL: o.b[0] = same(); return true;
    case CPUI_INT_NOTEQUAL: o.b[0] = !same(); return true;
    case CPUI_INT_LEFT: if (shift < (uint64_t)an * 8) for (int i = an - 1, d = shift / 8, r = shift % 8; i >= d; i--) o.b[i] = a.b[i - d] << r | (r && i > d ? a.b[i - d - 1] >> (8 - r) : 0); return true;
    case CPUI_INT_RIGHT: if (shift < (uint64_t)an * 8) for (int i = 0, d = shift / 8, r = shift % 8; i + d < an; i++) o.b[i] = a.b[i + d] >> r | (r && i + d + 1 < an ? a.b[i + d + 1] << (8 - r) : 0); return true;
    case CPUI_POPCOUNT: { int n = 0; for (int i = 0; i < an; i++) n += __builtin_popcount(a.b[i]); o.put(0, 4, n); return true; }
    case CPUI_LZCOUNT: { int n = 0; for (int i = an * 8 - 1; i >= 0 && !(a.b[i / 8] >> (i % 8) & 1); i--) n++; o.put(0, 4, n); return true; }
    default: break;
  }
  if (big) return false;
  switch (op) {
    case CPUI_INT_ADD: o = wide(x + y); return true;
    case CPUI_INT_SUB: o = wide(x - y); return true;
    case CPUI_INT_MULT: o = wide(x * y); return true;
    case CPUI_INT_2COMP: o = wide(-x); return true;
    case CPUI_INT_SRIGHT: o = wide((u128)(sa >> min<uint64_t>(shift, 127))); return true;
    case CPUI_INT_LESS: o.b[0] = x < y; return true;
    case CPUI_INT_LESSEQUAL: o.b[0] = x <= y; return true;
    case CPUI_INT_SLESS: o.b[0] = sa < sb; return true;
    case CPUI_INT_SLESSEQUAL: o.b[0] = sa <= sb; return true;
    case CPUI_INT_CARRY: o.b[0] = an == 16 ? x + y < x : (x + y) >> (an * 8) != 0; return true;
    case CPUI_INT_DIV: case CPUI_INT_REM: if (!y) throw LowlevelError("Divide by 0"); o = wide(op == CPUI_INT_DIV ? x / y : x % y); return true;
    case CPUI_INT_SDIV: case CPUI_INT_SREM: if (!y) throw LowlevelError("Divide by 0"); if (sb == -1) { o = wide(op == CPUI_INT_SDIV ? -x : 0); return true; } o = wide((u128)(op == CPUI_INT_SDIV ? sa / sb : sa % sb)); return true;
    default: return false;
  }
}

inline bool floatOp(OpCode op, Wide &o, int on, const Wide &a, int an, const Wide &b, int bn) {
  const auto fa = [&]() { return fromFloat(a, an); };
  const auto fb = [&]() { return fromFloat(b, bn); };
  switch (op) {
    case CPUI_FLOAT_EQUAL: o.b[0] = fa() == fb(); return true;
    case CPUI_FLOAT_NOTEQUAL: o.b[0] = fa() != fb(); return true;
    case CPUI_FLOAT_LESS: o.b[0] = fa() < fb(); return true;
    case CPUI_FLOAT_LESSEQUAL: o.b[0] = fa() <= fb(); return true;
    case CPUI_FLOAT_NAN: o.b[0] = isnan(fa()); return true;
    case CPUI_FLOAT_ADD: o = toFloat(fa() + fb(), on); return true;
    case CPUI_FLOAT_SUB: o = toFloat(fa() - fb(), on); return true;
    case CPUI_FLOAT_MULT: o = toFloat(fa() * fb(), on); return true;
    case CPUI_FLOAT_DIV: o = toFloat(fa() / fb(), on); return true;
    case CPUI_FLOAT_NEG: o = toFloat(-fa(), on); return true;
    case CPUI_FLOAT_ABS: o = toFloat(fabsl(fa()), on); return true;
    case CPUI_FLOAT_SQRT: o = toFloat(sqrtl(fa()), on); return true;
    case CPUI_FLOAT_FLOAT2FLOAT: o = toFloat(fa(), on); return true;
    case CPUI_FLOAT_INT2FLOAT: o = toFloat((long double)snum(a, an), on); return true;
    case CPUI_FLOAT_CEIL: o = toFloat(ceill(fa()), on); return true;
    case CPUI_FLOAT_FLOOR: o = toFloat(floorl(fa()), on); return true;
    case CPUI_FLOAT_ROUND: o = toFloat(roundEven(fa()), on); return true;
    case CPUI_FLOAT_TRUNC: { long double v = fa(), top = ldexpl(1, on * 8 - 1); o = !(v < top && v >= -top) ? wide((u128)1 << (on * 8 - 1)) : wide((u128)(i128)v); return true; }
    default: return false;
  }
}

// Instructions that Ghidra describes only by name. Returns false for the rest.
inline bool namedOp(const string &f, Wide &o, int on, const vector<Wide> &in, const vector<int> &size) {
  static const Wide zero;
  const int argc = in.size();
  const Wide &a = argc > 0 ? in[0] : zero, &b = argc > 1 ? in[1] : zero, &c = argc > 2 ? in[2] : zero;
  const auto is = [&](const char *s) { return f == s; };
  const auto starts = [&](const char *s) { return f.compare(0, strlen(s), s) == 0; };
  const auto each = [&](int n, auto fn) { for (int i = 0; i + n <= on; i += n) o.put(i, n, (uint64_t)fn(a.get(i, n), b.get(i, n))); return true; };
  const auto eachF = [&](int n, auto fn) { for (int i = 0; i + n <= on; i += n) { Wide x = wide(a.get(i, n)), y = wide(b.get(i, n)), r = toFloat(fn(fromFloat(x, n), fromFloat(y, n)), n); o.put(i, n, r.get(0, n)); } return true; };
  const auto clamp = [](int64_t v, int64_t lo, int64_t hi) { return v < lo ? lo : v > hi ? hi : v; };
  const int imm = (int)c.b[0];
  if (starts("cpuid") || is("rdtsc") || is("rdpmc") || is("xgetbv") || is("readfsbase") || is("readgsbase") || is("rdpkru_u32")) return true;
  if (is("ExclusiveMonitorPass") || is("hasExclusiveAccess") || is("ExclusiveMonitorsStatus")) { o.b[0] = is("ExclusiveMonitorsStatus") ? 0 : 1; return true; }
  if (is("movmskps") || is("movmskpd")) { int n = is("movmskps") ? 4 : 8, v = 0; for (int i = 0; i * n < 16; i++) v |= (b.b[i * n + n - 1] >> 7) << i; o.put(0, 4, v); return true; }
  if (is("pshufb")) { for (int i = 0; i < on; i++) o.b[i] = b.b[i] & 0x80 ? 0 : a.b[(i & ~15) + (b.b[i] & (on - 1) & 15)]; return true; }
  if (is("punpcklqdq")) { o.put(0, 8, a.get(0, 8)); o.put(8, 8, b.get(0, 8)); return true; }
  if (is("pshuflw") || is("pshufhw") || is("pshufw")) { const int h = is("pshufhw") ? 8 : 0; const Wide &s = argc > 2 ? b : a; const int k = argc > 2 ? imm : b.b[0]; o = s; for (int i = 0; i < 4; i++) o.put(h + i * 2, 2, s.get(h + (k >> (i * 2) & 3) * 2, 2)); return true; }
  if (is("pblendw")) { for (int i = 0; i < 8; i++) o.put(i * 2, 2, (imm >> i & 1 ? b : a).get(i * 2, 2)); return true; }
  if (is("blendps") || is("blendpd")) { const int n = is("blendps") ? 4 : 8; for (int i = 0; i * n < 16; i++) o.put(i * n, n, (imm >> i & 1 ? b : a).get(i * n, n)); return true; }
  if ((is("pblendvb") || is("blendvps") || is("blendvpd")) && argc > 2) { const int n = is("pblendvb") ? 1 : is("blendvps") ? 4 : 8; for (int i = 0; i < 16; i += n) o.put(i, n, (c.b[i + n - 1] & 0x80 ? b : a).get(i, n)); return true; }
  if (is("pmulld")) return each(4, [](uint64_t x, uint64_t y) { return x * y; });
  if (is("pmuldq")) { for (int i = 0; i < on; i += 8) o.put(i, 8, sx(a.get(i, 4), 4) * sx(b.get(i, 4), 4)); return true; }
  if (is("pmulhw")) return each(2, [](uint64_t x, uint64_t y) { return sx(x, 2) * sx(y, 2) >> 16; });
  if (is("pmulhuw")) return each(2, [](uint64_t x, uint64_t y) { return x * y >> 16; });
  if (is("pmaddwd")) { for (int i = 0; i < on; i += 4) o.put(i, 4, sx(a.get(i, 2), 2) * sx(b.get(i, 2), 2) + sx(a.get(i + 2, 2), 2) * sx(b.get(i + 2, 2), 2)); return true; }
  if (is("psadbw")) { for (int i = 0; i < on; i += 8) { int s = 0; for (int k = 0; k < 8; k++) s += abs(a.b[i + k] - b.b[i + k]); o.put(i, 8, s); } return true; }
  if (is("pavgb") || is("pavgw")) return each(is("pavgb") ? 1 : 2, [](uint64_t x, uint64_t y) { return (x + y + 1) >> 1; });
  if (is("pabsb") || is("pabsw") || is("pabsd")) { const int n = is("pabsb") ? 1 : is("pabsw") ? 2 : 4; const Wide &s = argc > 1 ? b : a; for (int i = 0; i < on; i += n) o.put(i, n, llabs(sx(s.get(i, n), n))); return true; }
  for (int n = 1; n <= 2; n++) {
    const string t = n == 1 ? "b" : "w";
    const int64_t top = n == 1 ? 127 : 32767, utop = n == 1 ? 255 : 65535;
    if (f == "padds" + t) return each(n, [&](uint64_t x, uint64_t y) { return clamp(sx(x, n) + sx(y, n), -top - 1, top); });
    if (f == "psubs" + t) return each(n, [&](uint64_t x, uint64_t y) { return clamp(sx(x, n) - sx(y, n), -top - 1, top); });
    if (f == "paddus" + t) return each(n, [&](uint64_t x, uint64_t y) { return min<int64_t>(x + y, utop); });
    if (f == "psubus" + t) return each(n, [&](uint64_t x, uint64_t y) { return x > y ? x - y : 0; });
  }
  if (is("packsswb") || is("packssdw") || is("packusdw") || is("packuswb")) { const int n = is("packsswb") || is("packuswb") ? 2 : 4, h = n / 2, half = on / 2; const bool u = f[4] == 'u'; const int64_t lo = u ? 0 : -(1ll << (h * 8 - 1)), hi = u ? (1ll << h * 8) - 1 : -lo - 1; for (int i = 0; i < on; i += n) { o.put(i / 2, h, clamp(sx(a.get(i, n), n), lo, hi)); o.put(half + i / 2, h, clamp(sx(b.get(i, n), n), lo, hi)); } return true; }
  if (is("psllw") || is("psraw")) { const uint64_t k = b.get(0, 8); for (int i = 0; i < on; i += 2) o.put(i, 2, is("psllw") ? (k > 15 ? 0 : a.get(i, 2) << k) : sx(a.get(i, 2), 2) >> min<uint64_t>(k, 15)); return true; }
  if (starts("pmovzx") || starts("pmovsx")) { const auto w = [](char ch) { return ch == 'b' ? 1 : ch == 'w' ? 2 : ch == 'd' ? 4 : 8; }; const int n = w(f[6]), m = w(f[7]); const Wide &s = argc > 1 ? b : a; for (int i = 0; i * m < on; i++) o.put(i * m, m, f[4] == 's' ? sx(s.get(i * n, n), n) : s.get(i * n, n)); return true; }
  if (is("phaddd") || is("phaddw")) { const int n = is("phaddd") ? 4 : 2, half = on / 2; for (int i = 0; i < half; i += n) { o.put(i, n, a.get(i * 2, n) + a.get(i * 2 + n, n)); o.put(half + i, n, b.get(i * 2, n) + b.get(i * 2 + n, n)); } return true; }
  if (is("crc32")) { uint32_t r = (uint32_t)a.get(0, 4); for (int i = 0; i < size[1]; i++) { r ^= b.b[i]; for (int k = 0; k < 8; k++) r = r >> 1 ^ (r & 1 ? 0x82f63b78 : 0); } o.put(0, 4, r); return true; }
  if (is("divps") || is("divpd")) return eachF(is("divps") ? 4 : 8, [](long double x, long double y) { return x / y; });
  if (is("maxps") || is("maxpd")) return eachF(is("maxps") ? 4 : 8, [](long double x, long double y) { return x > y ? x : y; });
  if (is("minps") || is("minpd")) return eachF(is("minps") ? 4 : 8, [](long double x, long double y) { return x < y ? x : y; });
  if (is("sqrtps") || is("sqrtpd")) return eachF(is("sqrtps") ? 4 : 8, [&](long double x, long double y) { return sqrtl(argc > 1 ? y : x); });
  if (is("cmpps") || is("cmppd") || is("cmpss") || is("cmpsd")) {
    const int n = f[4] == 's' ? 4 : 8, m = f[3] == 's' ? n : on;
    o = a;
    for (int i = 0; i < m; i += n) { const long double x = fromFloat(wide(a.get(i, n)), n), y = fromFloat(wide(b.get(i, n)), n); bool r = (imm & 3) == 0 ? x == y : (imm & 3) == 1 ? x < y : (imm & 3) == 2 ? x <= y : x != x || y != y; if (imm & 4) r = !r; o.put(i, n, r ? ~0ull : 0); }
    return true;
  }
  if (is("fsin")) { o = toFloat(sinl(fromFloat(a, size[0])), on); return true; }
  if (is("fcos")) { o = toFloat(cosl(fromFloat(a, size[0])), on); return true; }
  if (is("f2xm1")) { o = toFloat(exp2l(fromFloat(a, size[0])) - 1, on); return true; }
  if (is("log2")) { o = toFloat(log2l(fromFloat(a, size[0])), on); return true; }
  if (starts("aes")) {
    Wide t;
    if (is("aesimc")) { o = Aes::mix(argc > 1 ? b : a, true); return true; }
    if (is("aeskeygenassist")) { const Wide &s = argc > 2 ? b : a; const uint32_t rc = argc > 2 ? c.b[0] : b.b[0], x1 = aes().word(s.get(4, 4)), x3 = aes().word(s.get(12, 4)); o.put(0, 4, x1); o.put(4, 4, (x1 >> 8 | x1 << 24) ^ rc); o.put(8, 4, x3); o.put(12, 4, (x3 >> 8 | x3 << 24) ^ rc); return true; }
    if (!is("aesenc") && !is("aesenclast") && !is("aesdec") && !is("aesdeclast")) return false;
    t = aes().round(a, f[3] == 'd', f.size() > 6);
    for (int i = 0; i < 16; i++) o.b[i] = t.b[i] ^ b.b[i];
    return true;
  }
  if (!starts("NEON_")) return false;
  const string n5 = f.substr(5);
  const int e = argc ? max(1, min(8, (int)in[argc - 1].b[0])) : 1; // the last argument is the element size
  const auto lanes = [&](auto fn) { for (int i = 0; i + e <= on; i += e) o.put(i, e, (uint64_t)fn(a.get(i, e), b.get(i, e))); return true; };
  if (n5 == "ext") { const int k = c.b[0]; for (int i = 0; i < on; i++) o.b[i] = i + k < on ? a.b[i + k] : b.b[i + k - on]; return true; }
  if (n5 == "rev16" || n5 == "rev32" || n5 == "rev64") { const int g = n5 == "rev16" ? 2 : n5 == "rev32" ? 4 : 8; for (int i = 0; i < on; i += e) { const int base = i / g * g; o.put(i, e, a.get(base + g - e - (i - base), e)); } return true; }
  if (n5 == "cnt") { for (int i = 0; i < on; i++) o.b[i] = __builtin_popcount(a.b[i]); return true; }
  if (n5 == "addv" || n5 == "uaddlv" || n5 == "umaxv" || n5 == "uminv") { uint64_t v = n5 == "uminv" ? ~0ull : 0; for (int i = 0; i + e <= size[0]; i += e) { const uint64_t x = a.get(i, e); v = n5 == "umaxv" ? max(v, x) : n5 == "uminv" ? min(v, x) : v + x; } o.put(0, on, v); return true; }
  if (n5 == "ushl" || n5 == "sshl") return lanes([&](uint64_t x, uint64_t y) -> uint64_t { const int k = (int8_t)y; const bool s = n5[0] == 's'; if (k >= 0) return k >= e * 8 ? 0 : x << k; return -k >= e * 8 ? (s && sx(x, e) < 0 ? ~0ull : 0) : s ? (uint64_t)(sx(x, e) >> -k) : x >> -k; });
  if (n5 == "umax") return lanes([](uint64_t x, uint64_t y) { return max(x, y); });
  if (n5 == "umin") return lanes([](uint64_t x, uint64_t y) { return min(x, y); });
  if (n5 == "smax") return lanes([&](uint64_t x, uint64_t y) { return max(sx(x, e), sx(y, e)); });
  if (n5 == "smin") return lanes([&](uint64_t x, uint64_t y) { return min(sx(x, e), sx(y, e)); });
  if (n5 == "cmeq") return lanes([](uint64_t x, uint64_t y) { return x == y ? ~0ull : 0; });
  if (n5 == "cmhi") return lanes([](uint64_t x, uint64_t y) { return x > y ? ~0ull : 0; });
  if (n5 == "cmhs") return lanes([](uint64_t x, uint64_t y) { return x >= y ? ~0ull : 0; });
  if (n5 == "cmgt") return lanes([&](uint64_t x, uint64_t y) { return sx(x, e) > sx(y, e) ? ~0ull : 0; });
  if (n5 == "cmge") return lanes([&](uint64_t x, uint64_t y) { return sx(x, e) >= sx(y, e) ? ~0ull : 0; });
  if (n5 == "bsl" && argc > 2) { for (int i = 0; i < on; i++) o.b[i] = (a.b[i] & b.b[i]) | (~a.b[i] & c.b[i]); return true; }
  if (n5 == "addp") { const int half = on / 2; for (int i = 0; i < half; i += e) { o.put(i, e, a.get(i * 2, e) + a.get(i * 2 + e, e)); o.put(half + i, e, b.get(i * 2, e) + b.get(i * 2 + e, e)); } return true; }
  return false;
}
