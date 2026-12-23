// Small harmless test program, also used as the demo in the app.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

struct account { int id; char name[16]; uint32_t balance; struct account *next; };

__attribute__((noinline)) uint32_t checksum(const char *s) {
  uint32_t h = 0x811c9dc5;
  while (*s) { h ^= (unsigned char)*s++; h *= 0x01000193; }
  return h;
}

__attribute__((noinline)) uint32_t crc32_bytes(const unsigned char *p, int n) {
  uint32_t c = 0xffffffff;
  for (int i = 0; i < n; i++) {
    c ^= p[i];
    for (int k = 0; k < 8; k++) c = c & 1 ? (c >> 1) ^ 0xedb88320 : c >> 1;
  }
  return ~c;
}

__attribute__((noinline)) void rc4(const unsigned char *key, int keylen, unsigned char *data, int n) {
  unsigned char s[256];
  int i, j = 0;
  for (i = 0; i < 256; i++) s[i] = (unsigned char)i;
  for (i = 0; i < 256; i++) { j = (j + s[i] + key[i % keylen]) & 255; unsigned char t = s[i]; s[i] = s[j]; s[j] = t; }
  i = j = 0;
  for (int k = 0; k < n; k++) {
    i = (i + 1) & 255; j = (j + s[i]) & 255;
    unsigned char t = s[i]; s[i] = s[j]; s[j] = t;
    data[k] ^= s[(s[i] + s[j]) & 255];
  }
}

__attribute__((noinline)) const char *day_name(int d) {
  switch (d) {
    case 0: return "Monday"; case 1: return "Tuesday"; case 2: return "Wednesday"; case 3: return "Thursday";
    case 4: return "Friday"; case 5: return "Saturday"; case 6: return "Sunday"; default: return "unknown day";
  }
}

__attribute__((noinline)) uint32_t total_balance(const struct account *a) {
  uint32_t t = 0;
  for (; a; a = a->next) if (a->id > 0) t += a->balance;
  return t;
}

__attribute__((noinline)) int check_serial(const char *name, const char *serial) {
  char want[16];
  snprintf(want, sizeof want, "%08X", (unsigned)(checksum(name) ^ 0x5a17c0de));
  return strcmp(want, serial) == 0;
}

int main(int argc, char **argv) {
  unsigned char secret[] = { 0x3b, 0x0e, 0x71, 0x9c, 0x55, 0x20, 0x11, 0x42 };
  struct account b = { 2, "second", 40, 0 }, a = { 1, "first", 2, &b };
  if (argc < 3) { printf("Usage: %s <name> <serial>\nToday could be %s\n", argv[0], day_name(argc)); return 1; }
  rc4((const unsigned char *)argv[1], (int)strlen(argv[1]), secret, sizeof secret);
  printf("crc %08x, balance %u\n", (unsigned)crc32_bytes(secret, sizeof secret), (unsigned)total_balance(&a));
  if (check_serial(argv[1], argv[2])) { puts("Correct. Well done!"); return 0; }
  puts("Wrong serial.");
  return 2;
}
