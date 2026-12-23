// Freestanding Linux program, padded with code so that UPX accepts it.
#define R4(x) x x x x
static volatile int s;
static long sys3(long n, long a, long b, long c) { long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory"); return r; }
#define F(n) __attribute__((noinline)) static int f##n(int x) { for (int i = 0; i < x; i++) { s += i * n; if (s & n) s ^= x; } return s; }
F(1) F(2) F(3) F(4) F(5) F(6) F(7) F(8)
void _start(void) { R4(R4(R4(R4(s += f1(s) + f2(s) + f3(s) + f4(s) + f5(s) + f6(s) + f7(s) + f8(s););))) static const char m[] = "hello from inside\n"; sys3(1, 1, (long)m, sizeof m - 1); sys3(60, 0, 0, 0); }
