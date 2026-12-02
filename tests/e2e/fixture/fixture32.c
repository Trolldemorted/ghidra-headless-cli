/*
 * 32-bit x86 fixture for the call-site tests (stack-passed arguments).
 *
 * Freestanding, so it builds without a 32-bit libc. What the tests rely on:
 *
 *   one     cdecl, 1 stack argument
 *   add3    cdecl, 3 stack arguments
 *   std2    stdcall, 2 stack arguments (the callee pops 8 bytes)
 *   g_fp    function pointer; caller() calls through it (indirect call)
 *   caller  calls one, add3 (twice, once behind a branch), std2 and g_fp.
 *           The argument of one() is not cleaned up after the call: its
 *           stack slot is reused for the next call.
 *   tail    ends in a jump to one (tail call)
 */
__attribute__((noinline)) int one(int a) { return a ^ 0x55; }

__attribute__((noinline)) int add3(int a, int b, int c) { return a + b * 2 + c * 3; }

__attribute__((noinline, stdcall)) int std2(int a, int b) { return a - b * 5; }

int (*g_fp)(int, int);

__attribute__((noinline)) int caller(int v) {
    int r = one(v);
    r += add3(v, r, 7);
    if (v > 3) {
        r += add3(r, 1, 2);
    }
    r += std2(r, v);
    r += g_fp(r, 9);
    return r;
}

__attribute__((noinline)) int tail(int a) { return one(a + 1); }

void _start(void) {
    g_fp = (int (*)(int, int))one;
    caller(3);
    tail(4);
    for (;;) {
    }
}
