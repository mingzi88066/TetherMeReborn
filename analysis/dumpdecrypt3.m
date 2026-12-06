#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <signal.h>
#import <stdio.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import <setjmp.h>

static uintptr_t g_start = 0, g_end = 0;
static sigjmp_buf g_jmp;
static volatile int g_fault = 0;

static void onFault(int sig) {
    g_fault = 1;
    siglongjmp(g_jmp, 1);
}

static void findImage(void) {
    g_start = g_end = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *nm = _dyld_get_image_name(i);
        if (strstr(nm, "TM-resigned") || strstr(nm, "TetherMe.dylib")) {
            const struct mach_header *mh = _dyld_get_image_header(i);
            intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            uintptr_t start = (uintptr_t)mh, end = start;
            uint8_t *ptr = (uint8_t *)mh + sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < mh->ncmds; c++) {
                struct segment_command_64 *seg = (struct segment_command_64 *)ptr;
                if (seg->cmd == LC_SEGMENT_64) {
                    uintptr_t s = (uintptr_t)seg->vmaddr + slide, e = s + seg->vmsize;
                    if (start > s) start = s;
                    if (e > end) end = e;
                }
                ptr += seg->cmdsize;
            }
            g_start = start; g_end = end;
            return;
        }
    }
}

static volatile const uint8_t *g_probe_ptr;

// try to read one byte; returns 0 if faulted
static int readable(const uint8_t *p) {
    g_fault = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        g_probe_ptr = p;
        (void)*g_probe_ptr;
        return 1;
    }
    return 0;
}

#define PAGE 0x1000

static void dumpAll(void) {
    if (!g_start) return;
    size_t len = g_end - g_start;
    char buf[4096]; size_t n = 0;
    size_t skipped = 0;
    for (size_t base = 0; base < len; base += PAGE) {
        if (!readable((const uint8_t *)(g_start + base))) { skipped += PAGE; n = 0; continue; }
        // page readable; scan up to page end (but don't cross into next unread page)
        size_t chunk = PAGE < len - base ? PAGE : len - base;
        const uint8_t *p = (const uint8_t *)(g_start + base);
        for (size_t i = 0; i < chunk; i++) {
            uint8_t c = p[i];
            int printable = (c >= 0x20 && c < 0x7f);
            if (printable && n < sizeof(buf)-1) buf[n++] = (char)c;
            else { if (n >= 4) { buf[n] = 0; printf("%s\n", buf); } n = 0; }
        }
    }
    if (n >= 4) { buf[n] = 0; printf("%s\n", buf); }
    fprintf(stderr, "== skipped %zu of %zu bytes\n", skipped, len);
    fflush(stdout);
}

int main(int argc, char **argv) {
    signal(SIGBUS, onFault); signal(SIGSEGV, onFault);
    signal(SIGILL, SIG_IGN); signal(SIGTRAP, SIG_IGN);

    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    fprintf(stderr, "== dlopen returned %p\n", h);
    if (!h) fprintf(stderr, "%s\n", dlerror());

    findImage();
    if (g_start) fprintf(stderr, "== range %#llx-%#llx\n", (unsigned long long)g_start, (unsigned long long)g_end);
    dumpAll();
    fprintf(stderr, "== done\n");
    return 0;
}
