#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <signal.h>
#import <stdio.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>

static uintptr_t g_start = 0, g_end = 0;

static void dumpAll(void) {
    if (!g_start) return;
    const uint8_t *p = (const uint8_t *)g_start;
    size_t len = g_end - g_start;
    char buf[256]; size_t n = 0;
    for (size_t i = 0; i <= len; i++) {
        uint8_t c = (i < len) ? p[i] : 0;
        int printable = (c >= 0x20 && c < 0x7f);
        if (printable && n < sizeof(buf)-1) buf[n++] = (char)c;
        else { if (n >= 4) { buf[n] = 0; printf("%s\n", buf); } n = 0; }
    }
    fflush(stdout);
}

static void findImage(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        if (strstr(_dyld_get_image_name(i), "TM-resigned")) {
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

static void onSignal(int sig) {
    fprintf(stderr, "== caught signal %d\n", sig);
    findImage();
    if (g_start) fprintf(stderr, "== range %#llx-%#llx\n", (unsigned long long)g_start, (unsigned long long)g_end);
    dumpAll();
    _exit(0);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s dylib\n", argv[0]); return 1; }
    signal(SIGBUS, onSignal); signal(SIGSEGV, onSignal); signal(SIGILL, onSignal); signal(SIGTRAP, onSignal);

    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    fprintf(stderr, "== dlopen returned %p\n", h);
    if (!h) fprintf(stderr, "%s\n", dlerror());

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        if (strstr(_dyld_get_image_name(i), "TM-resigned") || strstr(_dyld_get_image_name(i), "TetherMe.dylib")) {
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
            fprintf(stderr, "== range %#llx-%#llx\n", (unsigned long long)start, (unsigned long long)end);
            break;
        }
    }
    dumpAll();
    fprintf(stderr, "== done\n");
    return 0;
}
