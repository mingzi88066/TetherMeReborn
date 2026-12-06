// dlopen 原版 TetherMe.dylib 让它自己解密字符串，然后把本进程内存里的可读 ASCII 字符串扫出来。
// 纯本地运行，不注入任何进程。
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <stdio.h>
#import <string.h>
#import <stdlib.h>

static void dumpRange(const char *label, uintptr_t start, uintptr_t end) {
    if (end <= start) return;
    const uint8_t *p = (const uint8_t *)start;
    size_t len = end - start;
    char buf[256];
    size_t n = 0;
    for (size_t i = 0; i <= len; i++) {
        uint8_t c = (i < len) ? p[i] : 0;
        int printable = (c >= 0x20 && c < 0x7f);
        if (printable && n < sizeof(buf) - 1) { buf[n++] = (char)c; }
        else {
            if (n >= 4) { buf[n] = 0; printf("[%s+?] %s\n", label, buf); }
            n = 0;
        }
    }
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s /path/TetherMe.dylib\n", argv[0]); return 1; }
    printf("== dlopen %s\n", argv[0]);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) { fprintf(stderr, "dlopen failed: %s\n", dlerror()); return 2; }
    printf("== dlopen ok, handle=%p\n", h);

    // 找到加载的镜像范围
    const char *path = argv[1];
    uintptr_t slideBase = 0, start = 0, end = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *ip = _dyld_get_image_name(i);
        if (strstr(ip, path) || strstr(ip, "TetherMe.dylib")) {
            const struct mach_header *mh = _dyld_get_image_header(i);
            intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            start = (uintptr_t)mh;
            // 走 load command 求 vm size
            uint8_t *ptr = (uint8_t *)mh;
            uint32_t ncmds = mh->ncmds;
            ptr += sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < ncmds; c++) {
                struct segment_command_64 *seg = (struct segment_command_64 *)ptr;
                if (seg->cmd == LC_SEGMENT_64) {
                    uintptr_t s = (uintptr_t)seg->vmaddr + slide;
                    uintptr_t e = s + seg->vmsize;
                    if (start > s) start = s;
                    if (e > end) end = e;
                }
                ptr += seg->cmdsize;
            }
            slideBase = (uintptr_t)mh;
            printf("== image %u: %s slide=%p range=%#llx-%#llx\n", i, ip, (void *)slide, (unsigned long long)start, (unsigned long long)end);
            break;
        }
    }
    if (!start) { fprintf(stderr, "image not found in dyld list\n"); return 3; }

    // 等一秒让 mod_init 完全跑完（其实 dlopen 已同步完成），扫整个镜像的可读字符串
    dumpRange("tm", start, end);
    printf("== done\n");
    return 0;
}
