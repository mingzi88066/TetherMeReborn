#import <stdio.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>
int main(int argc, char **argv) {
    unsigned long long pc = strtoull(argv[1], 0, 16);
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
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
        if (pc >= start && pc < end) {
            printf("%s (offset into image: %#llx)\n", _dyld_get_image_name(i), pc - start);
            return 0;
        }
    }
    printf("not found in %u images\n", _dyld_image_count());
    return 1;
}
