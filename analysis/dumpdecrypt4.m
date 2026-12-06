#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <signal.h>
#import <stdio.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import <setjmp.h>

static sigjmp_buf g_jmp;
static volatile int g_fault = 0;
static void onFault(int sig){ g_fault=1; siglongjmp(g_jmp,1); }
static volatile const uint8_t *g_probe;
static int readable(const uint8_t *p){ g_fault=0; if(sigsetjmp(g_jmp,1)==0){ g_probe=p; (void)*g_probe; return 1;} return 0; }

static void scanImage(void){
    uintptr_t start=0,end=0;
    for(uint32_t i=0;i<_dyld_image_count();i++){
        const char *nm=_dyld_get_image_name(i);
        if(strstr(nm,"TM-jb")||strstr(nm,"TM-resigned")||strstr(nm,"TetherMe.dylib")){
            const struct mach_header *mh=_dyld_get_image_header(i);
            intptr_t slide=_dyld_get_image_vmaddr_slide(i);
            start=(uintptr_t)mh; end=start;
            uint8_t *ptr=(uint8_t*)mh+sizeof(struct mach_header_64);
            for(uint32_t c=0;c<mh->ncmds;c++){
                struct segment_command_64 *seg=(struct segment_command_64*)ptr;
                if(seg->cmd==LC_SEGMENT_64){ uintptr_t s=seg->vmaddr+slide,e=s+seg->vmsize; if(start>s)start=s; if(e>end)end=e; }
                ptr+=seg->cmdsize;
            }
            break;
        }
    }
    if(!start){ fprintf(stderr,"== image not found\n"); return; }
    fprintf(stderr,"== range %#llx-%#llx\n",(unsigned long long)start,(unsigned long long)end);
    size_t len=end-start, skipped=0; char buf[4096]; size_t n=0;
    for(size_t base=0;base<len;base+=0x1000){
        if(!readable((const uint8_t*)(start+base))){ skipped+=0x1000; n=0; continue; }
        size_t chunk=0x1000<len-base?0x1000:len-base;
        const uint8_t*p=(const uint8_t*)(start+base);
        for(size_t i=0;i<chunk;i++){ uint8_t c=p[i]; int pr=(c>=0x20&&c<0x7f); if(pr&&n<sizeof(buf)-1)buf[n++]=(char)c; else{ if(n>=4){buf[n]=0;printf("%s\n",buf);} n=0; } }
    }
    if(n>=4){buf[n]=0;printf("%s\n",buf);}
    fprintf(stderr,"== skipped %zu of %zu\n",skipped,len);
    fflush(stdout);
}

int main(int argc,char**argv){
    signal(SIGBUS,onFault); signal(SIGSEGV,onFault);
    signal(SIGILL,SIG_IGN); signal(SIGTRAP,SIG_IGN);
    pid_t pid=fork();
    if(pid==0){
        void*h=dlopen(argv[1],RTLD_LAZY|RTLD_LOCAL);
        fprintf(stderr,"== child dlopen=%p\n",h); if(!h)fprintf(stderr,"%s\n",dlerror());
        fflush(stderr);
        sleep(1);            // 给运行时解密线程时间
        scanImage();
        _exit(0);
    }
    int st; waitpid(pid,&st,0);
    fprintf(stderr,"== child status %d\n",st);
    return 0;
}
