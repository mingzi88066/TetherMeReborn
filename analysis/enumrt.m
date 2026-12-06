// 运行时枚举：dlopen TM 后 dump objc 类/方法，及 0x2eb000 API 指针表对应的 dlsym 符号名
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <stdio.h>
#import <string.h>
#import <unistd.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>

static uintptr_t imgStart=0, imgEnd=0;
static intptr_t slide=0;
static void findImage(void){
  for(uint32_t i=0;i<_dyld_image_count();i++){
    if(strstr(_dyld_get_image_name(i),"TM-jb")){
      const struct mach_header *mh=_dyld_get_image_header(i);
      slide=_dyld_get_image_vmaddr_slide(i);
      imgStart=(uintptr_t)mh; imgEnd=imgStart;
      uint8_t *p=(uint8_t*)mh+sizeof(struct mach_header_64);
      for(uint32_t c=0;c<mh->ncmds;c++){
        struct segment_command_64 *seg=(struct segment_command_64*)p;
        if(seg->cmd==LC_SEGMENT_64){ uintptr_t s=seg->vmaddr+slide,e=s+seg->vmsize; if(s<imgStart)imgStart=s; if(e>imgEnd)imgEnd=e; }
        p+=seg->cmdsize;
      }
      return;
    }
  }
}

int main(int argc,char**argv){
  signal(SIGBUS,SIG_IGN); signal(SIGSEGV,SIG_IGN);
  pid_t pid=fork();
  if(pid==0){
    void*h=dlopen(argv[1],RTLD_LAZY|RTLD_LOCAL);
    fprintf(stderr,"h=%p\n",h); if(!h){fprintf(stderr,"%s\n",dlerror());_exit(1);}
    sleep(1);
    findImage();
    fprintf(stderr,"img %#llx-%#llx slide %lld\n",(unsigned long long)imgStart,(unsigned long long)imgEnd,(long long)slide);

    // objc 类与方法
    unsigned n=0;
    Class *cls=objc_copyClassList(&n);
    if(cls){
      for(unsigned i=0;i<n;i++){
        const char *nm=class_getName(cls[i]);
        if(strstr(nm,"tm")||strstr(nm,"TM")){
          printf("class %s\n",nm);
          unsigned m=0;
          Method *ms=class_copyMethodList(cls[i],&m);
          for(unsigned j=0;j<m;j++) printf("  %s imp=%p types=%s\n",sel_getName(method_getName(ms[j])),method_getImplementation(ms[j]),method_getTypeEncoding(ms[j]));
          if(ms) free(ms);
        }
      }
      free(cls);
    }
    fflush(stdout);
    _exit(0);
  }
  int st; waitpid(pid,&st,0);
  fprintf(stderr,"child status %d\n",st);
  return 0;
}
