#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <stdio.h>
#import <string.h>
#import <unistd.h>
#import <mach-o/loader.h>
#import <signal.h>
#import <sys/wait.h>
int main(int argc,char**argv){
  signal(SIGBUS,SIG_IGN); signal(SIGSEGV,SIG_IGN);
  pid_t pid=fork();
  if(pid==0){
    fprintf(stderr,"c: dlopen\n");
    void*h=dlopen(argv[1],RTLD_LAZY|RTLD_LOCAL);
    fprintf(stderr,"c: h=%p\n",h); if(!h){fprintf(stderr,"%s\n",dlerror());_exit(1);}
    sleep(1);
    fprintf(stderr,"c: classlist\n");
    unsigned n=0;
    Class *cls=objc_copyClassList(&n);
    fprintf(stderr,"c: got %u classes\n",n);
    if(cls){
      for(unsigned i=0;i<n;i++){
        const char *nm=class_getName(cls[i]);
        if(strstr(nm,"tm")||strstr(nm,"TM")){
          printf("class %s\n",nm); fflush(stdout);
          unsigned m=0;
          Method *ms=class_copyMethodList(cls[i],&m);
          for(unsigned j=0;j<m;j++) printf("  %s imp=%p types=%s\n",sel_getName(method_getName(ms[j])),method_getImplementation(ms[j]),method_getTypeEncoding(ms[j]));
          if(ms) free(ms);
        }
      }
      free(cls);
    }
    fprintf(stderr,"c: done\n");
    _exit(0);
  }
  int st; waitpid(pid,&st,0);
  fprintf(stderr,"child status %d\n",st);
  return 0;
}
