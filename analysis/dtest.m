#import <dlfcn.h>
#import <stdio.h>
int main(int argc, char**argv){ void*h=dlopen(argv[1],RTLD_NOW); fprintf(stderr,"h=%p\n",h); if(!h)fprintf(stderr,"%s\n",dlerror()); return 0; }
