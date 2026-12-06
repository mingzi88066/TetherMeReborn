#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <stdio.h>
#import <string.h>
int main(int argc,char**argv){
  fprintf(stderr,"before dlopen\n"); fflush(stderr);
  void*h=dlopen(argv[1],RTLD_LAZY|RTLD_LOCAL);
  fprintf(stderr,"h=%p\n",h); if(!h)fprintf(stderr,"%s\n",dlerror());
  for(uint32_t i=0;i<_dyld_image_count();i++) fprintf(stderr,"img %s\n",_dyld_get_image_name(i));
  return 0;
}
