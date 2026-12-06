#include <stdio.h>
void *MSHookFunction(void *sym, void *hook, void **old){ if(old)*old=sym; return sym; }
void *MSHookMessageEx(void *cls, void *sel, void *hook, void **old){ (void)cls;(void)sel; if(old)*old=hook; return hook; }
void *MSHookSymbol(void *sym, void *hook, void **old){ if(old)*old=sym; return sym; }
void *MSHookFunctionEx(void *f, void *h, void **o){ return MSHookFunction(f,h,o); }
void *MSHookMessageExA(void *c, void *s, void *h, void **o){ return MSHookMessageEx(c,s,h,o); }
void MSHookClass(void *c){ (void)c; }
void *MSHookIvar(void *o, const char *n){ (void)o;(void)n; return 0; }
void MSDeferHook(void){}
void *MSFindSymbol(void *image, const char *name){ (void)image;(void)name; return 0; }
