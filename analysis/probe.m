#import <dlfcn.h>
#import <signal.h>
#import <stdio.h>
#import <string.h>
#import <ucontext.h>
#import <unistd.h>
#include <ptrauth.h>

static void onSig(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    fprintf(stderr, "signal=%d addr=%p pc=%llx lr=%llx\n", sig, si->si_addr,
        (unsigned long long)__darwin_arm_thread_state64_get_pc(uc->uc_mcontext->__ss),
        (unsigned long long)__darwin_arm_thread_state64_get_lr(uc->uc_mcontext->__ss));
    _exit(3);
}

int main(int argc, char **argv) {
    struct sigaction sa = {0};
    sa.sa_sigaction = onSig; sa.sa_flags = SA_SIGINFO;
    sigaction(SIGBUS, &sa, NULL); sigaction(SIGSEGV, &sa, NULL); sigaction(SIGILL, &sa, NULL);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    fprintf(stderr, "dlopen=%p %s\n", h, h ? "" : (dlerror() ?: ""));
    return 0;
}
