#import <dlfcn.h>
#import <signal.h>
#import <stdio.h>
#import <unistd.h>

static void onSig(int sig, siginfo_t *si, void *ctx) {
    fprintf(stderr, "signal=%d addr=%p\n", sig, si->si_addr);
    _exit(3);
}

// dlopen 后暂停，让外部（本进程无法跨进程读）……实际用于验证 mod_init 是否崩。
int main(int argc, char **argv) {
    struct sigaction sa = {0};
    sa.sa_sigaction = onSig;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    void *h = dlopen(argv[1], RTLD_LAZY | RTLD_LOCAL);
    fprintf(stderr, "dlopen=%p\n", h);
    if (!h) fprintf(stderr, "%s\n", dlerror() ? dlerror() : "");
    fprintf(stderr, "pausing\n");
    pause();
    return 0;
}
