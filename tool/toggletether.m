/*
 * toggletether — 在命令行开关「个人热点」。
 *
 *   toggletether            切换
 *   toggletether on|off     直接开 / 关
 *   toggletether restart    关闭后重新开启（改上联后用它生效）
 *   toggletether status     打印状态（1023 = 已开，1022 = 已关）
 *   toggletether source ... 查看 / 设置共享上联（vpn、utun3、default）
 *   toggletether diag       导出接口 / 路由 / 热点状态 / pf 规则 / 日志，排障用
 *
 * 与原版 TetherMe 的 /usr/bin/toggleTether 使用同一组私有接口：
 *   NETRBClientSetGlobalServiceState(client, 1023/1022)
 *   WiFiManagerClientSetMISDiscoveryState(manager, on)
 */

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#import <stdio.h>
#import <string.h>
#import <unistd.h>
#import <stdlib.h>
#import <spawn.h>
#import <sys/wait.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <net/if_dl.h>
#import <netinet/in.h>
#import <arpa/inet.h>

extern char **environ;

#define MIS_ON   1023
#define MIS_OFF  1022

typedef void *(*NETRBClientCreate_t)(CFAllocatorRef, CFStringRef, void *, void *);
typedef int   (*NETRBSetState_t)(void *client, int state, CFDictionaryRef dict);
typedef int   (*NETRBGetState_t)(void *client, int *state);
typedef void  (*NETRBDestroy_t)(void *client);

typedef void *(*WiFiManagerCreate_t)(CFAllocatorRef, int);
typedef int   (*WiFiGetMIS_t)(void *manager);
typedef int   (*WiFiSetMIS_t)(void *manager, BOOL on, BOOL immediate);

static void *find(const char *name, const char *framework) {
    void *p = dlsym(RTLD_DEFAULT, name);
    if (p) return p;
    void *h = framework ? dlopen(framework, RTLD_LAZY) : NULL;
    return h ? dlsym(h, name) : NULL;
}


static NSString *const kPrefPath = @"/var/mobile/Library/Preferences/com.tmr.tethermereborn.plist";

static NSMutableDictionary *loadPrefs(void) {
    NSMutableDictionary *d = [NSMutableDictionary dictionaryWithContentsOfFile:kPrefPath];
    return d ?: [NSMutableDictionary dictionary];
}

static void killProcess(const char *name) {
    pid_t pid = -1;
    char *argv[] = { (char *)"/usr/bin/killall", (char *)"-9", (char *)name, NULL };
    if (posix_spawn(&pid, "/usr/bin/killall", NULL, NULL, argv, environ) == 0 && pid > 0) {
        int status = 0;
        waitpid(pid, &status, 0);
    }
}

static void savePrefs(NSMutableDictionary *d) {
    [d writeToFile:kPrefPath atomically:YES];
    /* 让设置面板与 cfprefsd 丢掉旧缓存 */
    killProcess("cfprefsd");
    killProcess("Preferences");
}

static NSString *readPref(NSString *key) {
    id v = loadPrefs()[key];
    return [v isKindOfClass:[NSString class]] ? v : nil;
}

static void writePref(NSString *key, NSString *value) {
    NSMutableDictionary *d = loadPrefs();
    if (value) d[key] = value; else [d removeObjectForKey:key];
    savePrefs(d);
}

static void writeBoolPref(NSString *key, BOOL value) {
    NSMutableDictionary *d = loadPrefs();
    d[key] = @(value);
    savePrefs(d);
}


/* 与 Tweak.mm 相同的路由表声明（iOS SDK 未导出 net/route.h） */
#define TMR_CTL_NET       4
#define TMR_PF_ROUTE      17
#define TMR_NET_RT_DUMP   1
#define TMR_RTM_GET       0x4
#define TMR_RTF_UP        0x1
#define TMR_RTAX_DST      0
#define TMR_RTAX_GATEWAY  1
#define TMR_RTAX_NETMASK  2
#define TMR_RTAX_MAX      7

struct tmr_rt_msghdr {
    u_short  rtm_msglen;
    u_char   rtm_version;
    u_char   rtm_type;
    u_short  rtm_index;
    int      rtm_flags;
    int      rtm_addrs;
    pid_t    rtm_pid;
    int      rtm_seq;
    int      rtm_errno;
    int      rtm_use;
    uint32_t rtm_inits;
};

extern int sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                  void *newp, size_t newlen);

static NSString *defaultRouteName(void) {
    int mib[6] = { TMR_CTL_NET, TMR_PF_ROUTE, 0, 0, TMR_NET_RT_DUMP, 0 };
    size_t len = 0;
    if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0 || len < sizeof(struct tmr_rt_msghdr)) return nil;
    char *buf = (char *)malloc(len);
    if (!buf) return nil;
    if (sysctl(mib, 6, buf, &len, NULL, 0) != 0) { free(buf); return nil; }

    NSString *found = nil;
    char *p = buf, *end = buf + len;
    while (p + sizeof(struct tmr_rt_msghdr) <= end) {
        struct tmr_rt_msghdr *rtm = (struct tmr_rt_msghdr *)p;
        if (rtm->rtm_msglen < sizeof(struct tmr_rt_msghdr)) break;
        char *next = p + rtm->rtm_msglen;
        if (next > end) break;
        if (rtm->rtm_type == TMR_RTM_GET && (rtm->rtm_flags & TMR_RTF_UP)) {
            struct sockaddr *sa = (struct sockaddr *)(rtm + 1);
            struct sockaddr *dst = NULL, *mask = NULL, *gate = NULL;
            for (int i = 0; i < TMR_RTAX_MAX; i++) {
                if (!(rtm->rtm_addrs & (1 << i))) continue;
                if ((char *)sa + sizeof(struct sockaddr) > next) break;
                if (i == TMR_RTAX_DST) dst = sa;
                else if (i == TMR_RTAX_NETMASK) mask = sa;
                else if (i == TMR_RTAX_GATEWAY) gate = sa;
                if (sa->sa_len == 0) break;
                sa = (struct sockaddr *)((char *)sa + ((sa->sa_len + 3) & ~3));
            }
            BOOL isDefault = NO;
            if (dst && dst->sa_family == AF_INET) {
                BOOL zeroDst = (((struct sockaddr_in *)dst)->sin_addr.s_addr == 0);
                BOOL zeroMask = YES;
                if (mask && mask->sa_family == AF_INET)
                    zeroMask = (((struct sockaddr_in *)mask)->sin_addr.s_addr == 0);
                isDefault = zeroDst && zeroMask;
            }
            if (isDefault && gate && gate->sa_family == AF_LINK) {
                struct sockaddr_dl *dl = (struct sockaddr_dl *)gate;
                if (dl->sdl_nlen > 0 && dl->sdl_nlen < 64) {
                    found = [[NSString alloc] initWithBytes:dl->sdl_data
                                                     length:dl->sdl_nlen
                                                   encoding:NSUTF8StringEncoding];
                }
            }
        }
        p = next;
    }
    free(buf);
    return found;
}

static NSString *runCapture(const char *path, char *const argv[]) {
    int fds[2];
    if (pipe(fds) != 0) return nil;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&fa, fds[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&fa, fds[0]);

    pid_t pid = -1;
    int rc = posix_spawn(&pid, path, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(fds[1]);
    if (rc != 0) { close(fds[0]); return nil; }

    NSMutableData *data = [NSMutableData data];
    char buf[4096];
    ssize_t n;
    while ((n = read(fds[0], buf, sizeof(buf))) > 0) [data appendBytes:buf length:(NSUInteger)n];
    close(fds[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static void handleDiag(void *client, int (*getState)(void *, int *)) {
    printf("=== TetherMeReborn 自检 ===\n\n");

    printf("[IPv4 接口]\n");
    struct ifaddrs *ifs = NULL, *i;
    if (getifaddrs(&ifs) == 0) {
        for (i = ifs; i; i = i->ifa_next) {
            if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
            char a[INET_ADDRSTRLEN] = "?", m[INET_ADDRSTRLEN] = "?";
            inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_addr)->sin_addr, a, sizeof(a));
            if (i->ifa_netmask)
                inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_netmask)->sin_addr, m, sizeof(m));
            printf("  %-8s %-15s mask %-15s %s%s\n", i->ifa_name, a, m,
                   (i->ifa_flags & IFF_UP) ? "UP" : "down",
                   (i->ifa_flags & IFF_POINTOPOINT) ? " P2P" : "");
        }
        freeifaddrs(ifs);
    }

    NSString *def = defaultRouteName();
    printf("\n[默认路由接口]\n  %s\n", def.length ? def.UTF8String : "(读不到)");

    int st = 0;
    if (getState) getState(client, &st);
    printf("\n[热点状态]\n  %d（1023 = 开，1022 = 关）\n", st);

    printf("\n[pf anchor com.apple.internet-sharing]\n");
    char *pfArgv[] = { (char *)"/sbin/pfctl", (char *)"-a",
                       (char *)"com.apple.internet-sharing", (char *)"-sr", NULL };
    NSString *pf = runCapture("/sbin/pfctl", pfArgv);
    printf("%s\n", pf.length ? pf.UTF8String : "  (空，或 pfctl 读不到)");

    printf("\n[插件日志末尾 80 行]\n");
    NSString *log = [NSString stringWithContentsOfFile:@"/var/mobile/Library/Logs/TetherMeReborn.log"
                                             encoding:NSUTF8StringEncoding error:NULL];
    NSArray *lines = log.length ? [log componentsSeparatedByString:@"\n"] : @[];
    NSUInteger start = lines.count > 80 ? lines.count - 80 : 0;
    for (NSUInteger k = start; k < lines.count; k++) {
        if ([lines[k] length]) printf("%s\n", [lines[k] UTF8String]);
    }
    printf("\n=== 自检结束 ===\n");
}

static int handleSourceCommand(int argc, char **argv) {
    if (argc < 3) {
        NSString *si = readPref(@"sourceInterface");
        NSString *ci = readPref(@"customInterface");
        printf("sourceInterface = %s\n", si.length ? si.UTF8String : "(默认 pdp_ip0)");
        printf("customInterface = %s\n", ci.length ? ci.UTF8String : "(空)");
        return 0;
    }
    NSString *v = [NSString stringWithUTF8String:argv[2]];
    if ([v isEqualToString:@"default"]) {
        writePref(@"sourceInterface", @"pdp_ip0");
        writePref(@"customInterface", nil);
        printf("已恢复：蜂窝数据。\n");
    } else if ([v isEqualToString:@"vpn"] || [v isEqualToString:@"auto"]) {
        writePref(@"sourceInterface", @"vpn");
        writePref(@"customInterface", nil);
        writeBoolPref(@"overrideSource", YES);
        printf("已设为：自动检测 VPN。\n");
    } else {
        writePref(@"customInterface", v);
        writeBoolPref(@"overrideSource", YES);
        printf("已指定上联接口：%s。\n", v.UTF8String);
    }
    printf("请执行 toggletether restart 让改动生效。\n");
    return 0;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc >= 2 && strcmp(argv[1], "source") == 0) {
            return handleSourceCommand(argc, argv);
        }

        const char *framework = "/System/Library/PrivateFrameworks/Netrb.framework/Netrb";
        void *netrb = dlopen(framework, RTLD_LAZY);
        if (!netrb) netrb = dlopen("/System/Library/PrivateFrameworks/Netrb.framework/Netrb", RTLD_LAZY);

        NETRBClientCreate_t create = (NETRBClientCreate_t)find("_NETRBClientCreate", framework);
        NETRBSetState_t setState = (NETRBSetState_t)find("_NETRBClientSetGlobalServiceState", framework);
        NETRBGetState_t getState = (NETRBGetState_t)find("_NETRBClientGetGlobalServiceState", framework);
        NETRBDestroy_t destroy = (NETRBDestroy_t)find("_NETRBClientDestroy", framework);

        if (!create || !setState) {
            fprintf(stderr, "toggletether: 无法加载 Netrb 框架\n");
            return 2;
        }

        void *client = create(kCFAllocatorDefault, CFSTR("toggleTether"), NULL, NULL);
        if (!client) {
            fprintf(stderr, "toggletether: 创建 Netrb 客户端失败\n");
            return 2;
        }

        if (argc >= 2 && strcmp(argv[1], "diag") == 0) {
            handleDiag(client, getState);
            if (destroy) destroy(client);
            return 0;
        }

        int current = 0;
        if (getState) getState(client, &current);

        BOOL want;
        BOOL restartMode = NO;
        if (argc >= 2 && strcmp(argv[1], "restart") == 0) {
            restartMode = YES;
            want = YES;
        } else if (argc < 2 || strcmp(argv[1], "toggle") == 0) {
            want = (current != MIS_ON);
        } else if (strcmp(argv[1], "on") == 0) {
            want = YES;
        } else if (strcmp(argv[1], "off") == 0) {
            want = NO;
        } else if (strcmp(argv[1], "status") == 0) {
            printf("%d\n", current);
            if (destroy) destroy(client);
            return current == MIS_ON ? 0 : 1;
        } else {
            fprintf(stderr, "用法: toggletether [on|off|status|toggle|restart|diag|source <ifname|vpn|default>]\n");
            if (destroy) destroy(client);
            return 64;
        }

        int rc;
        if (restartMode) {
            setState(client, MIS_OFF, NULL);
            printf("已关闭热点，1 秒后重新开启…\n");
            sleep(1);
            rc = setState(client, MIS_ON, NULL);
        } else {
            rc = setState(client, want ? MIS_ON : MIS_OFF, NULL);
        }
        if (rc != 0) fprintf(stderr, "toggletether: SetGlobalServiceState 返回 %d\n", rc);

        /* 同步 Wi-Fi 广播状态，与原版二进制行为一致。 */
        void *wifi = dlopen("/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi",
                            RTLD_LAZY);
        WiFiManagerCreate_t wifiCreate = (WiFiManagerCreate_t)find("WiFiManagerClientCreate",
                                                                   "/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi");
        WiFiSetMIS_t wifiSet = (WiFiSetMIS_t)find("WiFiManagerClientSetMISDiscoveryState",
                                                  "/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi");
        if (wifi && wifiCreate && wifiSet) {
            void *mgr = wifiCreate(kCFAllocatorDefault, 0);
            if (mgr) {
                wifiSet(mgr, want, !want);
                CFRelease(mgr);
            }
        }

        if (getState) {
            current = 0;
            getState(client, &current);
            printf("%d\n", current);
        }
        if (destroy) destroy(client);
        return rc == 0 ? 0 : 1;
    }
}
