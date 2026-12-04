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


/* 一次性抓命令输出。popen 走 /bin/sh，能自动找到 pfctl / ifconfig /
 * netstat 在 rootless、roothide 下的真实位置，比写死路径稳。 */
static NSString *runCommand(const char *cmd) {
    FILE *f = popen(cmd, "r");
    if (!f) return nil;
    NSMutableData *d = [NSMutableData data];
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) [d appendBytes:buf length:n];
    pclose(f);
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}

static void printSection(const char *title, const char *cmd) {
    printf("\n[%s]\n", title);
    fflush(stdout);
    NSString *out = runCommand(cmd);
    if (!out.length) { printf("  (无输出)\n"); fflush(stdout); return; }
    printf("%s", out.UTF8String);
    if ([out characterAtIndex:out.length - 1] != '\n') printf("\n");
    fflush(stdout);
}

static void handleDiag(void *client, int (*getState)(void *, int *)) {
    /* 重定向到文件时 stdout 是块缓冲，先把缓冲关掉，崩溃前的内容才不会丢 */
    setvbuf(stdout, NULL, _IONBF, 0);

    printf("=== TetherMeReborn 自检 ===\n");
    printf("进程: %s\n", getprogname());

    printSection("全部接口", "ifconfig -a 2>&1");
    printSection("IPv4 路由表", "netstat -rn -f inet 2>&1");
    printSection("当前上联设置",
                 "cat /var/mobile/Library/Preferences/com.tmr.tethermereborn.plist 2>&1");
    printSection("pf 规则: com.apple.internet-sharing",
                 "pfctl -a com.apple.internet-sharing -sr 2>&1");
    printSection("pf 全局 nat 规则", "pfctl -s nat 2>&1");
    printSection("插件日志末尾 120 行",
                 "tail -n 120 /var/mobile/Library/Logs/TetherMeReborn.log 2>&1");

    /* 放在最后：万一 netrb 的取值函数签名在不同 iOS 上有出入，崩了也不影响
     * 前面已经写出的诊断信息。 */
    printf("\n[热点状态]\n");
    fflush(stdout);
    int st = -1;
    if (getState) getState(client, &st);
    printf("  %d（1023 = 开，1022 = 关）\n", st);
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


/* ── 上联字典 ────────────────────────────────────────────────
 * toggleTether 自己不会被注入 tweak（它是独立二进制），所以在这里直接
 * 把 interfaceName 交给 netrb，不然 restart 永远只走 pdp_ip0。 */

static BOOL isTunnel(const char *n) {
    return n && (strncmp(n, "utun", 4) == 0 || strncmp(n, "ppp", 3) == 0);
}

static BOOL interfaceIPv4(const char *name, in_addr_t *addr, in_addr_t *mask, in_addr_t *peer) {
    struct ifaddrs *ifs = NULL, *i;
    BOOL ok = NO;
    if (getifaddrs(&ifs) != 0) return NO;
    for (i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(i->ifa_name, name) != 0) continue;
        in_addr_t a = ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr;
        if ((ntohl(a) >> 16) == 0xA9FE) continue;      /* link-local */
        *addr = a;
        in_addr_t m = i->ifa_netmask
            ? ((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr : 0;
        *mask = (m == 0 || isTunnel(name)) ? htonl(0xFFFFFFFF) : m;
        if (peer) {
            *peer = 0;
            if (i->ifa_dstaddr && i->ifa_dstaddr->sa_family == AF_INET)
                *peer = ((struct sockaddr_in *)i->ifa_dstaddr)->sin_addr.s_addr;
        }
        ok = YES;
        break;
    }
    freeifaddrs(ifs);
    return ok;
}

/* 取编号最大、已启用且有 IPv4 的 utun；没有就退 ppp。 */
static NSString *pickVPNInterface(void) {
    struct ifaddrs *ifs = NULL, *i;
    NSString *best = nil, *ppp = nil;
    int bestIdx = -1;
    if (getifaddrs(&ifs) != 0) return nil;
    for (i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_name || !i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        if (!(i->ifa_flags & IFF_UP)) continue;
        in_addr_t a = ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr;
        if (a == 0 || (ntohl(a) >> 16) == 0xA9FE) continue;
        const char *n = i->ifa_name;
        if (strncmp(n, "utun", 4) == 0) {
            int idx = atoi(n + 4);
            if (idx > bestIdx) { bestIdx = idx; best = [NSString stringWithUTF8String:n]; }
        } else if (strncmp(n, "ppp", 3) == 0 && !ppp) {
            ppp = [NSString stringWithUTF8String:n];
        }
    }
    freeifaddrs(ifs);
    return best ?: ppp;
}

static NSString *resolveSource(void) {
    NSString *custom = readPref(@"customInterface");
    custom = [custom stringByTrimmingCharactersInSet:
              [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (custom.length) return custom;
    NSString *sel = readPref(@"sourceInterface");
    if ([sel isEqualToString:@"vpn"]) return pickVPNInterface();
    return sel.length ? sel : nil;
}

/* 返回 nil 表示按 netrb 默认（pdp_ip0）开热点。 */
static CFDictionaryRef buildUpstreamDict(NSString **usedOut) {
    NSString *want = resolveSource();
    if (!want.length) return NULL;

    in_addr_t addr = 0, mask = 0, peer = 0;
    if (!interfaceIPv4(want.UTF8String, &addr, &mask, &peer)) {
        fprintf(stderr, "toggletether: 接口 %s 没有 IPv4 地址，仍按默认上联开热点\n",
                want.UTF8String);
        return NULL;
    }

    CFMutableDictionaryRef d = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                                                         &kCFTypeDictionaryKeyCallBacks,
                                                         &kCFTypeDictionaryValueCallBacks);
    if (!d) return NULL;
    CFDictionarySetValue(d, CFSTR("interfaceName"), (__bridge CFStringRef)want);

    char abuf[INET_ADDRSTRLEN] = "0.0.0.0", mbuf[INET_ADDRSTRLEN] = "0.0.0.0";
    inet_ntop(AF_INET, &addr, abuf, sizeof(abuf));
    inet_ntop(AF_INET, &mask, mbuf, sizeof(mbuf));
    CFStringRef a = CFStringCreateWithCString(kCFAllocatorDefault, abuf, kCFStringEncodingUTF8);
    CFStringRef m = CFStringCreateWithCString(kCFAllocatorDefault, mbuf, kCFStringEncodingUTF8);
    if (a) { CFDictionarySetValue(d, CFSTR("interfaceAddress"), a); CFRelease(a); }
    if (m) {
        CFDictionarySetValue(d, CFSTR("interfaceMask"), m);
        CFDictionarySetValue(d, CFSTR("networkMask"), m);
        CFRelease(m);
    }
    if (usedOut) *usedOut = want;
    return d;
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

        NSString *used = nil;
        CFDictionaryRef upstream = want ? buildUpstreamDict(&used) : NULL;
        if (used) {
            printf("上联接口：%s（NAT 出口走这里）\n", used.UTF8String);
        } else if (want) {
            printf("上联接口：netrb 默认（pdp_ip0）\n");
        }

        int rc;
        if (restartMode) {
            setState(client, MIS_OFF, NULL);
            printf("已关闭热点，1 秒后重新开启…\n");
            sleep(1);
            rc = setState(client, MIS_ON, upstream);
        } else {
            rc = setState(client, want ? MIS_ON : MIS_OFF, want ? upstream : NULL);
        }
        if (upstream) CFRelease(upstream);
        if (rc != 0) {
            fprintf(stderr, "toggletether: SetGlobalServiceState 返回 %d（0 = 成功）\n", rc);
            fprintf(stderr, "toggletether: 多半是 netrb 不接受这个上联，试试 toggletether source default\n");
        } else {
            printf("热点状态已提交（%d = 开）\n", MIS_ON);
        }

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
