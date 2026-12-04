/*
 * toggletether — 在命令行开关「个人热点」。
 *
 *   toggletether                    切换
 *   toggletether on|off [接口]      开 / 关（可顺带指定上联接口）
 *   toggletether restart [接口]     关闭后重新开启（改上联后用它生效）
 *   toggletether status             打印状态（1023 = 已开，1022 = 已关）
 *   toggletether source [...]       查看 / 设置共享上联（vpn、utun4、default）
 *   toggletether diag               导出接口 / 路由 / 热点状态 / pf 规则 / 日志
 *
 * 与原版 TetherMe 的 /usr/bin/toggleTether 使用同一组私有接口：
 *   NETRBClientSetGlobalServiceState(client, 1023/1022, 上联字典)
 *   WiFiManagerClientSetMISDiscoveryState(manager, on)
 */

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <dlfcn.h>
#import <stdio.h>
#import <stdarg.h>
#import <string.h>
#import <unistd.h>
#import <stdlib.h>
#import <spawn.h>
#import <sys/wait.h>
#import <sys/stat.h>
#import <ifaddrs.h>
#import <net/if.h>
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

/* ─────────────────────── 偏好 ───────────────────────
 * 必须走 CFPreferences。直接写 plist 文件再 kill cfprefsd 是不行的：
 * cfprefsd 手里那份缓存没有新键，下次落盘会把我们写的覆盖掉，
 * 表现就是「source utun4 明明成功了，restart 却读不到」。 */

static NSString *const kDomain = @"com.tmr.tethermereborn";
static NSString *const kPrefPath = @"/var/mobile/Library/Preferences/com.tmr.tethermereborn.plist";

static NSMutableDictionary *loadPrefsForUser(CFStringRef user) {
    CFDictionaryRef d = (CFDictionaryRef)CFPreferencesCopyMultiple(
        NULL, (__bridge CFStringRef)kDomain, user, kCFPreferencesAnyHost);
    if (!d) return nil;
    NSMutableDictionary *m = [(__bridge NSDictionary *)d mutableCopy];
    CFRelease(d);
    return m;
}

static NSMutableDictionary *loadPrefs(void) {
    NSMutableDictionary *m = loadPrefsForUser(kCFPreferencesCurrentUser);
    if (m.count) return m;
    /* root 跑的时候当前用户域是 root，真正的设置在 mobile 域 */
    m = loadPrefsForUser(CFSTR("mobile"));
    if (m.count) return m;
    m = [(NSMutableDictionary *)[NSDictionary dictionaryWithContentsOfFile:kPrefPath] mutableCopy];
    return m ?: [NSMutableDictionary dictionary];
}

static void savePrefsForUser(NSMutableDictionary *d, CFStringRef user) {
    CFPreferencesSetMultiple((__bridge CFDictionaryRef)d, NULL,
                             (__bridge CFStringRef)kDomain, user, kCFPreferencesAnyHost);
    CFPreferencesAppSynchronize((__bridge CFStringRef)kDomain);
}

static void savePrefs(NSMutableDictionary *d) {
    savePrefsForUser(d, kCFPreferencesCurrentUser);
    if (geteuid() == 0) {
        /* root 写的域跟设置面板不是同一个，顺手把 mobile 域也写一遍 */
        savePrefsForUser(d, CFSTR("mobile"));
    }
    /* 让已经加载过设置面板的 Preferences 进程丢掉旧缓存（找不到 killall 就算了） */
    const char *paths[] = { "/usr/bin/killall", "/var/jb/usr/bin/killall", "/bin/killall" };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (access(paths[i], X_OK) != 0) continue;
        pid_t pid = -1;
        char *argv[] = { (char *)paths[i], (char *)"-9", (char *)"Preferences", NULL };
        if (posix_spawn(&pid, paths[i], NULL, NULL, argv, environ) == 0 && pid > 0) {
            int status = 0;
            waitpid(pid, &status, 0);
        }
        break;
    }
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

/* ─────────────────────── 接口 ─────────────────────── */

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
        /* 隧道是点对点接口，没有正常掩码；netrb 要 /32 才能把 NAT 源钉在本端 */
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

static NSString *resolveSource(NSString *explicitName) {
    if (explicitName.length) return explicitName;
    NSString *custom = readPref(@"customInterface");
    custom = [custom stringByTrimmingCharactersInSet:
              [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (custom.length) return custom;
    NSString *sel = readPref(@"sourceInterface");
    if ([sel isEqualToString:@"vpn"]) return pickVPNInterface();
    return sel.length ? sel : nil;
}

/* 返回 nil 表示按 netrb 默认（pdp_ip0）开热点。 */
static CFDictionaryRef buildUpstreamDict(NSString *explicitName, NSString **usedOut) {
    NSString *want = resolveSource(explicitName);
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

/* ─────────────────────── 诊断 ─────────────────────── */

static NSString *const kDiagPath = @"/var/mobile/Library/Logs/TetherMeReborn-diag.txt";
static NSMutableString *gDiag = nil;

/* 每写一段就落盘一次：即使后面某一步崩了，前面的内容也在。 */
static void emit(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    fputs(line.UTF8String, stdout);
    fflush(stdout);
    if (!gDiag) gDiag = [NSMutableString string];
    [gDiag appendString:line];
    [gDiag writeToFile:kDiagPath atomically:YES
              encoding:NSUTF8StringEncoding error:NULL];
}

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

static void emitSection(const char *title, const char *cmd) {
    emit(@"\n[%s]\n", title);
    NSString *out = runCommand(cmd);
    if (!out.length) { emit(@"  (无输出)\n"); return; }
    emit(@"%@", out);
    if ([out characterAtIndex:out.length - 1] != '\n') emit(@"\n");
}

static int hotspotStateFromSystem(void) {
    void *h = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",
                     RTLD_LAZY);
    if (!h) return -1;
    void *(*create)(CFAllocatorRef, CFStringRef, void *, void *) =
        (void *(*)(CFAllocatorRef, CFStringRef, void *, void *))dlsym(h, "SCDynamicStoreCreate");
    CFPropertyListRef (*copyValue)(void *, CFStringRef) =
        (CFPropertyListRef (*)(void *, CFStringRef))dlsym(h, "SCDynamicStoreCopyValue");
    if (!create || !copyValue) return -1;

    int state = -1;
    void *store = create(NULL, CFSTR("toggletether"), NULL, NULL);
    if (store) {
        CFPropertyListRef v = copyValue(store, CFSTR("com.apple.MobileInternetSharing"));
        if (v && CFGetTypeID(v) == CFDictionaryGetTypeID()) {
            CFNumberRef n = (CFNumberRef)CFDictionaryGetValue((CFDictionaryRef)v, CFSTR("State"));
            if (n && CFGetTypeID(n) == CFNumberGetTypeID())
                CFNumberGetValue(n, kCFNumberIntType, &state);
        }
        if (v) CFRelease(v);
        CFRelease(store);
    }
    return state;
}

static void handleDiag(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    [[NSFileManager defaultManager] createDirectoryAtPath:@"/var/mobile/Library/Logs"
                              withIntermediateDirectories:YES attributes:nil error:NULL];

    emit(@"=== TetherMeReborn 自检 ===\n");
    emit(@"用户: %d  进度: %s\n", geteuid(), getprogname());

    emitSection("当前上联设置", "cat /var/mobile/Library/Preferences/com.tmr.tethermereborn.plist 2>&1");
    emitSection("全部接口", "ifconfig -a 2>&1");
    emitSection("IPv4 路由表", "netstat -rn -f inet 2>&1");
    emitSection("pf 规则: com.apple.internet-sharing",
                "pfctl -a com.apple.internet-sharing -sr 2>&1");
    emitSection("pf 全局 nat 规则", "pfctl -s nat 2>&1");
    emitSection("插件日志末尾 120 行",
                "tail -n 120 /var/mobile/Library/Logs/TetherMeReborn.log 2>&1");

    /* 不走 netrb：SCPreferences 里的 State 与 SpringBoard 用的同一个键，
     * 也避免 netrb 的取值函数在个别 iOS 上签名不同把进程带崩。 */
    int st = hotspotStateFromSystem();
    emit(@"\n[热点状态]\n  %d（1023 = 开，1022 = 关，-1 = 读不到）\n", st);

    emit(@"\n=== 自检结束，已保存到 %s ===\n", kDiagPath.UTF8String);
}

/* ─────────────────────── 子命令 ─────────────────────── */

static int handleSourceCommand(int argc, char **argv) {
    if (argc < 3) {
        printf("sourceInterface = %s\n", readPref(@"sourceInterface").UTF8String ?: "(默认 pdp_ip0)");
        printf("customInterface = %s\n", readPref(@"customInterface").UTF8String ?: "(空)");
        printf("overrideSource  = %s\n",
               [loadPrefs()[@"overrideSource"] boolValue] ? "YES" : "NO");
        printf("自动检测到的隧道 = %s\n", pickVPNInterface().UTF8String ?: "(无)");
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
    NSString *check = readPref(@"customInterface") ?: readPref(@"sourceInterface");
    printf("回读确认：%s\n", check.UTF8String ?: "(空 — 写入失败)");
    printf("请执行 toggletether restart 让改动生效。\n");
    return 0;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc >= 2 && strcmp(argv[1], "source") == 0) {
            return handleSourceCommand(argc, argv);
        }
        if (argc >= 2 && strcmp(argv[1], "diag") == 0) {
            handleDiag();
            return 0;
        }

        const char *framework = "/System/Library/PrivateFrameworks/Netrb.framework/Netrb";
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

        int current = 0;
        if (getState) getState(client, &current);

        BOOL want;
        BOOL restartMode = NO;
        NSString *explicitIf = nil;
        if (argc >= 2 && strcmp(argv[1], "restart") == 0) {
            restartMode = YES;
            want = YES;
            if (argc >= 3) explicitIf = [NSString stringWithUTF8String:argv[2]];
        } else if (argc < 2 || strcmp(argv[1], "toggle") == 0) {
            want = (current != MIS_ON);
        } else if (strcmp(argv[1], "on") == 0) {
            want = YES;
            if (argc >= 3) explicitIf = [NSString stringWithUTF8String:argv[2]];
        } else if (strcmp(argv[1], "off") == 0) {
            want = NO;
        } else if (strcmp(argv[1], "status") == 0) {
            printf("%d\n", current);
            if (destroy) destroy(client);
            return current == MIS_ON ? 0 : 1;
        } else {
            fprintf(stderr, "用法: toggletether [on|off|restart [接口]|status|toggle|diag|source <ifname|vpn|default>]\n");
            if (destroy) destroy(client);
            return 64;
        }

        NSString *used = nil;
        CFDictionaryRef upstream = want ? buildUpstreamDict(explicitIf, &used) : NULL;
        if (used) {
            printf("上联接口：%s（NAT 出口走这里）\n", used.UTF8String);
        } else if (want) {
            printf("上联接口：netrb 默认（pdp_ip0）\n");
        }

        int rc = 0;
        if (restartMode) {
            int offRc = setState(client, MIS_OFF, NULL);
            printf("已关闭热点（返回 %d），3 秒后重新开启…\n", offRc);
            sleep(3);
            rc = setState(client, MIS_ON, upstream);
        } else {
            rc = setState(client, want ? MIS_ON : MIS_OFF, want ? upstream : NULL);
        }
        if (upstream) CFRelease(upstream);

        /* netrb 的返回值在不同 iOS 上含义不一致（有的直接回状态码），
         * 所以以「读回来的状态」为准，而不是拿 rc 跟 0 比。 */
        int after = -1;
        if (getState) { after = 0; getState(client, &after); }

        printf("SetGlobalServiceState 返回 %d，当前状态 %d（1023 = 开）\n", rc, after);
        if (want && after != MIS_ON) {
            fprintf(stderr, "toggletether: 热点没有开起来。若上联是 VPN，先用 toggletether source default 回退排查\n");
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

        if (destroy) destroy(client);
        return (want && after != MIS_ON) ? 1 : 0;
    }
}
