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
#import <net/if_dl.h>
#import <netinet/in.h>
#import <arpa/inet.h>
/* 这个 SDK 没带 xpc 头文件，用到的不多，按 ABI 直接声明。 */
typedef void *xpc_object_t;
extern xpc_object_t xpc_dictionary_create(const void *keys, const void *values, size_t count);
extern void xpc_dictionary_set_string(xpc_object_t dict, const char *key, const char *value);
extern char *xpc_copy_description(xpc_object_t object);
extern void xpc_release(xpc_object_t object);
extern void xpc_retain(xpc_object_t object);

extern char **environ;

#define MIS_ON   1023
#define MIS_OFF  1022

typedef void *(*NETRBClientCreate_t)(CFAllocatorRef, CFStringRef, void *, void *);
/* iOS 上 SetGlobalServiceState 只有两个参数，不吃字典；指定上联只能靠
 * StartService(client, extName, opMode, bridgeType, interfaceParam)。 */
typedef bool  (*NETRBSetState_t)(void *client, int state);
typedef bool  (*NETRBGetState_t)(void *client, int *state, int *reason);
typedef bool  (*NETRBStartService_t)(void *client, char *extName, int opMode,
                                     int bridgeType, xpc_object_t param);
typedef bool  (*NETRBGetExtName_t)(void *client, char *extName);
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

static BOOL readBoolPref(NSString *key, BOOL def) {
    id v = loadPrefs()[key];
    if (!v) return def;
    return [v boolValue];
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

/* 给 StartService 造 interfaceParam。键名必须用 Netrb 自己导出的字符串变量，
 * 手写 "interfaceName" 那套是 2015 年的东西，现在的 netrb 不认。 */
static const char *netrbKey(const char *sym, const char *fallback) {
    static void *h;
    if (!h) h = dlopen("/System/Library/PrivateFrameworks/Netrb.framework/Netrb", RTLD_LAZY);
    const char **slot = (const char **)dlsym(RTLD_DEFAULT, sym);
    if (!slot && h) slot = (const char **)dlsym(h, sym);
    return (slot && *slot) ? *slot : fallback;
}

static xpc_object_t buildInterfaceParam(NSString *ifname, NSString **usedOut) __attribute__((unused));
static xpc_object_t buildInterfaceParam(NSString *ifname, NSString **usedOut) {
    if (!ifname.length) return NULL;
    in_addr_t addr = 0, mask = 0, peer = 0;
    if (!interfaceIPv4(ifname.UTF8String, &addr, &mask, &peer)) {
        fprintf(stderr, "toggletether: 接口 %s 没有 IPv4 地址，netrb 没法拿它做 NAT 出口\n",
                ifname.UTF8String);
        return NULL;
    }
    char mbuf[INET_ADDRSTRLEN] = "";
    struct in_addr im = { mask };
    inet_ntop(AF_INET, &im, mbuf, sizeof(mbuf));

    xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
    if (!d) return NULL;
    xpc_dictionary_set_string(d, netrbKey("netrbClientInterfaceName", "InterfaceName"),
                              ifname.UTF8String);
    xpc_dictionary_set_string(d, netrbKey("netrbClientInterfaceNetworkMask", "NetworkMask"),
                              mbuf);
    if (usedOut) *usedOut = ifname;
    return d;
}

/* emit 定义在诊断段，这里先声明一下，pf 的规则导出要用。 */
static void emit(NSString *fmt, ...);
static NSString *defaultRouteInterface(void);

/* ─────────────────────── pf 兜底 ───────────────────────
 *
 * netrb 只肯在它认定的「外部接口」上做 NAT。iOS 17 上那个接口基本锁死
 * pdp_ip0，改 extName 也不一定被采纳。pf 的 route-to 在内核转发路径上
 * 直接指定出口，绕开 netrb 的判断，是最后一道保险。
 *
 * anchor 用 com.apple.tmr：/etc/pf.conf 里有 nat-anchor "com.apple.[star]" 与
 * anchor "com.apple.[star]"（[star] 是通配符），通配匹配，不用改 pf.conf 就能生效。
 */
#define TMR_PF_ANCHOR  @"com.apple.tmr"
#define TMR_PF_RULE    @"/var/mobile/Library/Preferences/com.tmr.sharevpn.pf"

static int runTool(NSString *path, NSArray<NSString *> *args) {
    if (!path.length) return -1;
    const char *argv[20];
    int n = 0;
    argv[n++] = path.UTF8String;
    for (NSString *a in args) { if (n >= 18) break; argv[n++] = a.UTF8String; }
    argv[n] = NULL;
    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], NULL, NULL, (char *const *)argv, environ);
    if (rc != 0) return -1000 - rc;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -2;
}

static NSString *shareInterface(in_addr_t *outAddr, in_addr_t *outMask) {
    struct ifaddrs *ifs = NULL, *i;
    if (getifaddrs(&ifs) != 0) return nil;
    NSString *found = nil;
    for (i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_name || !i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        if (!(i->ifa_flags & IFF_UP)) continue;
        in_addr_t a = ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr;
        if (((ntohl(a) & 0xFFFFFFF0u)) != 0xAC140A00u) continue;
        if (outAddr) *outAddr = a;
        if (outMask) {
            in_addr_t m = 0;
            if (i->ifa_netmask && i->ifa_netmask->sa_family == AF_INET)
                m = ((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr;
            *outMask = m ?: htonl(0xFFFFFFF0u);
        }
        found = [NSString stringWithUTF8String:i->ifa_name];
        break;
    }
    freeifaddrs(ifs);
    return found;
}

static NSString *ipStr(in_addr_t a) {
    struct in_addr in = { a };
    return [NSString stringWithUTF8String:inet_ntoa(in)];
}

static BOOL applyPFRules(NSString *tunnel, NSString **detail) {
    if (!tunnel.length || !isTunnel(tunnel.UTF8String)) {
        if (detail) *detail = @"没有可用隧道";
        return NO;
    }
    in_addr_t ta = 0, tm = 0, tp = 0;
    if (!interfaceIPv4(tunnel.UTF8String, &ta, &tm, &tp)) {
        if (detail) *detail = [NSString stringWithFormat:@"%@ 没有 IPv4", tunnel];
        return NO;
    }
    in_addr_t sa = 0, sm = 0;
    NSString *share = shareInterface(&sa, &sm);
    if (!share.length) {
        if (detail) *detail = @"没找到热点内部接口（172.20.10.0/28）";
        return NO;
    }
    int bits = 0;
    for (uint32_t m = ntohl(sm); m & 0x80000000u; m <<= 1) bits++;
    if (bits <= 0 || bits > 32) bits = 28;
    NSString *pool = [NSString stringWithFormat:@"%@/%d", ipStr(sa & sm), bits];
    NSString *tunIP = ipStr(ta);

    NSMutableString *conf = [NSMutableString string];
    [conf appendString:@"# TetherMe Reborn —— 热点客户端强制经隧道出网\n"];
    [conf appendFormat:@"pass in quick on %@ inet from %@ to !%@ route-to (%@ %@) nat-to %@ keep state\n",
     share, pool, pool, tunnel, tunIP, tunIP];
    [conf appendFormat:@"pass out quick on %@ inet from %@ to any keep state\n", tunnel, tunIP];

    NSError *err = nil;
    if (![conf writeToFile:TMR_PF_RULE atomically:YES encoding:NSUTF8StringEncoding error:&err]) {
        if (detail) *detail = [NSString stringWithFormat:@"写规则失败：%@", err.localizedDescription];
        return NO;
    }
    if (access("/sbin/pfctl", X_OK) != 0) {
        if (detail) *detail = @"/sbin/pfctl 不存在";
        return NO;
    }
    runTool(@"/sbin/pfctl", @[ @"-e" ]);
    int rc = runTool(@"/sbin/pfctl", @[ @"-a", TMR_PF_ANCHOR, @"-f", TMR_PF_RULE ]);
    if (detail) {
        *detail = [NSString stringWithFormat:@"%@ (%@) → %@ (%@)，pfctl 返回 %d",
                   pool, share, tunnel, tunIP, rc];
    }
    return rc == 0;
}

static void clearPFRules(void) {
    if (access("/sbin/pfctl", X_OK) != 0) return;
    int rc = runTool(@"/sbin/pfctl", @[ @"-a", TMR_PF_ANCHOR, @"-F", @"all" ]);
    printf("已清理 pf 兜底规则（pfctl 返回 %d）\n", rc);
}

static void dumpPFRules(void) {
    if (access("/sbin/pfctl", X_OK) != 0) { emit(@"  (/sbin/pfctl 不存在)\n"); return; }
    emit(@"  --- 我们加的 anchor ---\n");
    NSString *out = @"/tmp/.tmr_pf_dump";
    runTool(@"/bin/sh", @[ @"-c",
        [NSString stringWithFormat:@"/sbin/pfctl -a %@ -sr > %@ 2>&1; /sbin/pfctl -a %@ -sn >> %@ 2>&1",
         TMR_PF_ANCHOR, out, TMR_PF_ANCHOR, out] ]);
    NSString *txt = [NSString stringWithContentsOfFile:out encoding:NSUTF8StringEncoding error:NULL];
    if (txt.length) {
        for (NSString *l in [txt componentsSeparatedByString:@"\n"]) {
            if (l.length) emit(@"  %@\n", l);
        }
    } else {
        emit(@"  (空：要么没加载，要么沙盒终端不让读)\n");
    }
    emit(@"  --- netrb 自己的 anchor ---\n");
    runTool(@"/bin/sh", @[ @"-c",
        [NSString stringWithFormat:@"/sbin/pfctl -a com.apple.internet-sharing -sr > %@ 2>&1; "
                                   @"/sbin/pfctl -a com.apple.internet-sharing -sn >> %@ 2>&1", out, out] ]);
    txt = [NSString stringWithContentsOfFile:out encoding:NSUTF8StringEncoding error:NULL];
    if (txt.length) {
        BOOL hasPdpNat = [txt containsString:@"pdp_ip0"];
        for (NSString *l in [txt componentsSeparatedByString:@"\n"]) {
            if (l.length) emit(@"  %@\n", l);
        }
        if (hasPdpNat) {
            emit(@"  >>> 这里还有 nat on pdp_ip0：misd 的规则没被拦住，热点仍走蜂窝。\n");
            emit(@"      确认 misd 进程里有插件（重启用户空间），或看日志有没有「已接管 misd 的 pf 配置」。\n");
        } else if (txt.length < 5) {
            emit(@"  >>> 空：misd 的规则已被拦掉（1.9.0 的正常状态）。\n");
        }
    } else {
        emit(@"  (空：要么被拦掉了，要么沙盒终端不让读)\n");
    }
}

/* ──────────────  守护模式：不依赖任何进程注入  ──────────────
 *
 * 前面的方案全指望 tweak 能注进 misd / netrb。一旦隐根环境下系统守护
 * 进程注入失败，所有 hook 都不存在，日志里也不会留下任何痕迹。
 *
 * 这个守护进程由 launchd 以 root 拉起，自己轮询：热点起来了、默认路由
 * 在隧道上，就直接把 misd 那套 `nat on pdp_ip0` / `rtable 2` 的 anchor
 * 覆盖成我们的规则。它不需要 hook 任何东西，只要求 root + pfctl。
 */

static NSString *gDaemonLog;

static void dlog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);

    NSDateFormatter *f = [[NSDateFormatter alloc] init];
    f.dateFormat = @"HH:mm:ss";
    NSString *stamp = [f stringFromDate:[NSDate date]];

    NSString *out = [NSString stringWithFormat:@"[%@] %@\n", stamp, line];
    fputs(out.UTF8String, stderr);
    fflush(stderr);

    if (!gDaemonLog) {
        NSArray *cands = @[ @"/var/mobile/Media/TetherMeReborn-daemon.log",
                            @"/var/mobile/Library/Logs/TetherMeReborn-daemon.log",
                            @"/tmp/TetherMeReborn-daemon.log" ];
        for (NSString *p in cands) {
            [[NSFileManager defaultManager] createDirectoryAtPath:[p stringByDeletingLastPathComponent]
                                      withIntermediateDirectories:YES attributes:nil error:NULL];
            if (access([[p stringByDeletingLastPathComponent] UTF8String], W_OK) == 0) {
                gDaemonLog = p;
                break;
            }
        }
    }
    if (!gDaemonLog) return;
    struct stat st;
    if (stat(gDaemonLog.UTF8String, &st) == 0 && st.st_size > 256 * 1024) unlink(gDaemonLog.UTF8String);
    FILE *fp = fopen(gDaemonLog.UTF8String, "a");
    if (!fp) return;
    fputs(out.UTF8String, fp);
    fclose(fp);
}

/* 当前 anchor 里是不是还留着 misd 那套把流量钉在蜂窝上的规则 */
static BOOL anchorNeedsFix(void) {
    NSString *tmp = @"/tmp/.tmr_anchor_check";
    runTool(@"/bin/sh", @[ @"-c",
        [NSString stringWithFormat:@"/sbin/pfctl -a com.apple.internet-sharing/base_v4 -sn > %@ 2>&1; "
                                   @"/sbin/pfctl -a com.apple.internet-sharing/base_v4 -sr >> %@ 2>&1", tmp, tmp] ]);
    NSString *txt = [NSString stringWithContentsOfFile:tmp encoding:NSUTF8StringEncoding error:NULL];
    if (!txt.length) return NO;           /* 读不到就别乱动 */
    if ([txt containsString:@"pdp_ip0"]) return YES;
    if ([txt containsString:@"rtable"]) return YES;
    return NO;
}

/* 用我们的规则整体替换 misd 的 anchor：去掉 rtable 2，NAT 改到隧道 */
static BOOL overwriteShareAnchor(NSString *tunnel, NSString *share,
                                 NSString *pool, NSString *tunIP) {
    NSMutableString *conf = [NSMutableString string];
    [conf appendString:@"# TetherMe Reborn daemon —— 覆盖 misd 的共享规则\n"];
    [conf appendFormat:@"scrub on %@ all no-df max-mss 1410 fragment reassemble\n", share];
    [conf appendFormat:@"nat on %@ inet from %@ to any -> %@\n", tunnel, pool, tunIP];
    [conf appendFormat:@"pass on %@ all flags any keep state\n", share];
    [conf appendFormat:@"pass on %@ all flags keep state\n", tunnel];

    NSString *path = @"/tmp/.tmr_share_anchor.pf";
    NSError *err = nil;
    if (![conf writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&err]) {
        dlog(@"写规则失败：%@", err.localizedDescription);
        return NO;
    }
    int rc = runTool(@"/sbin/pfctl",
                     @[ @"-a", @"com.apple.internet-sharing/base_v4", @"-f", path ]);
    if (rc != 0) {
        dlog(@"覆盖 anchor 失败（pfctl 返回 %d）", rc);
        return NO;
    }
    return YES;
}

static int runDaemon(void) {
    setvbuf(stderr, NULL, _IONBF, 0);
    dlog(@"守护进程启动（pid %d，uid %d）", getpid(), geteuid());

    if (geteuid() != 0) dlog(@"警告：不是 root，pfctl 会被拒绝");
    if (access("/sbin/pfctl", X_OK) != 0) dlog(@"警告：/sbin/pfctl 不存在或不可执行");

    /* 启动时先打一份完整现场，不用等热点，方便一次定位 */
    {
        in_addr_t sa = 0, sm = 0;
        NSString *share = shareInterface(&sa, &sm);
        NSString *tun = pickVPNInterface();
        NSString *def = defaultRouteInterface();
        dlog(@"现场：内部接口=%@ 隧道=%@ 默认路由=%@",
             share ?: @"(无)", tun ?: @"(无)", def ?: @"(读不到)");
        dlog(@"现场：热点 anchor %@", anchorNeedsFix() ? @"仍含 pdp_ip0/rtable（需要覆盖）" : @"干净或读不到");
    }

    NSString *lastSig = @"";
    int tick = 0;

    while (1) {
        @autoreleasepool {
            tick++;
            in_addr_t sa = 0, sm = 0;
            NSString *share = shareInterface(&sa, &sm);
            NSString *tun = pickVPNInterface();
            NSString *def = defaultRouteInterface();
            BOOL defIsTun = def.length && isTunnel(def.UTF8String);
            BOOL ok = NO;

            if (share.length && tun.length && defIsTun) {
                if (anchorNeedsFix()) {
                    int bits = 0;
                    for (uint32_t m = ntohl(sm); m & 0x80000000u; m <<= 1) bits++;
                    if (bits <= 0 || bits > 32) bits = 28;
                    NSString *pool = [NSString stringWithFormat:@"%@/%d", ipStr(sa & sm), bits];
                    NSString *tunIP = nil;
                    in_addr_t ta = 0, tm = 0, tp = 0;
                    if (interfaceIPv4(tun.UTF8String, &ta, &tm, &tp)) tunIP = ipStr(ta);
                    if (tunIP.length) {
                        ok = overwriteShareAnchor(tun, share, pool, tunIP);
                        if (ok) dlog(@"已覆盖：%@ (%@) → %@ (%@)", pool, share, tun, tunIP);
                    }
                } else {
                    ok = YES;
                }
            }

            /* 只在状态变化时写日志，避免刷屏 */
            NSString *sig = [NSString stringWithFormat:@"%@|%@|%d|%d",
                             share ?: @"-", tun ?: @"-", (int)defIsTun, (int)ok];
            if (![sig isEqualToString:lastSig]) {
                lastSig = sig;
                if (!share.length) {
                    dlog(@"状态：热点未开（没有 172.20.10.x 的内部接口）");
                } else if (!tun.length) {
                    dlog(@"状态：热点已开，但没有可用隧道，保持系统原样");
                } else if (!defIsTun) {
                    dlog(@"状态：热点 %@，隧道 %@，但默认路由不在隧道上（VPN 可能是分应用模式），不干预",
                         share, tun);
                } else {
                    dlog(@"状态：热点 %@，隧道 %@（%@），默认路由已走隧道，转发规则%@",
                         share, tun, def ?: @"?", ok ? @"就位" : @"未能写入");
                }
            }

            /* 前 30 秒每 1 秒一趟，之后 3 秒一趟 */
            sleep(tick > 30 ? 3 : 1);
        }
    }
    return 0;
}

static int handlePFCommand(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[2], "off") == 0) {
        clearPFRules();
        return 0;
    }
    if (argc >= 3 && strcmp(argv[2], "show") == 0) {
        dumpPFRules();
        return 0;
    }
    NSString *tun = (argc >= 3 && argv[2][0] != '-')
        ? [NSString stringWithUTF8String:argv[2]]
        : pickVPNInterface();
    if (!tun.length) {
        fprintf(stderr, "toggletether pf: 没找到隧道，先连上 VPN 再试\n");
        return 1;
    }
    NSString *detail = nil;
    BOOL ok = applyPFRules(tun, &detail);
    printf("%s %s\n", ok ? "已加载 pf 兜底：" : "pf 兜底失败：", detail.UTF8String ?: "");
    if (!ok) {
        fprintf(stderr,
                "  热点可能仍走蜂窝。若这是沙盒终端，pfctl 会被拒——"
                "插件在系统进程里执行同样的事，装完重启用户空间即可。\n");
    }
    return ok ? 0 : 1;
}

/* ─────────────────────── 诊断 ─────────────────────── */

/* 这台机器上 popen/fork 被挡、/var/mobile/Library/Logs 对 mobile 不可写，
 * 所以诊断全部改成进程内实现，产物写到用户自己有权限的目录。 */
static NSString *gDiagPath = nil;
static NSMutableString *gDiag = nil;

static NSString *diagPath(void) {
    if (gDiagPath) return gDiagPath;
    NSArray *cands = @[
        @"/var/mobile/Library/Logs/TetherMeReborn-diag.txt",
        @"/var/mobile/tmr-diag.txt",
        [NSTemporaryDirectory() stringByAppendingPathComponent:@"tmr-diag.txt"],
    ];
    for (NSString *c in cands) {
        NSString *dir = [c stringByDeletingLastPathComponent];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES attributes:nil error:NULL];
        if ([[NSFileManager defaultManager] isWritableFileAtPath:dir] ||
            [[NSFileManager defaultManager] fileExistsAtPath:c]) {
            gDiagPath = c;
            return c;
        }
    }
    gDiagPath = cands.lastObject;
    return gDiagPath;
}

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
    [gDiag writeToFile:diagPath() atomically:YES
              encoding:NSUTF8StringEncoding error:NULL];
}

/* ── 路由表（iOS SDK 不导出 net/route.h，结构体必须与内核完全一致） ── */
#define TMR_CTL_NET       4
#define TMR_PF_ROUTE      17
#define TMR_NET_RT_DUMP   1
#define TMR_RTM_GET       0x4
#define TMR_RTF_UP        0x1
#define TMR_RTAX_DST      0
#define TMR_RTAX_GATEWAY  1
#define TMR_RTAX_NETMASK  2
#define TMR_RTAX_IFP      4
#define TMR_RTAX_MAX      8

struct tmr_rt_metrics {
    uint32_t rmx_locks, rmx_mtu, rmx_hopcount;
    int32_t  rmx_expire;
    uint32_t rmx_recvpipe, rmx_sendpipe, rmx_ssthresh;
    uint32_t rmx_rtt, rmx_rttvar, rmx_pksent, rmx_state;
    uint32_t rmx_filler[3];
};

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
    struct tmr_rt_metrics rtm_rmx;
};

extern int sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                  void *newp, size_t newlen);

static NSString *defaultRouteInterface(void) {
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
                if (dl->sdl_nlen > 0 && dl->sdl_nlen < 64 && !found) {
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

/* netrb 记着当前外部接口；这是判断「上联到底有没有换成隧道」的唯一硬指标，
 * StartService 返回 true 只说明调用没被拒。 */
static NSString *netrbExtName(void) {
    const char *framework = "/System/Library/PrivateFrameworks/Netrb.framework/Netrb";
    NETRBClientCreate_t create = (NETRBClientCreate_t)find("_NETRBClientCreate", framework);
    NETRBGetExtName_t getExt = (NETRBGetExtName_t)find("_NETRBClientGetExtName", framework);
    NETRBDestroy_t destroy = (NETRBDestroy_t)find("_NETRBClientDestroy", framework);
    if (!create || !getExt || !destroy) return nil;

    void *client = create(kCFAllocatorDefault, CFSTR("toggletether"), NULL, NULL);
    if (!client) return nil;
    char name[16] = {0};
    bool ok = getExt(client, name);
    destroy(client);
    if (!ok || !name[0]) return nil;
    return @(name);
}

static int hotspotStateFromSystem(void) {    void *h = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",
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

static void emitInterfaces(void) {
    emit(@"\n[全部接口地址]\n");
    struct ifaddrs *ifs = NULL, *i;
    if (getifaddrs(&ifs) != 0) { emit(@"  读取失败\n"); return; }
    for (i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_addr || !i->ifa_name) continue;
        int fam = i->ifa_addr->sa_family;
        if (fam != AF_INET && fam != AF_INET6) continue;
        char a[INET6_ADDRSTRLEN] = "?", m[INET6_ADDRSTRLEN] = "-", d[INET6_ADDRSTRLEN] = "-";
        const void *pa = NULL, *pm = NULL, *pd = NULL;
        if (fam == AF_INET) {
            pa = &((struct sockaddr_in *)i->ifa_addr)->sin_addr;
            if (i->ifa_netmask) pm = &((struct sockaddr_in *)i->ifa_netmask)->sin_addr;
            if (i->ifa_dstaddr) pd = &((struct sockaddr_in *)i->ifa_dstaddr)->sin_addr;
        } else {
            pa = &((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr;
            if (i->ifa_netmask) pm = &((struct sockaddr_in6 *)i->ifa_netmask)->sin6_addr;
            if (i->ifa_dstaddr) pd = &((struct sockaddr_in6 *)i->ifa_dstaddr)->sin6_addr;
        }
        inet_ntop(fam, pa, a, sizeof(a));
        if (pm) inet_ntop(fam, pm, m, sizeof(m));
        if (pd) inet_ntop(fam, pd, d, sizeof(d));
        emit(@"  %-8s %-6s %-24s mask %-18s peer %-18s %s%s\n",
             i->ifa_name, fam == AF_INET ? "IPv4" : "IPv6", a, m, d,
             (i->ifa_flags & IFF_UP) ? "UP" : "down",
             (i->ifa_flags & IFF_POINTOPOINT) ? " P2P" : "");
    }
    freeifaddrs(ifs);
}

static void emitLogTail(void) {
    emit(@"\n[插件日志]\n");
    /* 插件除了写文件，还会把最后几十行镜像到偏好域的 lastLog 键。
     * 沙盒终端读不到 /var/mobile，但读偏好是允许的，所以两条路都走。 */
    NSString *log = nil;
    NSString *source = @"文件";
    for (NSString *p in @[ @"/var/mobile/Media/TetherMeReborn.log",
                           @"/var/mobile/Library/Logs/TetherMeReborn.log",
                           @"/var/tmp/TetherMeReborn.log" ]) {
        log = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:NULL];
        if (log.length) { source = p; break; }
    }
    if (!log.length) {
        log = readPref(@"lastLog");
        source = @"偏好通道";
    }
    if (!log.length) {
        emit(@"  （读不到日志：终端若为沙盒应用属正常；也可能插件没被注入）\n");
        emit(@"  用「文件」App 打开「我的 iPhone → TetherMeReborn.log」，或 Filza 打开\n");
        emit(@"  /var/mobile/Library/Logs/TetherMeReborn.log\n");
        return;
    }
    NSArray *lines = [log componentsSeparatedByString:@"\n"];
    NSUInteger start = lines.count > 60 ? lines.count - 60 : 0;
    emit(@"  （来源：%@，共 %lu 行，显示最后 %lu 行）\n", source,
         (unsigned long)lines.count, (unsigned long)(lines.count - start));
    for (NSUInteger k = start; k < lines.count; k++)
        if ([lines[k] length]) emit(@"  %@\n", lines[k]);
}

static void handleDiag(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    emit(@"=== TetherMeReborn 自检 ===\n");
    emit(@"uid = %d\n", geteuid());

    emit(@"\n[上联设置]\n");
    emit(@"  shareVPN        = %@（1.4.0 起的总开关，默认开）\n",
         readBoolPref(@"shareVPN", YES) ? @"YES" : @"NO");
    emit(@"  sourceInterface = %@\n", readPref(@"sourceInterface") ?: @"(未设置 → 自动 VPN)");
    emit(@"  customInterface = %@\n", readPref(@"customInterface") ?: @"(空)");
    emit(@"  overrideSource  = %@（旧开关，shareVPN 打开时忽略）\n",
         readBoolPref(@"overrideSource", NO) ? @"YES" : @"NO");
    emit(@"  自动可选的隧道  = %@\n", pickVPNInterface() ?: @"(无)");

    emitInterfaces();

    NSString *def = defaultRouteInterface();
    emit(@"\n[默认路由接口]\n  %@\n", def ?: @"(读不到，沙盒终端常见，不影响插件)");

    /* 逐个检查 utun/ppp 能不能当上联：netrb 必须有 IPv4 才能做 NAT 源 */
    emit(@"\n[隧道可用性]\n");
    struct ifaddrs *ifs = NULL, *i;
    BOOL anyTunnel = NO;
    if (getifaddrs(&ifs) == 0) {
        for (i = ifs; i; i = i->ifa_next) {
            if (!i->ifa_name || !isTunnel(i->ifa_name)) continue;
            anyTunnel = YES;
            if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
            in_addr_t a = 0, mk = 0, peer = 0;
            if (interfaceIPv4(i->ifa_name, &a, &mk, &peer)) {
                struct in_addr ia = { a }, im = { mk }, ip = { peer };
                emit(@"  %-8s 可用  %s/%s peer %s\n", i->ifa_name,
                     inet_ntoa(ia), inet_ntoa(im), inet_ntoa(ip));
            } else {
                struct in_addr ia = { ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr };
                emit(@"  %-8s 不可用（IPv4 是 %s，链路本地或 0）\n", i->ifa_name, inet_ntoa(ia));
            }
        }
        freeifaddrs(ifs);
    }
    if (!anyTunnel) emit(@"  (没看到 utun*/ppp* 接口)\n");

    int st = hotspotStateFromSystem();
    emit(@"\n[热点状态]\n  %d（1023 = 开，1022 = 关，-1 = 读不到）\n", st);

    emit(@"\n[netrb 实际外部接口]\n  %@\n", netrbExtName() ?: @"(读不到：沙盒终端没有 netrb 权限，插件日志里另有记录)");

    emit(@"\n[pf 兜底规则]\n");
    dumpPFRules();

    emit(@"\n[守护进程]\n");
    {
        NSString *dl = @"/var/mobile/Media/TetherMeReborn-daemon.log";
        struct stat st;
        if (stat(dl.UTF8String, &st) == 0) {
            emit(@"  日志 %s（%lld 字节，最后修改 %s）\n", dl.UTF8String, (long long)st.st_size,
                 ctime(&st.st_mtime));
            NSString *txt = [NSString stringWithContentsOfFile:dl encoding:NSUTF8StringEncoding error:NULL];
            NSArray *ls = [txt componentsSeparatedByString:@"\n"];
            NSUInteger s0 = ls.count > 25 ? ls.count - 25 : 0;
            for (NSUInteger k = s0; k < ls.count; k++)
                if ([ls[k] length]) emit(@"  %@\n", ls[k]);
        } else {
            emit(@"  没看到 %@：daemon 没起来（roothide 下 launchd 路径可能没解析对）\n", dl);
            emit(@"  可手动跑：toggletether daemon &  （root 终端）\n");
        }
    }

    emitLogTail();

    emit(@"\n=== 自检结束 ===\n");
    emit(@"文件：%@\n", diagPath());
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

static int handleFix(void) {
    NSMutableDictionary *d = loadPrefs();
    d[@"enabled"] = @YES;
    d[@"shareVPN"] = @YES;
    d[@"sourceInterface"] = @"vpn";
    [d removeObjectForKey:@"customInterface"];
    savePrefs(d);

    printf("已写入偏好：\n");
    printf("  enabled         = YES\n");
    printf("  shareVPN        = YES\n");
    printf("  sourceInterface = vpn（自动检测）\n");
    printf("  customInterface = 已清除\n");
    printf("回读：shareVPN=%s  sourceInterface=%s\n",
           readBoolPref(@"shareVPN", YES) ? "YES" : "NO",
           readPref(@"sourceInterface").UTF8String ?: "(空)");
    printf("\n下一步：\n");
    printf("  1. 先连上 VPN，再到「设置 → 个人热点」把它关掉、再打开；\n");
    printf("     （必须由设置进程发起，沙盒终端里的 toggletether 调 netrb 会被拒绝）\n");
    printf("  2. 执行 toggletether diag，看 [插件日志] 里有没有「共享上联 → utunX」。\n");
    return 0;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc >= 2 && strcmp(argv[1], "daemon") == 0) {
            return runDaemon();
        }
        if (argc >= 2 && strcmp(argv[1], "source") == 0) {
            return handleSourceCommand(argc, argv);
        }
        if (argc >= 2 && strcmp(argv[1], "fix") == 0) {
            return handleFix();
        }
        if (argc >= 2 && strcmp(argv[1], "pf") == 0) {
            return handlePFCommand(argc, argv);
        }
        if (argc >= 2 && strcmp(argv[1], "diag") == 0) {
            handleDiag();
            return 0;
        }

        const char *framework = "/System/Library/PrivateFrameworks/Netrb.framework/Netrb";
        NETRBClientCreate_t create = (NETRBClientCreate_t)find("_NETRBClientCreate", framework);
        NETRBSetState_t setState = (NETRBSetState_t)find("_NETRBClientSetGlobalServiceState", framework);
        NETRBGetState_t getState = (NETRBGetState_t)find("_NETRBClientGetGlobalServiceState", framework);
        NETRBStartService_t startService __attribute__((unused)) =
            (NETRBStartService_t)find("_NETRBClientStartService", framework);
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

        int current = 0, reason = 0;
        if (getState) getState(client, &current, &reason);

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
            fprintf(stderr, "用法: toggletether [fix|on|off|restart [接口]|status|toggle|diag|source <ifname|vpn|default>|pf [接口|off|show]]\n");
            if (destroy) destroy(client);
            return 64;
        }

        NSString *wantIf = want ? resolveSource(explicitIf) : nil;
        if (wantIf) {
            printf("上联接口：%s（插件会在系统 StartService 时换过去）\n", wantIf.UTF8String);
        } else if (want) {
            printf("上联接口：netrb 默认（pdp_ip0）\n");
        }

        bool rc = false;
        if (restartMode) {
            bool offRc = setState ? setState(client, MIS_OFF) : false;
            printf("已关闭热点（返回 %s），3 秒后重新开启…\n", offRc ? "true" : "false");
            sleep(3);
        }
        rc = setState ? setState(client, want ? MIS_ON : MIS_OFF) : false;

        /* 这里不再自己调 StartService：一个 client 只能 start 一次，而且
         * interfaceParam 是「共享侧接口」的描述（DeviceType/DHCP 池），不是上联。
         * 上联由插件在系统调用 StartService 时替换。 */

        /* 以读回来的状态为准：rc 的语义在不同 iOS 上不一致 */
        int after = -1, reason2 = 0;
        if (getState) { after = 0; getState(client, &after, &reason2); }

        printf("SetGlobalServiceState 返回 %s，当前状态 %d（1023 = 开）\n", rc ? "true" : "false", after);
        printf("当前外部接口：%s\n", netrbExtName().UTF8String ?: "(读不到)");
        if (want && after != MIS_ON) {
            fprintf(stderr,
                    "toggletether: 热点没开起来。如果这个终端是沙盒应用，netrb 会直接拒绝，\n"
                    "  请改用「设置 → 个人热点」开关（插件注入在设置进程里，照样会改写上联）。\n");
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
