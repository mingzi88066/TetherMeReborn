#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <net/if_dl.h>
#import <stdlib.h>
#import <os/log.h>
#import <notify.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <fcntl.h>
#import <unistd.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <spawn.h>
#import <xpc/xpc.h>
#import <sys/sysctl.h>
extern "C" char **environ;

/*
 * TetherMe Reborn  —  iOS 15–17 (rootless / roothide)
 *
 * Reimplementation of the TetherMe 2.1.1 mechanism for modern firmware.
 * See README.md for the reverse-engineering notes.
 *
 * Injected into: CommCenter, misd, BTServer, UserEventAgent (netrb),
 *                Preferences (Settings), SpringBoard.
 */


/* iOS SDK 未导出 <net/route.h> 与 <sys/sysctl.h>，只声明这里用到的部分。 */
#define TMR_CTL_NET       4
#define TMR_PF_ROUTE      17
#define TMR_NET_RT_DUMP   1
#define TMR_RTM_GET       0x4
#define TMR_RTF_UP        0x1
#define TMR_RTAX_DST      0
#define TMR_RTAX_GATEWAY  1
#define TMR_RTAX_NETMASK  2
#define TMR_RTAX_MAX      7

struct tmr_rt_metrics {
    uint32_t rmx_locks;
    uint32_t rmx_mtu;
    uint32_t rmx_hopcount;
    int32_t  rmx_expire;
    uint32_t rmx_recvpipe;
    uint32_t rmx_sendpipe;
    uint32_t rmx_ssthresh;
    uint32_t rmx_rtt;
    uint32_t rmx_rttvar;
    uint32_t rmx_pksent;
    uint32_t rmx_state;
    uint32_t rmx_filler[3];
};

/* 必须与内核里的 rt_msghdr 完全同构：sockaddr 紧跟在 rtm_rmx 之后，
 * 少了这个字段就会把地址解析到 rmx 里，读到的接口名全是垃圾。 */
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

/* sysctl 已由 <sys/sysctl.h> 声明。 */

#define TMR_DOMAIN CFSTR("com.tmr.tethermereborn")
#define TMR_TAG    @"[TetherMeReborn]"

/* 日志有三条去向，因为不同的注入进程沙盒权限差别很大：
 *   1. 系统日志（Console / log stream）
 *   2. 若干候选文件，第一个能打开的就用它（Filza 可以直接看）
 *   3. 偏好域里的 lastLog 键 —— 沙盒里的终端读不到 /var/mobile，
 *      但 CFPreferences 读别的域是允许的，这是唯一稳定的回传通道。
 *      toggletether diag 就是靠它把插件内部日志带出来的。 */
static NSArray *TMRLogPaths(void) {
    static NSArray *paths;
    if (!paths) {
        /* Media 放第一位：「文件」App 里的「我的 iPhone」直接能打开，
         * 用户不用装 Filza 也能把日志截图发过来。Library/Logs 留给常规情况。
         * 注意：MRC 下 @[...] 是自释放的，存进 static 必须自己 retain，
         * 否则 autoleak 池一倒这个指针就悬空（freed 指针再发给 %@ 会直接崩）。 */
        paths = [@[
            @"/var/mobile/Media/TetherMeReborn.log",
            @"/var/mobile/Library/Logs/TetherMeReborn.log",
            @"/var/tmp/TetherMeReborn.log",
            @"/tmp/TetherMeReborn.log",
        ] retain];
    }
    return paths;
}

static void TMRWriteLogFile(NSString *msg) {
    static int fd = -2;          /* -2 = 还没试过，-1 = 都打不开 */
    if (fd == -2) {
        [[NSFileManager defaultManager] createDirectoryAtPath:@"/var/mobile/Library/Logs"
                                  withIntermediateDirectories:YES attributes:nil error:NULL];
        fd = -1;
        for (NSString *p in TMRLogPaths()) {
            struct stat st;
            if (stat(p.UTF8String, &st) == 0 && st.st_size > 512 * 1024) unlink(p.UTF8String);
            int f = open(p.UTF8String, O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (f >= 0) { fd = f; break; }
        }
    }
    if (fd < 0) return;
    NSString *line = [msg stringByAppendingString:@"\n"];
    const char *c = line.UTF8String;
    if (c) write(fd, c, strlen(c));
}

static NSString *TMRProcTag(void) {
    static NSString *tag;
    if (!tag) {
        /* 同上：stringWithFormat 是自释放的，缓存进 static 要 retain。 */
        tag = [[NSString stringWithFormat:@"%@(%d)", [[NSProcessInfo processInfo] processName],
                                          (int)getpid()] retain];
    }
    return tag;
}

static NSMutableArray *gTMRRing;
static CFAbsoluteTime gTMRLastMirror;

static void TMRMirrorLog(NSString *line) {
    /* MRC 下 [NSMutableArray array] 是自释放的，存进 static 必须 alloc/init，
     * 否则池一倒这里就是给野指针发消息（SpringBoard 在 tmr_startService 里
     * 崩在 -[NSObject doesNotRecognizeSelector:] 上就是这么来的）。 */
    if (!gTMRRing) gTMRRing = [[NSMutableArray alloc] init];
    [gTMRRing addObject:line];
    while (gTMRRing.count > 80) [gTMRRing removeObjectAtIndex:0];

    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (gTMRLastMirror > 0 && now - gTMRLastMirror < 1.0) return;
    gTMRLastMirror = now;

    NSString *joined = [gTMRRing componentsJoinedByString:@"\n"];
    CFPreferencesSetValue(CFSTR("lastLog"), (__bridge CFStringRef)joined,
                          TMR_DOMAIN, CFSTR("mobile"), kCFPreferencesAnyHost);
    CFPreferencesAppSynchronize(TMR_DOMAIN);
}

/* 注入瞬间（尤其是 SpringBoard 的 initializer 阶段）只走 NSLog：
 * 那一路不但要写沙盒里的文件，还会同步 cfprefsd；在 dyld 跑 initializer
 * 的时候做这些，等于给看门狗递刀子（12:57 那次 SpringBoard 被判死机、
 * ellekit 直接进安全模式就是这么来的）。文件/偏好两路先攒着，2 秒后补写。 */
static BOOL gTMRFileLogReady;
static NSMutableArray *gTMREarlyLines;

static void TMRLogSink(NSString *line) {
    if (gTMRFileLogReady) {
        TMRWriteLogFile(line);
        TMRMirrorLog(line);
        return;
    }
    if (!gTMREarlyLines) gTMREarlyLines = [[NSMutableArray alloc] init];
    [gTMREarlyLines addObject:line];
    while (gTMREarlyLines.count > 32) [gTMREarlyLines removeObjectAtIndex:0];
}

static void TMREnableFileLogging(void) {
    if (gTMRFileLogReady) return;
    gTMRFileLogReady = YES;
    NSMutableArray *lines = gTMREarlyLines;
    gTMREarlyLines = nil;
    for (NSString *l in lines) {
        TMRWriteLogFile(l);
        TMRMirrorLog(l);
    }
    [lines release];
}

#define TMRLOG(fmt, ...) do { \
    NSString *__tmr_line = [NSString stringWithFormat:@"%@ %@ " fmt, TMR_TAG, TMRProcTag(), ##__VA_ARGS__]; \
    NSLog(@"%@", __tmr_line); \
    TMRLogSink(__tmr_line); \
} while (0)

/* ─────────────────────────  preferences  ───────────────────────── */

static BOOL TMRBoolPref(CFStringRef key, BOOL def);

/* 偏好存放在 mobile 用户的域里（设置面板、toggletether 都往那儿写），而
 * misd / CommCenter 以 root 运行。只用 kCFPreferencesCurrentUser 会读到
 * root 的空域，导致 overrideSource 永远被当成 NO —— 改写悄悄失效。
 * 这里依次尝试 root 域、全局域、mobile 域，最后直接读 plist 文件兜底。 */
static CFPropertyListRef TMRPrefFromFile(CFStringRef key) {
    static NSString *paths[2];
    static BOOL inited = NO;
    if (!inited) {
        inited = YES;
        paths[0] = @"/var/mobile/Library/Preferences/com.tmr.tethermereborn.plist";
        paths[1] = @"/var/jb/var/mobile/Library/Preferences/com.tmr.tethermereborn.plist";
    }
    for (int i = 0; i < 2; i++) {
        NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:paths[i]];
        id v = d[(__bridge NSString *)key];
        if (v) return (CFPropertyListRef)CFBridgingRetain(v);
    }
    return NULL;
}

static CFPropertyListRef TMRPrefCopy(CFStringRef key) {
    CFPropertyListRef v = CFPreferencesCopyValue(key, TMR_DOMAIN,
                                                 kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (!v) {
        v = CFPreferencesCopyValue(key, TMR_DOMAIN,
                                   kCFPreferencesAnyUser, kCFPreferencesAnyHost);
    }
    if (!v) {
        v = CFPreferencesCopyValue(key, TMR_DOMAIN,
                                   CFSTR("mobile"), kCFPreferencesAnyHost);
    }
    if (!v) v = TMRPrefFromFile(key);
    return v;
}

static BOOL TMRBoolPref(CFStringRef key, BOOL def) {
    CFPropertyListRef v = TMRPrefCopy(key);
    if (!v) return def;
    BOOL r = def;
    if (CFGetTypeID(v) == CFBooleanGetTypeID()) {
        r = CFBooleanGetValue((CFBooleanRef)v);
    } else if (CFGetTypeID(v) == CFNumberGetTypeID()) {
        int i = 0;
        CFNumberGetValue((CFNumberRef)v, kCFNumberIntType, &i);
        r = i != 0;
    } else if (CFGetTypeID(v) == CFStringGetTypeID()) {
        r = CFStringGetIntValue((CFStringRef)v) != 0;
    }
    CFRelease(v);
    return r;
}

static NSString *TMRStrPref(CFStringRef key, NSString *def) {
    CFPropertyListRef v = TMRPrefCopy(key);
    if (!v) return def;
    NSString *r = def;
    if (CFGetTypeID(v) == CFStringGetTypeID()) r = [(__bridge NSString *)v copy];
    CFRelease(v);
    return r;
}

static BOOL TMRDebugEnabled(void) __attribute__((unused));
static BOOL TMRDebugEnabled(void) {
    static int cached = -1;
    if (cached < 0) cached = TMRBoolPref(CFSTR("debugLog"), NO) ? 1 : 0;
    return cached == 1;
}

/* 是否把热点上联改到 VPN 隧道。
 * 1.4.0 起默认就开：这插件的核心用途就是「手机开着 VPN，热点设备直接借它出网」，
 * 老版本要先在面板里打开「改写共享上联」再选来源，两步漏一步就完全不生效，
 * 表现就是热点照旧走蜂窝 —— 用户排查了半天。现在不再需要额外开关。 */
static BOOL TMRShareVPNEnabled(void) {
    if (!TMRBoolPref(CFSTR("enabled"), YES)) return NO;
    if (TMRBoolPref(CFSTR("shareVPN"), YES)) return YES;
    return TMRBoolPref(CFSTR("overrideSource"), NO);   /* 兼容旧设置 */
}

/* ─────────────────────────  arch / symbol helpers  ───────────────────────── */

typedef void (*TMRMSHookFunction_t)(void *symbol, void *replace, void **result);

static TMRMSHookFunction_t TMRGetMSHookFunction(void) {
    static TMRMSHookFunction_t fn;
    static int tried;
    if (!tried) {
        tried = 1;
        fn = (TMRMSHookFunction_t)dlsym(RTLD_DEFAULT, "MSHookFunction");
        if (!fn) {
            void *ellekit = dlopen("/usr/lib/libellekit.dylib", RTLD_LAZY);
            if (!ellekit) ellekit = dlopen("/usr/lib/libsubstrate.dylib", RTLD_LAZY);
            if (ellekit) fn = (TMRMSHookFunction_t)dlsym(ellekit, "MSHookFunction");
        }
        if (!fn) TMRLOG(@"当前进程拿不到 MSHookFunction，跳过 hook");
    }
    return fn;
}

static void *TMRFindSymbol(const char *name) {
    void *p = dlsym(RTLD_DEFAULT, name);
    if (p) return p;
    static void *ct;
    if (!ct) {
        ct = dlopen("/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony", RTLD_LAZY);
    }
    if (ct) p = dlsym(ct, name);
    return p;
}

static BOOL TMRHookSymbolRaw(void *symbol, void *replace, void **orig, const char *name) {
    if (!symbol) return NO;
    TMRMSHookFunction_t hook = TMRGetMSHookFunction();
    if (!hook) return NO;
    hook(symbol, replace, orig);
    TMRLOG(@"已挂载 %s (%p)", name, symbol);
    return YES;
}

static BOOL TMRHookSymbol(const char *name, void *replace, void **orig) {
    void *sym = TMRFindSymbol(name);
    if (!sym) {
        /* 每个被注入的进程都刷一行会淹没日志（1.13 之前把 500KB 的日志刷满
         * 就是这么来的），只在调试开关打开时记。 */
        if (TMRDebugEnabled()) {
            TMRLOG(@"%s 不存在（可能已改名或未加载）", name);
        }
        return NO;
    }
    return TMRHookSymbolRaw(sym, replace, orig, name);
}

/* ─────────────────────────  carrier-bundle value patching  ───────────────────────── */

static BOOL TMRStrContains(CFStringRef haystack, CFStringRef needle) {
    if (!haystack || !needle) return NO;
    if (CFGetTypeID(haystack) != CFStringGetTypeID()) return NO;
    return CFStringFindWithOptions(haystack, needle,
                                   CFRangeMake(0, CFStringGetLength(haystack)),
                                   kCFCompareCaseInsensitive, NULL);
}

static BOOL TMRKeyLooksLikeTetherKey(CFStringRef key) {
    return TMRStrContains(key, CFSTR("tether")) || TMRStrContains(key, CFSTR("hotspot"));
}

/* Rewrites the APN list so that the tethering APN is identical to the
 * phone (internet) APN — TetherMe's "all tethering data looks like normal
 * phone data" behaviour. */
static CFMutableArrayRef TMRPatchAPNArray(CFArrayRef arr) {
    CFIndex n = CFArrayGetCount(arr);
    if (n < 2) return NULL;

    NSDictionary *base = nil;
    for (CFIndex i = 0; i < n; i++) {
        CFTypeRef item = CFArrayGetValueAtIndex(arr, i);
        if (CFGetTypeID(item) != CFDictionaryGetTypeID()) continue;
        NSDictionary *d = (__bridge NSDictionary *)item;
        if (d[@"apn"] && [d[@"apn"] length]) { base = d; break; }
    }
    if (!base) return NULL;

    CFMutableArrayRef out = CFArrayCreateMutableCopy(NULL, n, arr);
    BOOL changed = NO;
    for (CFIndex i = 0; i < n; i++) {
        CFTypeRef item = CFArrayGetValueAtIndex(arr, i);
        if (CFGetTypeID(item) != CFDictionaryGetTypeID()) continue;
        NSDictionary *d = (__bridge NSDictionary *)item;
        if ([d[@"apn"] isEqualToString:base[@"apn"]]) continue;

        NSMutableDictionary *m = [d mutableCopy];
        m[@"apn"] = base[@"apn"];
        if (base[@"username"]) m[@"username"] = base[@"username"];
        if (base[@"password"]) m[@"password"] = base[@"password"];
        CFArraySetValueAtIndex(out, i, (__bridge CFTypeRef)m);
        changed = YES;
    }
    if (!changed) { CFRelease(out); return NULL; }
    return out;
}

static void TMRPatchDictionaryInPlace(CFMutableDictionaryRef m, int depth) {
    if (depth > 4) return;
    CFIndex n = CFDictionaryGetCount(m);
    if (n <= 0 || n > 4096) return;

    const void **keys = (const void **)calloc((size_t)n, sizeof(void *));
    const void **vals = (const void **)calloc((size_t)n, sizeof(void *));
    if (!keys || !vals) { free(keys); free(vals); return; }
    CFDictionaryGetKeysAndValues(m, keys, vals);

    for (CFIndex i = 0; i < n; i++) {
        CFStringRef k = (CFStringRef)keys[i];
        CFTypeRef v = (CFTypeRef)vals[i];
        if (!k || CFGetTypeID(k) != CFStringGetTypeID()) continue;

        CFTypeID t = CFGetTypeID(v);
        if (t == CFBooleanGetTypeID()) {
            if (v == kCFBooleanFalse && TMRKeyLooksLikeTetherKey(k)) {
                TMRLOG(@"强制 %@ = true", (__bridge NSString *)k);
                CFDictionarySetValue(m, k, kCFBooleanTrue);
            }
        } else if (t == CFDictionaryGetTypeID()) {
            CFMutableDictionaryRef sub = CFDictionaryCreateMutableCopy(NULL, 0, (CFDictionaryRef)v);
            if (sub) {
                TMRPatchDictionaryInPlace(sub, depth + 1);
                CFDictionarySetValue(m, k, sub);
                CFRelease(sub);
            }
        } else if (t == CFArrayGetTypeID() && TMRBoolPref(CFSTR("forcePhoneAPN"), YES)
                   && TMRStrContains(k, CFSTR("apn"))) {
            CFMutableArrayRef patched = TMRPatchAPNArray((CFArrayRef)v);
            if (patched) {
                TMRLOG(@"已改写 APN 列表（键 %@）", (__bridge NSString *)k);
                CFDictionarySetValue(m, k, patched);
                CFRelease(patched);
            }
        }
    }
    free(keys);
    free(vals);
}

/* Takes the value returned by the original Copy… call (owned by us) and
 * returns either it, or a patched replacement. */
static CFTypeRef TMRPatchCarrierValue(CFStringRef key, CFTypeRef value) {
    if (!value) return NULL;
    if (!TMRBoolPref(CFSTR("enabled"), YES)) return value;

    CFTypeID t = CFGetTypeID(value);

    if (t == CFBooleanGetTypeID()) {
        if (value == kCFBooleanFalse && TMRKeyLooksLikeTetherKey(key)) {
            TMRLOG(@"%@ → true", (__bridge NSString *)key);
            CFRetain(kCFBooleanTrue);
            return kCFBooleanTrue;
        }
        return value;
    }

    if (t != CFDictionaryGetTypeID()) return value;

    CFIndex count = CFDictionaryGetCount((CFDictionaryRef)value);
    if (count > 8192) return value;          /* not a carrier dict */

    CFMutableDictionaryRef m = CFDictionaryCreateMutableCopy(NULL, 0, (CFDictionaryRef)value);
    if (!m) return value;

    TMRPatchDictionaryInPlace(m, 0);

    if (CFDictionaryContainsKey(m, CFSTR("AllowTethering")) ||
        TMRStrContains(key, CFSTR("entitlement"))) {
        CFDictionarySetValue(m, CFSTR("AllowTethering"), kCFBooleanTrue);
        CFDictionarySetValue(m, CFSTR("SupportsPersonalHotspot"), kCFBooleanTrue);
        TMRLOG(@"已向 %@ 注入 AllowTethering",
               key ? (__bridge NSString *)key : @"(nil)");
    }

    /* Copy…() normally hands us +1, but some private implementations return
     * a cached object; only drop our reference when it is clearly not the
     * sole owner, so a wrong assumption can never over-release. */
    if (CFGetRetainCount(value) > 1) CFRelease(value);
    return m;
}

/* ──────────────  CoreTelephony carrier-bundle hooks  ────────────── */

/* All these functions take (connection, key, …, error) — declaring the
 * widest plausible signature and forwarding every argument is safe on
 * arm64: a callee that takes fewer arguments simply ignores the extras. */
typedef CFTypeRef (*TMRCTCopyBundleValue_t)(void *conn, CFStringRef key,
                                            CFTypeRef a3, CFErrorRef *a4);

static TMRCTCopyBundleValue_t tmr_orig_copyCBV;
static TMRCTCopyBundleValue_t tmr_orig_copyCBVDefault;
static TMRCTCopyBundleValue_t tmr_orig_copyCBVBundleInfo;

static CFTypeRef tmr_copyCBV(void *conn, CFStringRef key, CFTypeRef a3, CFErrorRef *a4) {
    CFTypeRef v = tmr_orig_copyCBV ? tmr_orig_copyCBV(conn, key, a3, a4) : NULL;
    return TMRPatchCarrierValue(key, v);
}

static CFTypeRef tmr_copyCBVDefault(void *conn, CFStringRef key, CFTypeRef a3, CFErrorRef *a4) {
    CFTypeRef v = tmr_orig_copyCBVDefault ? tmr_orig_copyCBVDefault(conn, key, a3, a4) : NULL;
    return TMRPatchCarrierValue(key, v);
}

static CFTypeRef tmr_copyCBVBundleInfo(void *conn, CFStringRef key, CFTypeRef a3, CFErrorRef *a4) {
    CFTypeRef v = tmr_orig_copyCBVBundleInfo ? tmr_orig_copyCBVBundleInfo(conn, key, a3, a4) : NULL;
    return TMRPatchCarrierValue(key, v);
}

static void TMRInstallCarrierHooks(void) {
    TMRHookSymbol("_CTServerConnectionCopyCarrierBundleValue",
                  (void *)tmr_copyCBV, (void **)&tmr_orig_copyCBV);
    TMRHookSymbol("_CTServerConnectionCopyCarrierBundleValueWithDefault",
                  (void *)tmr_copyCBVDefault, (void **)&tmr_orig_copyCBVDefault);
    TMRHookSymbol("_CTServerConnectionCopyCarrierBundleValueWithBundleInfo",
                  (void *)tmr_copyCBVBundleInfo, (void **)&tmr_orig_copyCBVBundleInfo);
}

/* ──────────────  netrb:  "Share From" upstream override  ────────────── */

typedef bool (*TMRNETRBSetState_t)(void *client, int state);
typedef bool (*TMRNETRBStartService_t)(void *client, char *extName, int opMode,
                                       int bridgeType, xpc_object_t param);
typedef bool (*TMRNETRBGetExtName_t)(void *client, char *extName);
static TMRNETRBSetState_t tmr_origNETRBSetState;
static TMRNETRBStartService_t tmr_origNETRBStartService;
static TMRNETRBGetExtName_t tmr_origNETRBGetExtName;

/* utun0…utunN（IKEv2 / IPSec / OpenVPN / WireGuard 等）与 ppp0（L2TP、PPTP）
 * 都是点对点接口：只有本端 /32 地址，对端地址放在 ifa_dstaddr 里。 */

static BOOL TMRIsTunnel(const char *n) {
    return n && (strncmp(n, "utun", 4) == 0 || strncmp(n, "ppp", 3) == 0);
}

static BOOL TMRInterfaceIPv4(const char *name, in_addr_t *addr, in_addr_t *mask, in_addr_t *peer)
    __attribute__((unused));
static BOOL TMRInterfaceIPv4(const char *name, in_addr_t *addr, in_addr_t *mask, in_addr_t *peer) {
    struct ifaddrs *ifs = NULL, *i;
    BOOL ok = NO;
    if (getifaddrs(&ifs) != 0) return NO;
    for (i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(i->ifa_name, name) != 0) continue;
        in_addr_t a = ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr;
        if ((ntohl(a) >> 16) == 0xA9FE) continue;   /* link-local */
        *addr = a;
        in_addr_t m = i->ifa_netmask ? ((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr : 0;
        /* 隧道接口常常没有掩码，给 /32；有的系统会给出真实掩码，那就照用 */
        *mask = (m == 0) ? htonl(0xFFFFFFFF) : m;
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

/* 内核路由表里的默认路由（0.0.0.0/0）指向哪个接口。
 * 开了 VPN 时这里通常就是 utunN，这是"当前活跃 VPN"最可靠的判断。 */
static NSString *TMRDefaultRouteInterface(void) {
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

/* 找当前 VPN 接口：默认路由在隧道上就用它，否则取编号最大的、已启用且有
 * IPv4 地址的 utun（编号越大越可能是刚建立的那条），最后才退到 ppp。 */
static NSString *TMRPickVPNInterface(void) {
    NSString *def = TMRDefaultRouteInterface();
    if (def.length && TMRIsTunnel(def.UTF8String)) return def;

    struct ifaddrs *ifs = NULL, *i;
    NSString *bestUtun = nil, *bestPpp = nil;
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
            if (idx > bestIdx) {
                bestIdx = idx;
                bestUtun = [NSString stringWithUTF8String:n];
            }
        } else if (strncmp(n, "ppp", 3) == 0 && !bestPpp) {
            bestPpp = [NSString stringWithUTF8String:n];
        }
    }
    freeifaddrs(ifs);
    return bestUtun ?: bestPpp;
}

/* 最终上联：手填接口名 > 面板选择。返回 nil 表示保持 netrb 原本的上联。 */
static NSString *TMRResolveSource(void) {
    NSString *custom = TMRStrPref(CFSTR("customInterface"), @"");
    custom = [custom stringByTrimmingCharactersInSet:
              [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (custom.length) return custom;

    NSString *sel = TMRStrPref(CFSTR("sourceInterface"), @"vpn");
    if (sel.length == 0 || [sel isEqualToString:@"vpn"] || [sel isEqualToString:@"auto"]) {
        NSString *picked = TMRPickVPNInterface();
        if (!picked) TMRLOG(@"没有找到可用的 VPN 接口（utun*/ppp*），热点继续走原上联");
        return picked;
    }
    return sel;
}

/* 把「当前隧道叫什么」写进偏好域，给 misd 用（misd 的沙盒可能看不到接口）。
 * 只在非 misd 的进程里写，调用点：StartService 那一刻 + 注入后 2 秒。 */
static void TMRCacheTunnelPref(void) {
    if ([[[NSProcessInfo processInfo] processName] isEqualToString:@"misd"]) return;
    NSString *tun = TMRPickVPNInterface();
    if (!tun.length || !TMRIsTunnel(tun.UTF8String)) return;
    CFPreferencesSetValue(CFSTR("lastTunnel"), (__bridge CFStringRef)tun,
                          TMR_DOMAIN, CFSTR("mobile"), kCFPreferencesAnyHost);
    CFPreferencesAppSynchronize(TMR_DOMAIN);
}

/* ── 真正的 netrb API（依据 NETRB 私有头，iOS 上的两个入口） ──
 *
 *   bool _NETRBClientSetGlobalServiceState(NETRBClientRef client, netrbState state);
 *        ↑ 只有两个参数。iOS 上这个函数根本不吃字典：1.4.x 把第三个参数当
 *        CFDictionary 去 CFGetTypeID，读到的是寄存器里的残留值，运气差就把
 *        设置进程搞崩，而且改什么都没用。
 *
 *   bool _NETRBClientStartService(NETRBClientRef client, netrbIfName extName,
 *                                 netrbOpMode opMode, netrbBridgeType bridgeType,
 *                                 xpc_object_t interfaceParam);
 *        ↑ 只有这里能指定「外部接口」。extName 是上联接口名（char[16]），
 *        interfaceParam 的键名由 Netrb 导出的 netrbClientInterfaceName /
 *        netrbClientInterfaceNetworkMask 等全局变量给出，不能靠猜。
 */
static void TMRDumpXPC(xpc_object_t o, NSString *title);

static const char *TMRNetrbKey(const char *sym, const char *fallback) {
    static void *h;
    if (!h) h = dlopen("/System/Library/PrivateFrameworks/Netrb.framework/Netrb", RTLD_LAZY);
    const char **slot = (const char **)dlsym(RTLD_DEFAULT, sym);
    if (!slot && h) slot = (const char **)dlsym(h, sym);
    return (slot && *slot) ? *slot : fallback;
}

/* interfaceParam 描述的是**共享侧（内部）接口**：DeviceType、InterfaceName、
 * StartAddress/EndAddress（172.20.10.x 的 DHCP 池）、NetworkMask、NatType。
 * 上联不在这里，上联是 extName。
 *
 * 所以：系统传进来的字典**一个字都不要动**，原样透传。1.5/1.6 自己造了一份
 * 只有名字+掩码的字典，服务端第一道校验就是 "device type is incorrect"，
 * 直接拒掉——这就是 StartService 一直返回 false 的原因。 */
static xpc_object_t TMRMinimalInterfaceParam(void) {
    xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
    if (!d) return NULL;
    xpc_dictionary_set_int64(d, TMRNetrbKey("netrbClientDeviceType", "DeviceType"),
                             3 /* NETRB_DEVTYPE_AIRPORT */);
    xpc_dictionary_set_int64(d, TMRNetrbKey("netrbClientNatType", "NatType"),
                             501 /* 非 500，避开 NAT66 的 DNS64/RA 参数校验 */);
    return d;
}

static void TMRDumpXPC(xpc_object_t o, NSString *title) {
    if (!o) { TMRLOG(@"%@：(空)", title); return; }
    char *desc = xpc_copy_description(o);
    if (!desc) { TMRLOG(@"%@：(无法描述)", title); return; }
    TMRLOG(@"%@：%s", title, desc);
    free(desc);
}

/* netrb 自己记着「当前外部接口叫什么」，这是唯一能证伪的读数：
 * StartService 返回 true 只代表调用没被拒，GetExtName 才是实际生效的上联。 */
static void TMRLogExtName(void *client) {
    if (!tmr_origNETRBGetExtName) return;
    char cur[16] = {0};
    bool ok = tmr_origNETRBGetExtName(client, cur);
    TMRLOG(@"netrb 当前外部接口：%s（GetExtName 返回 %s）",
           ok && cur[0] ? cur : "(空)", ok ? "true" : "false");
}

/* ──────────────  pf 兜底：不依赖 netrb 改出口  ──────────────
 *
 * netrb 是否肯把上联换成隧道，各版本行为不一；iOS 17 上它自己那份
 * `nat on pdp_ip0` 还留在 anchor 里，客户端流量哪怕进了隧道也会被它
 * 抢先做 NAT。pf 的 route-to 是在内核转发路径上直接指定出口，netrb
 * 拦不住，所以作为兜底放在这里。
 *
 * anchor 用 com.apple.tmr：iOS 的 /etc/pf.conf 里有
 *     nat-anchor "com.apple.[star]"
 *     anchor     "com.apple.[star]"
 * （[star] 是通配符）通配匹配，所以不用动 pf.conf，`pfctl -a com.apple.tmr -f`
 * 就能被求值。出问题 `pfctl -a com.apple.tmr -F all` 一条命令清干净，不留残局。
 */

static NSString *TMRIpString(in_addr_t a) {
    struct in_addr in = { a };
    char b[INET_ADDRSTRLEN] = "";
    inet_ntop(AF_INET, &in, b, sizeof(b));
    return b[0] ? @(b) : nil;
}

/* 个人热点的内部接口（客户端那一侧）。iOS 默认是 bridge100 + 172.20.10.0/28，
 * 但 netrb 允许改池，所以按「地址落在 172.20.10.0/28」和「bridge 前缀」一起认。 */
static NSString *TMRFindShareInterface(in_addr_t *outAddr, in_addr_t *outMask) {
    struct ifaddrs *ifs = NULL, *i;
    if (getifaddrs(&ifs) != 0) return nil;
    NSString *found = nil;
    for (i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_name || !i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        if (!(i->ifa_flags & IFF_UP)) continue;
        in_addr_t a = ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr;
        uint32_t h = ntohl(a);
        BOOL inPool = ((h & 0xFFFFFFF0u) == 0xAC140A00u);   /* 172.20.10.0/28 */
        if (!inPool) continue;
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

static int TMRRunTool(NSString *path, NSArray<NSString *> *args) {
    if (!path.length) return -1;
    const char *argv[20];
    int n = 0;
    argv[n++] = path.UTF8String;
    for (NSString *a in args) {
        if (n >= 18) break;
        argv[n++] = a.UTF8String;
    }
    argv[n] = NULL;

    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], NULL, NULL, (char *const *)argv, environ);
    if (rc != 0) return -1000 - rc;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -2;
}

#define TMR_PF_ANCHOR  @"com.apple.tmr"
#define TMR_PF_RULE    @"/var/mobile/Library/Preferences/com.tmr.sharevpn.pf"

/* 把「热点客户端 → 隧道」写成 pf 规则并加载。tunnel 为 nil 时只清理。 */
static BOOL TMRApplyPFRules(NSString *tunnel) __attribute__((unused));
static BOOL TMRApplyPFRules(NSString *tunnel) {
    if (!tunnel.length || !TMRIsTunnel(tunnel.UTF8String)) return NO;

    in_addr_t ta = 0, tm = 0, tp = 0;
    if (!TMRInterfaceIPv4(tunnel.UTF8String, &ta, &tm, &tp)) {
        TMRLOG(@"pf 兜底跳过：%@ 没有 IPv4，route-to 需要一个对端地址", tunnel);
        return NO;
    }
    NSString *tunIP = TMRIpString(ta);

    in_addr_t sa = 0, sm = 0;
    NSString *share = TMRFindShareInterface(&sa, &sm);
    if (!share.length) {
        TMRLOG(@"pf 兜底跳过：没找到热点内部接口（172.20.10.0/28）");
        return NO;
    }
    uint32_t hm = ntohl(sm);
    int bits = 0;
    for (uint32_t m = hm; m & 0x80000000u; m <<= 1) bits++;
    if (bits <= 0 || bits > 32) bits = 28;
    NSString *pool = [NSString stringWithFormat:@"%@/%d", TMRIpString(sa & sm), bits];

    NSMutableString *conf = [NSMutableString string];
    [conf appendString:@"# TetherMe Reborn —— 热点客户端强制经隧道出网\n"];
    [conf appendFormat:@"# 生成时间 %@，隧道 %@（%@）\n", [NSDate date], tunnel, tunIP];
    /* 出方向：把池里的包改源地址后塞进隧道。route-to 指定对端，nat-to 做源 NAT，
     * 两者一起才能让隧道那头的进程看到「合法」的源地址（198.18.0.1）。 */
    [conf appendFormat:@"pass in quick on %@ inet from %@ to !%@ route-to (%@ %@) nat-to %@ keep state\n",
                       share, pool, pool, tunnel, tunIP, tunIP];
    [conf appendFormat:@"pass out quick on %@ inet from %@ to any keep state\n", tunnel, tunIP];
    [conf appendString:@"# 其余流量一律不碰，交给 netrb 自己的规则\n"];

    NSError *err = nil;
    if (![conf writeToFile:TMR_PF_RULE atomically:YES encoding:NSUTF8StringEncoding error:&err]) {
        TMRLOG(@"pf 规则写入失败：%@", err.localizedDescription ?: @"未知");
        return NO;
    }

    if (access("/sbin/pfctl", X_OK) != 0) {
        TMRLOG(@"pf 兜底跳过：/sbin/pfctl 不存在");
        return NO;
    }
    TMRRunTool(@"/sbin/pfctl", @[ @"-e" ]);   /* 已经启用时返回非 0，忽略 */

    int rc = TMRRunTool(@"/sbin/pfctl", @[ @"-a", TMR_PF_ANCHOR, @"-f", TMR_PF_RULE ]);
    if (rc != 0) {
        TMRLOG(@"pf 规则加载失败（pfctl 返回 %d），热点仍走原上联", rc);
        return NO;
    }
    TMRLOG(@"pf 兜底已生效：%@ (%@) → %@ (%@)，客户端流量现在强制走隧道",
           pool, share, tunnel, tunIP);
    return YES;
}

static void TMRClearPFRules(void) __attribute__((unused));
static void TMRClearPFRules(void) {
    if (access("/sbin/pfctl", X_OK) != 0) return;
    int rc = TMRRunTool(@"/sbin/pfctl", @[ @"-a", TMR_PF_ANCHOR, @"-F", @"all" ]);
    TMRLOG(@"pf 兜底规则已清理（返回 %d）", rc);
}

/* 一个 netrb client 只能 start 一次（服务端会记 "client already started a
 * service"），所以「先关热点状态、事后拿同一个 client 重指」这条路走不通。
 * 真正的机会只有一处：系统自己调 StartService 的那一瞬——见 tmr_startService。
 *
 * 注意：这里绝对不能在系统进程里 fork pfctl。misd/sharingd 对 fork 有限制，
 * 一旦阻塞会把热点进程拖死，进而触发看门狗。pf 规则只保留给
 * toggletether pf 手动执行（独立进程，随时可 Ctrl-C）。 */
static void TMRRepointUpstream(void *client) {
    (void)client;
    if (!TMRShareVPNEnabled()) return;
    TMRLOG(@"热点已开：上联由 StartService 改写；内核兜底请手动执行 toggletether pf");
}

static bool tmr_setGlobalServiceState(void *client, int state) {
    TMRLOG(@"SetGlobalServiceState：state=%d", state);
    bool r = tmr_origNETRBSetState ? tmr_origNETRBSetState(client, state) : false;
    TMRLOG(@"SetGlobalServiceState 返回 %s", r ? "true" : "false");
    if (state == 1023 && TMRShareVPNEnabled()) {
        TMRRepointUpstream(client);
    } else if (state == 1022) {
        /* 关热点时不在这里 fork pfctl，只留一行日志；规则用
         * toggletether pf off 手动清。 */
        TMRLOG(@"热点已关：如需清理内核规则，执行 toggletether pf off");
    }
    return r;
}

/* 系统自己调 StartService 时（有些机型是 sharingd/misd 拉起），直接把
 * extName 和参数换成隧道，不必等我们事后重指。 */
static bool tmr_startService(void *client, char *extName, int opMode, int bridgeType,
                             xpc_object_t param) {
    TMRLOG(@"StartService：extName=%s opMode=%d bridge=%d", extName ?: "(null)", opMode, bridgeType);
    TMRDumpXPC(param, @"  原始参数");
    TMRCacheTunnelPref();      /* 记下此刻的隧道名，misd 侧改写规则要用 */

    if (!tmr_origNETRBStartService) return false;
    if (!extName || !TMRShareVPNEnabled()) {
        return tmr_origNETRBStartService(client, extName, opMode, bridgeType, param);
    }

    /* 1.9.0 起默认不改 extName：真正起作用的是拦掉 misd 的 pf 规则，
     * 让客户端流量回落到主路由表。改 extName 反而可能让 netrb 的内部
     * 状态和实际转发路径不一致。需要时可在偏好里把 netrbRewrite 打开。 */
    if (!TMRBoolPref(CFSTR("netrbRewrite"), NO)) {
        return tmr_origNETRBStartService(client, extName, opMode, bridgeType, param);
    }

    NSString *cur = @(extName);
    NSString *want = TMRResolveSource();
    if (!want.length || !TMRIsTunnel(want.UTF8String) || [cur isEqualToString:want]) {
        return tmr_origNETRBStartService(client, extName, opMode, bridgeType, param);
    }

    char name[16] = {0};
    strlcpy(name, want.UTF8String, sizeof(name));

    /* 内部接口字典原样透传，只换外部接口名。 */
    xpc_object_t p2 = param ? NULL : TMRMinimalInterfaceParam();
    bool r = tmr_origNETRBStartService(client, name, opMode, bridgeType, param ?: p2);
    TMRLOG(@"StartService 改写：%@ → %@（opMode=%d bridge=%d），返回 %s",
           cur, want, opMode, bridgeType, r ? "true" : "false");
    if (r) {
        TMRLogExtName(client);
    } else {
        /* 隧道被拒就退回系统原本的上联，别把热点弄挂 */
        bool back = tmr_origNETRBStartService(client, extName, opMode, bridgeType, param);
        TMRLOG(@"隧道被拒，回退原上联 %@ → %s", cur, back ? "true" : "false");
    }
    if (p2) xpc_release(p2);

    /* 不管 netrb 收没收，pf 兜底都排上：它是在内核转发路径上改出口，
     * 不依赖 netrb 的任何判断，netrb 拒了也照样能走隧道。 */
    TMRRepointUpstream(client);
    return r;
}

static void TMRInstallNETRBHooks(void) {
    void *h = dlopen("/System/Library/PrivateFrameworks/Netrb.framework/Netrb", RTLD_LAZY);

    void *setState = dlsym(RTLD_DEFAULT, "_NETRBClientSetGlobalServiceState");
    if (!setState && h) setState = dlsym(h, "_NETRBClientSetGlobalServiceState");
    if (setState) {
        TMRHookSymbolRaw(setState, (void *)tmr_setGlobalServiceState,
                         (void **)&tmr_origNETRBSetState, "NETRBClientSetGlobalServiceState");
    } else {
        TMRLOG(@"本进程里没有 SetGlobalServiceState");
    }

    void *startService = dlsym(RTLD_DEFAULT, "_NETRBClientStartService");
    if (!startService && h) startService = dlsym(h, "_NETRBClientStartService");
    if (startService) {
        TMRHookSymbolRaw(startService, (void *)tmr_startService,
                         (void **)&tmr_origNETRBStartService, "NETRBClientStartService");
    } else {
        TMRLOG(@"本进程里没有 StartService");
    }

    void *getExt = dlsym(RTLD_DEFAULT, "_NETRBClientGetExtName");
    if (!getExt && h) getExt = dlsym(h, "_NETRBClientGetExtName");
    tmr_origNETRBGetExtName = (TMRNETRBGetExtName_t)getExt;
    TMRLOG(@"GetExtName %@", getExt ? @"可用（会打印实际生效的上联）" : @"不可用");
}

/* ──────────────  拦掉 misd 的 pf 规则（这是真正的关窍）  ──────────────
 *
 * misd 每次开热点，都会通过 PacketFilter.framework 的事务接口往
 * com.apple.internet-sharing/base_v4 这个 anchor 装一组规则。其中两条
 * 直接把热点客户端钉死在蜂窝上：
 *
 *   nat on pdp_ip0 inet from 172.20.10.0/28 to any -> (pdp_ip0:0)
 *   pass on bridge100 all flags any keep state rtable 2
 *
 * 第二条最致命：它把客户端流量锁进**路由表 2**。VPN 的默认路由写在主表，
 * 所以不管把 extName 改成 utun、还是另加 nat on utun，包都不会进隧道——
 * 这也解释了 1.2~1.8 为什么全部无效。
 *
 * 做法：把这三个事务函数整个拦掉，misd 以为写成功了，内核里其实一条都没装。
 * anchor 空掉之后，客户端流量回落到主路由表；VPN 全代理时主表的默认路由
 * 就是 utun，于是热点流量自然进隧道。
 *
 * 只在「确实有可用隧道」时拦。没有隧道就原样放行，否则热点会完全不通
 * （没有 NAT、也没有 pass 规则）。
 *
 * 思路来源：AnAgTeam/VPNShare（MIT），在 RootHide 上验证过。
 */

typedef int64_t (*TMRPFBegin_t)(int64_t);
typedef int64_t (*TMRPFCommit_t)(int64_t, int64_t, int64_t, int64_t);
typedef int64_t (*TMRPFAddRule_t)(int64_t, int64_t, xpc_object_t);

static TMRPFBegin_t tmr_origPFBegin;
static TMRPFCommit_t tmr_origPFCommit;
static TMRPFAddRule_t tmr_origPFAddRule;
static BOOL tmr_pfHooked;

static BOOL TMRShouldBlockPF(void) {
    if (!TMRShareVPNEnabled()) return NO;

    /* 1.13.0 实测结论：在 iOS 17.0.2 上把整组 pf 事务拦掉，misd 会直接把这次
     * 热点启动放弃——netrb 报 1023 但 bridge100 根本不出现，客户端连不上，
     * 之后连 SetGlobalServiceState(1022) 都会卡死在 XPC 里，设置页闪退。
     * 所以这条路默认关闭，只有显式打开 pfBlockRules 才走（留作实验）。
     * 真正该做的是「改写规则」（nat on utun7，去掉 rtable 2），不是整组丢弃。 */
    if (!TMRBoolPref(CFSTR("pfBlockRules"), NO)) return NO;

    /* 只有「主路由表的默认路由确实落在隧道上」才拦。此时客户端流量回落到
     * 主表就会进隧道，拦了才是净收益；若 VPN 是分应用/分域名模式（默认路由
     * 还是 pdp_ip0），拦了会既没 NAT 也不进隧道，热点直接断——那种情况必须
     * 放行，让蜂窝 NAT 照常工作。 */
    NSString *def = TMRDefaultRouteInterface();
    if (def.length) return TMRIsTunnel(def.UTF8String);

    /* 读不到路由表时保守一点：只在能确认隧道有 IPv4 的情况下才拦 */
    NSString *tun = TMRPickVPNInterface();
    return tun.length > 0;
}

static int64_t tmr_PFUserBeginRules(int64_t a1) {
    if (TMRDebugEnabled()) TMRLOG(@"PFUserBeginRules(%lld)", (long long)a1);
    if (!TMRShouldBlockPF()) {
        return tmr_origPFBegin ? tmr_origPFBegin(a1) : 0;
    }
    TMRLOG(@"拦截 misd 的 pf 事务开始（热点流量将回落到主路由表）");
    return 1;
}

/* 把 netrb 的 IPv4 NAT 规则改写到隧道上。
 *
 * 实测 iOS 17.0.2 传给 PFUserAddRule 的 IPv4 NAT 规则是这样（dump 原文）：
 *   action      = 4
 *   interface   = "pdp_ip0"
 *   nat-rdr-address { address-dyninterface = "pdp_ip0:0", address-lowPort = 32768, … }
 *   from        { address-number = "172.20.10.1/28" }
 * 只把 interface 和 address-dyninterface 换成 utunN，其余整份原样透传：
 * 客户端流量照旧从 bridge100 进来，pf 做完 NAT 之后从隧道出去。
 * 整组丢弃（1.13.0 早先的做法）会把热点启动直接弄挂，别再用。 */
static BOOL TMRIsCellularIface(const char *n) {
    return n && strncmp(n, "pdp_ip", 6) == 0;
}

/* misd 是 root 但带沙盒，getifaddrs/sysctl 都可能被拒——那样在 misd 里就
 * 找不到 utunN。兜底：别的进程（SpringBoard、设置）每几秒把看到的隧道名写进
 * 偏好 lastTunnel，misd 直接读它。 */
static NSString *TMRTunnelForRewrite(void) {
    NSString *tun = TMRPickVPNInterface();
    if (tun.length && TMRIsTunnel(tun.UTF8String)) return tun;
    NSString *cached = TMRStrPref(CFSTR("lastTunnel"), nil);
    if (cached.length && TMRIsTunnel(cached.UTF8String)) return cached;
    return nil;
}

static xpc_object_t TMRRewrittenNATRule(xpc_object_t rule) {
    if (!rule || xpc_get_type(rule) != XPC_TYPE_DICTIONARY) return NULL;

    /* 注意：规则里的数字都是 XPC_TYPE_UINT64，用 xpc_dictionary_get_int64 读
     * 会得到 0（这就是改写一直不触发的原因），必须用 get_uint64。
     * 默认关闭：实测 iOS 17.0.2 + Shadowrocket 时，把 NAT 出口改到 utunN 之后
     * 客户端连 IPv4 都不通、Shadowrocket 连接列表也没有任何动静（转发进 TUN 的
     * 包没被处理），所以这条路暂时只留作实验开关。 */
    if (!TMRBoolPref(CFSTR("rewriteNat"), NO)) return NULL;
    uint64_t action = xpc_dictionary_get_uint64(rule, "action");
    const char *iface = xpc_dictionary_get_string(rule, "interface");
    if (action != 4 || !TMRIsCellularIface(iface)) return NULL;

    /* 走到这里说明确实看到 IPv4 NAT 规则了：把三个判断依据一次性打出来，
     * 免得每次都要靠猜（misd 里读偏好、看接口都可能被沙盒挡住）。 */
    BOOL rw = TMRBoolPref(CFSTR("rewriteNat"), YES);
    BOOL sv = TMRShareVPNEnabled();
    NSString *tun = (rw && sv) ? TMRTunnelForRewrite() : nil;
    TMRLOG(@"NAT 规则判定：rewriteNat=%d shareVPN=%d 隧道=%@ iface=%s",
           rw ? 1 : 0, sv ? 1 : 0, tun ?: @"(无)", iface);
    if (!rw || !sv || !tun.length) return NULL;
    if (strcmp(iface, tun.UTF8String) == 0) return NULL;

    xpc_object_t copy = xpc_copy(rule);          /* 深拷贝，改副本不动原对象 */
    if (!copy) return NULL;
    xpc_dictionary_set_string(copy, "interface", tun.UTF8String);
    xpc_object_t nat = xpc_dictionary_get_value(copy, "nat-rdr-address");
    if (nat && xpc_get_type(nat) == XPC_TYPE_DICTIONARY) {
        NSString *dyn = [tun stringByAppendingString:@":0"];
        xpc_dictionary_set_string(nat, "address-dyninterface", dyn.UTF8String);
    }
    TMRLOG(@"NAT 规则已改写：%@ → %@（客户端流量走隧道出口）", @(iface), tun);
    return copy;                                  /* 调用方负责 xpc_release */
}

static int64_t tmr_PFUserAddRule(int64_t a1, int64_t a2, xpc_object_t rule) {
    /* 抓规则原文：调试开关一开就把 misd 真正传进来的东西原样打印出来，
     * 这是搞清「nat on pdp_ip0 / rtable 2」在 xpc 里长什么样的唯一办法。 */
    if (TMRDebugEnabled()) {
        char *d = rule ? xpc_copy_description(rule) : NULL;
        TMRLOG(@"misd 规则 %lld/%lld：%s", (long long)a1, (long long)a2, d ? d : "(空)");
        if (d) free(d);
    }
    xpc_object_t replaced = TMRRewrittenNATRule(rule);
    if (replaced) {
        int64_t r = tmr_origPFAddRule ? tmr_origPFAddRule(a1, a2, replaced) : 0;
        xpc_release(replaced);
        return r;
    }
    if (!TMRShouldBlockPF()) {
        return tmr_origPFAddRule ? tmr_origPFAddRule(a1, a2, rule) : 0;
    }
    return 1;
}

static int64_t tmr_PFUserCommitRules(int64_t a1, int64_t a2, int64_t a3, int64_t a4) {
    if (TMRDebugEnabled()) TMRLOG(@"PFUserCommitRules(%lld,%lld,%lld,%lld)",
                                  (long long)a1, (long long)a2, (long long)a3, (long long)a4);
    if (!TMRShouldBlockPF()) {
        return tmr_origPFCommit ? tmr_origPFCommit(a1, a2, a3, a4) : 0;
    }
    TMRLOG(@"拦截 misd 的 pf 事务提交：内核里不会出现 nat on pdp_ip0 / rtable 2");
    return 1;
}

static void TMRInstallPacketFilterHooks(void) {
    if (tmr_pfHooked) return;
    void *h = dlopen("/System/Library/PrivateFrameworks/PacketFilter.framework/PacketFilter",
                     RTLD_LAZY);
    void *b = dlsym(RTLD_DEFAULT, "PFUserBeginRules");
    void *c = dlsym(RTLD_DEFAULT, "PFUserCommitRules");
    void *a = dlsym(RTLD_DEFAULT, "PFUserAddRule");
    if (!b && h) b = dlsym(h, "PFUserBeginRules");
    if (!c && h) c = dlsym(h, "PFUserCommitRules");
    if (!a && h) a = dlsym(h, "PFUserAddRule");

    if (!b || !c || !a) {
        TMRLOG(@"本进程里没有 PacketFilter 事务接口（b=%p c=%p a=%p）", b, c, a);
        return;
    }
    tmr_pfHooked = YES;
    TMRHookSymbolRaw(b, (void *)tmr_PFUserBeginRules, (void **)&tmr_origPFBegin,
                     "PFUserBeginRules");
    TMRHookSymbolRaw(c, (void *)tmr_PFUserCommitRules, (void **)&tmr_origPFCommit,
                     "PFUserCommitRules");
    TMRHookSymbolRaw(a, (void *)tmr_PFUserAddRule, (void **)&tmr_origPFAddRule,
                     "PFUserAddRule");
    TMRLOG(@"已挂载 misd 的 pf 事务接口（规则字段都是 XPC_TYPE_UINT64）");
}

/* ──────────────  SpringBoard:  status-bar ("blue bar")  ────────────── */

static int TMRHotspotState(void) {
    static void *h;
    static void *(*create)(CFAllocatorRef, CFStringRef, void *, void *);
    static CFPropertyListRef (*copyValue)(void *, CFStringRef);
    static int cachedState = -1;
    static CFAbsoluteTime cachedAt;

    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (cachedState >= 0 && now - cachedAt < 1.0) return cachedState;

    if (!h) {
        h = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",
                   RTLD_LAZY);
        if (h) {
            create = (void *(*)(CFAllocatorRef, CFStringRef, void *, void *))dlsym(h, "SCDynamicStoreCreate");
            copyValue = (CFPropertyListRef (*)(void *, CFStringRef))dlsym(h, "SCDynamicStoreCopyValue");
        }
    }
    int state = 0;
    if (create && copyValue) {
        void *store = create(NULL, CFSTR("TetherMeReborn"), NULL, NULL);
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
    }
    cachedState = state;
    cachedAt = now;
    return state;
}

static IMP tmr_origSetTethering;

static void tmr_setTethering(id self, SEL _cmd, BOOL on, long long devices) {
    if (!tmr_origSetTethering) return;

    if (!TMRBoolPref(CFSTR("blueBar"), YES)) {
        on = NO;
        devices = 0;
    } else if (!on && TMRHotspotState() == 1023) {
        /* The carrier never told SpringBoard we are tethering, but the
         * hotspot is up: show the indicator anyway. */
        on = YES;
        if (devices < 1) devices = 1;
    }
    ((void (*)(id, SEL, BOOL, long long))tmr_origSetTethering)(self, _cmd, on, devices);
}

static void TMRInstallSpringBoardHooks(void) {
    Class cls = objc_getClass("SBTelephonyManager");
    if (!cls) { TMRLOG(@"找不到 SBTelephonyManager"); return; }
    SEL sel = NSSelectorFromString(@"_setIsNetworkTethering:withNumberOfDevices:");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) { TMRLOG(@"找不到共享状态设置方法"); return; }
    tmr_origSetTethering = method_setImplementation(m, (IMP)tmr_setTethering);
    TMRLOG(@"已挂载 SBTelephonyManager 共享状态设置方法");
}

/* ─────────────────────────  entry point  ───────────────────────── */

static NSString *TMRProcessName(void) {
    return [[NSProcessInfo processInfo] processName];
}

static BOOL tmr_ctHooked, tmr_netrbHooked, tmr_springboardHooked;

/* 挂钩一律排到自己的串行队列上做。
 *
 * 原因（这正是 1.12 之前一注入就黑屏/进安全模式的主因）：dyld 的
 * add-image 回调是在 dyld 锁里跑的，在里面 dlopen / dlsym / MSHookFunction
 * 会重入 dyld，轻则死锁、重则直接把宿主进程干掉。回调里只翻标志位，
 * 真正的挂钩等回调返回后在队列上执行。 */
static dispatch_queue_t TMRHookQueue(void) {
    static dispatch_queue_t q;
    if (!q) q = dispatch_queue_create("com.tmr.tethermereborn.hook", DISPATCH_QUEUE_SERIAL);
    return q;
}

/* CoreTelephony 和 Netrb 常常比我们晚加载（或者第一次用到才加载），
 * 所以 image 一出现就去挂；这里只做扫描和标志位。 */
static void TMRImageAdded(const struct mach_header *mh, intptr_t slide) {
    (void)mh; (void)slide;
    BOOL wantCT = NO, wantNetrb = NO, wantPF = NO;

    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (!tmr_ctHooked && strstr(name, "CoreTelephony")) {
            tmr_ctHooked = YES;
            wantCT = YES;
        } else if (!tmr_netrbHooked && strstr(name, "Netrb")) {
            tmr_netrbHooked = YES;
            wantNetrb = YES;
        } else if (!tmr_pfHooked && strstr(name, "PacketFilter")) {
            wantPF = YES;
        }
    }
    if (wantPF && ![TMRProcessName() isEqualToString:@"misd"]) wantPF = NO;
    if (!wantCT && !wantNetrb && !wantPF) return;

    dispatch_async(TMRHookQueue(), ^{
        @autoreleasepool {
            if (wantCT) TMRInstallCarrierHooks();
            if (wantNetrb) TMRInstallNETRBHooks();
            if (wantPF) TMRInstallPacketFilterHooks();
        }
    });
}

/* SBTelephonyManager 来自 SpringBoard.framework，能不能拿到取决于它当时
 * 加载到哪一步；取不到就隔 0.5 秒再试，最多 10 秒，之后放弃（蓝色状态条
 * 不可用，其余功能不受影响）。 */
static void TMRTryInstallSpringBoardHooks(int attempt) {
    if (tmr_springboardHooked) return;
    if (objc_getClass("SBTelephonyManager")) {
        tmr_springboardHooked = YES;
        TMRInstallSpringBoardHooks();
        return;
    }
    if (attempt >= 20) {
        TMRLOG(@"SpringBoard 里始终没有 SBTelephonyManager，跳过蓝色状态条");
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   TMRHookQueue(), ^{ TMRTryInstallSpringBoardHooks(attempt + 1); });
}

/* 只活在该活的进程里。
 *
 * roothide 的注入器实际行为比 plist 字面更宽松（实测 ReportCrash、chronod
 * 这类没列进去的进程也会被注入），而本插件会在被注入的进程里 dlopen、
 * 挂 CoreTelephony/Netrb，落在无关进程里纯属风险。这里在 constructor 里
 * 先按进程名/包名过一遍白名单：不是目标进程就立刻返回，一行日志都不打。 */
static BOOL TMRProcessIsTarget(NSString *proc) {
    static NSArray *allowed;
    if (!allowed) {
        allowed = [@[ @"SpringBoard",
                      @"CommCenter", @"CommCenterClassic",
                      @"misd", @"BTServer", @"UserEventAgent",
                      @"wifid", @"sharingd",
                      @"Preferences", @"MobileSlideShow" ] retain];
    }
    if (proc && [allowed containsObject:proc]) return YES;
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
    return [bid isEqualToString:@"com.apple.Preferences"];
}

__attribute__((constructor)) static void TMRInit(void) {
    @autoreleasepool {
        NSString *proc = TMRProcessName();
        if (!TMRProcessIsTarget(proc)) return;

        TMRLOG(@"已注入 %@（uid=%d, pid=%d），shareVPN=%d", proc, (int)geteuid(), (int)getpid(),
               TMRShareVPNEnabled() ? 1 : 0);

        /* constructor 里只做三件不碰 dyld 锁、不碰别的进程的事：
         * 打标记日志、注册 image 回调、按进程号排一次延迟挂钩。 */
        _dyld_register_func_for_add_image(TMRImageAdded);

        TMRImageAdded(NULL, 0);

        if ([proc isEqualToString:@"SpringBoard"]) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                           TMRHookQueue(), ^{ TMRTryInstallSpringBoardHooks(0); });
        }

        if ([proc isEqualToString:@"misd"]) {
            /* PacketFilter 可能比我们还晚加载，先立刻试一次，再等 1.5 秒补一次 */
            dispatch_async(TMRHookQueue(), ^{ @autoreleasepool { TMRInstallPacketFilterHooks(); } });
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                           TMRHookQueue(), ^{
                @autoreleasepool { TMRInstallPacketFilterHooks(); }
            });
        }

        /* 2 秒后（主程序已经跑起来）再把日志、偏好那两路打开，并存一次当前隧道名 */
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                       TMRHookQueue(), ^{
            @autoreleasepool {
                TMREnableFileLogging();
                TMRCacheTunnelPref();
            }
        });
    }
}


