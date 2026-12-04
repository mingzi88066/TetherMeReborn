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
/* 这个 SDK 没带 xpc 头文件，用到的不多，按 ABI 直接声明。 */
typedef void *xpc_object_t;
extern xpc_object_t xpc_dictionary_create(const void *keys, const void *values, size_t count);
extern xpc_object_t xpc_dictionary_create_copy(xpc_object_t dict);
extern void xpc_dictionary_set_string(xpc_object_t dict, const char *key, const char *value);
extern char *xpc_copy_description(xpc_object_t object);
extern void xpc_release(xpc_object_t object);
extern void xpc_retain(xpc_object_t object);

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

extern int sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                  void *newp, size_t newlen);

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
        paths = @[
            @"/var/mobile/Library/Logs/TetherMeReborn.log",
            @"/var/mobile/Media/TetherMeReborn.log",
            @"/var/tmp/TetherMeReborn.log",
            @"/tmp/TetherMeReborn.log",
        ];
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
        tag = [NSString stringWithFormat:@"%@(%d)", [[NSProcessInfo processInfo] processName],
                                          (int)getpid()];
    }
    return tag;
}

static NSMutableArray *gTMRRing;
static CFAbsoluteTime gTMRLastMirror;

static void TMRMirrorLog(NSString *line) {
    if (!gTMRRing) gTMRRing = [NSMutableArray array];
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

#define TMRLOG(fmt, ...) do { \
    NSString *__tmr_line = [NSString stringWithFormat:@"%@ %@ " fmt, TMR_TAG, TMRProcTag(), ##__VA_ARGS__]; \
    NSLog(@"%@", __tmr_line); \
    TMRWriteLogFile(__tmr_line); \
    TMRMirrorLog(__tmr_line); \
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
        TMRLOG(@"%@ 不存在（可能已改名或未加载）", [NSString stringWithUTF8String:name]);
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

/* 给外部接口造一份 interfaceParam。
 *
 * 系统自己拉起热点时会给一份完整字典（含 startAddress/endAddress 这个
 * 172.20.10.x 的 DHCP 池），这时只在副本上换接口相关字段，DHCP 池原样保留——
 * 这正是原版那六个键（interfaceName/interfaceAddress/interfaceMask/
 * networkMask/startAddress/endAddress）的用法：改上联，不动地址池。
 * 没有原始字典时只填接口名和掩码，让 netrb 自己取默认池。 */
static xpc_object_t TMRMakeInterfaceParam(NSString *ifname, xpc_object_t base) {
    in_addr_t a = 0, m = 0, p = 0;
    if (!TMRInterfaceIPv4(ifname.UTF8String, &a, &m, &p)) return NULL;
    char mb[INET_ADDRSTRLEN] = "";
    struct in_addr im = { m };
    inet_ntop(AF_INET, &im, mb, sizeof(mb));

    xpc_object_t d = base ? xpc_dictionary_create_copy(base)
                          : xpc_dictionary_create(NULL, NULL, 0);
    if (!d) return NULL;
    xpc_dictionary_set_string(d, TMRNetrbKey("netrbClientInterfaceName", "InterfaceName"),
                              ifname.UTF8String);
    xpc_dictionary_set_string(d, TMRNetrbKey("netrbClientInterfaceNetworkMask", "NetworkMask"),
                              mb);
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

/* 把已经在跑的热点重新指到隧道上。SetGlobalServiceState 只负责开关，
 * 上联只能在 StartService 里给 —— 这就是 TetherMe 当年真正做的事。 */
static void TMRRepointUpstream(void *client) {
    if (!tmr_origNETRBStartService) {
        TMRLOG(@"本进程没有 StartService，无法指定上联");
        return;
    }
    NSString *want = TMRResolveSource();
    if (!want.length || !TMRIsTunnel(want.UTF8String)) return;

    char name[16] = {0};
    strlcpy(name, want.UTF8String, sizeof(name));

    xpc_object_t param = TMRMakeInterfaceParam(want, NULL);
    TMRDumpXPC(param, @"StartService 参数");
    bool ok = tmr_origNETRBStartService(client, name, 201 /* 共享 */, 300 /* 默认桥 */, param);
    TMRLOG(@"StartService(%s, 201, 300) → %s", name, ok ? "true" : "false");
    if (!ok) {
        bool ok2 = tmr_origNETRBStartService(client, name, 201, 300, NULL);
        TMRLOG(@"StartService 不带参数重试 → %s", ok2 ? "true" : "false");
    }
    if (param) xpc_release(param);
    TMRLogExtName(client);
}

static bool tmr_setGlobalServiceState(void *client, int state) {
    TMRLOG(@"SetGlobalServiceState：state=%d", state);
    bool r = tmr_origNETRBSetState ? tmr_origNETRBSetState(client, state) : false;
    TMRLOG(@"SetGlobalServiceState 返回 %s", r ? "true" : "false");
    if (state == 1023 && TMRShareVPNEnabled()) TMRRepointUpstream(client);
    return r;
}

/* 系统自己调 StartService 时（有些机型是 sharingd/misd 拉起），直接把
 * extName 和参数换成隧道，不必等我们事后重指。 */
static bool tmr_startService(void *client, char *extName, int opMode, int bridgeType,
                             xpc_object_t param) {
    TMRLOG(@"StartService：extName=%s opMode=%d bridge=%d", extName ?: "(null)", opMode, bridgeType);
    TMRDumpXPC(param, @"  原始参数");

    if (!tmr_origNETRBStartService) return false;
    if (!extName || !TMRShareVPNEnabled()) {
        return tmr_origNETRBStartService(client, extName, opMode, bridgeType, param);
    }

    NSString *cur = @(extName);
    NSString *want = TMRResolveSource();
    if (!want.length || !TMRIsTunnel(want.UTF8String) || [cur isEqualToString:want]) {
        return tmr_origNETRBStartService(client, extName, opMode, bridgeType, param);
    }

    char name[16] = {0};
    strlcpy(name, want.UTF8String, sizeof(name));
    xpc_object_t p2 = TMRMakeInterfaceParam(want, param);
    bool r = tmr_origNETRBStartService(client, name, opMode, bridgeType, p2 ?: param);
    TMRLOG(@"StartService 改写：%@ → %@，返回 %s", cur, want, r ? "true" : "false");
    if (p2) xpc_release(p2);
    TMRLogExtName(client);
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

/* CoreTelephony and Netrb are often loaded after us (or lazily on first
 * use), so hook them as soon as their image shows up. */
static void TMRImageAdded(const struct mach_header *mh, intptr_t slide) {
    (void)mh; (void)slide;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (!tmr_ctHooked && strstr(name, "CoreTelephony")) {
            tmr_ctHooked = YES;
            TMRInstallCarrierHooks();
        } else if (!tmr_netrbHooked && strstr(name, "Netrb")) {
            tmr_netrbHooked = YES;
            TMRInstallNETRBHooks();
        }
    }
}

__attribute__((constructor)) static void TMRInit(void) {
    @autoreleasepool {
        NSString *proc = TMRProcessName();
        TMRLOG(@"已注入 %@（uid=%d, pid=%d），shareVPN=%d", proc, (int)geteuid(), (int)getpid(),
               TMRShareVPNEnabled() ? 1 : 0);

        _dyld_register_func_for_add_image(TMRImageAdded);

        TMRImageAdded(NULL, 0);

        if ([proc isEqualToString:@"SpringBoard"] && !tmr_springboardHooked) {
            tmr_springboardHooked = YES;
            TMRInstallSpringBoardHooks();
        }
    }
}
