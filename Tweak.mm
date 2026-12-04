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

/* 日志同时写系统日志和 /var/mobile/Library/Logs/TetherMeReborn.log，
 * 后者可以让 toggletether diag 一次性导出，省得用户去翻 Console。 */
#define TMR_LOG_PATH @"/var/mobile/Library/Logs/TetherMeReborn.log"

static void TMRWriteLogFile(NSString *msg) {
    static int fd = -1;
    static BOOL ready = NO;
    if (!ready) {
        ready = YES;
        [[NSFileManager defaultManager] createDirectoryAtPath:@"/var/mobile/Library/Logs"
                                  withIntermediateDirectories:YES attributes:nil error:NULL];
        struct stat st;
        if (stat([TMR_LOG_PATH UTF8String], &st) == 0 && st.st_size > 512 * 1024) {
            unlink([TMR_LOG_PATH UTF8String]);
        }
        fd = open([TMR_LOG_PATH UTF8String], O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (fd < 0) return;
    NSString *line = [msg stringByAppendingString:@"\n"];
    const char *c = [line UTF8String];
    if (c) write(fd, c, strlen(c));
}

#define TMRLOG(fmt, ...) do { \
    NSString *__tmr_line = [NSString stringWithFormat:@"%@ " fmt, TMR_TAG, ##__VA_ARGS__]; \
    NSLog(@"%@", __tmr_line); \
    TMRWriteLogFile(__tmr_line); \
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

typedef int (*TMRNETRBSetGlobalState_t)(void *client, int state, CFDictionaryRef dict);
static TMRNETRBSetGlobalState_t tmr_origNETRBSetState;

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
        /* 隧道接口没有正常掩码，netrb 需要 /32 才能把 NAT 源地址钉在本端 */
        *mask = (m == 0 || TMRIsTunnel(name)) ? htonl(0xFFFFFFFF) : m;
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

    NSString *sel = TMRStrPref(CFSTR("sourceInterface"), @"pdp_ip0");
    if ([sel isEqualToString:@"vpn"]) {
        NSString *picked = TMRPickVPNInterface();
        if (!picked) {
            TMRLOG(@"没有找到可用的 VPN 接口（utun*/ppp*），热点继续走原上联");
        } else {
            TMRLOG(@"自动检测到 VPN 接口 %@", picked);
        }
        return picked;
    }
    return sel.length ? sel : nil;
}

static void TMRDumpDict(CFDictionaryRef d) {
    if (!d || CFGetTypeID(d) != CFDictionaryGetTypeID()) return;
    if (!TMRBoolPref(CFSTR("debugLog"), NO)) return;
    CFIndex n = CFDictionaryGetCount(d);
    if (n <= 0) { TMRLOG(@"  （字典为空）"); return; }
    const void **keys = (const void **)calloc((size_t)n, sizeof(void *));
    const void **vals = (const void **)calloc((size_t)n, sizeof(void *));
    if (!keys || !vals) { free(keys); free(vals); return; }
    CFDictionaryGetKeysAndValues(d, keys, vals);
    for (CFIndex i = 0; i < n; i++) {
        NSString *k = [NSString stringWithFormat:@"%@", (__bridge id)keys[i]];
        NSString *v = [NSString stringWithFormat:@"%@", (__bridge id)vals[i]];
        TMRLOG(@"  %@ = %@", k, v);
    }
    free(keys);
    free(vals);
}

static CFMutableDictionaryRef TMRRewriteUpstream(CFDictionaryRef dict) {
    CFStringRef ifName = (CFStringRef)CFDictionaryGetValue(dict, CFSTR("interfaceName"));
    if (ifName && CFGetTypeID(ifName) != CFStringGetTypeID()) ifName = NULL;

    NSString *want = TMRResolveSource();
    if (!want.length) return NULL;
    if (ifName && [want isEqualToString:(__bridge NSString *)ifName]) return NULL;

    if (!ifName) TMRLOG(@"netrb 字典里没有 interfaceName，由插件补上 %@", want);

    in_addr_t addr = 0, mask = 0, peer = 0;
    if (!TMRInterfaceIPv4(want.UTF8String, &addr, &mask, &peer)) {
        TMRLOG(@"共享上联 %@ 没有 IPv4 地址，保持 %@", want, (__bridge NSString *)ifName);
        return NULL;
    }

    CFMutableDictionaryRef m = CFDictionaryCreateMutableCopy(NULL, 0, dict);
    if (!m) return NULL;

    CFDictionarySetValue(m, CFSTR("interfaceName"), (__bridge CFStringRef)want);

    NSString *addrStr = [NSString stringWithUTF8String:inet_ntoa(*(struct in_addr *)&addr)];
    NSString *maskStr = [NSString stringWithUTF8String:inet_ntoa(*(struct in_addr *)&mask)];
    if (addrStr) CFDictionarySetValue(m, CFSTR("interfaceAddress"), (__bridge CFStringRef)addrStr);
    if (maskStr) {
        CFDictionarySetValue(m, CFSTR("interfaceMask"), (__bridge CFStringRef)maskStr);
        CFDictionarySetValue(m, CFSTR("networkMask"), (__bridge CFStringRef)maskStr);
    }
    if (TMRIsTunnel(want.UTF8String)) {
        TMRLOG(@"共享上联改写：%@ → %@ (%@/%@)，客户端流量将经 VPN 出网",
               (__bridge NSString *)ifName, want, addrStr, maskStr);
    } else {
        TMRLOG(@"共享上联改写：%@ → %@ (%@/%@)",
               (__bridge NSString *)ifName, want, addrStr, maskStr);
    }
    return m;
}

static int tmr_setGlobalServiceState(void *client, int state, CFDictionaryRef dict) {
    TMRLOG(@"SetGlobalServiceState: state=%d 进程=%@ dict=%p", state,
           [[NSProcessInfo processInfo] processName], dict);
    TMRDumpDict(dict);

    CFMutableDictionaryRef rewritten = NULL;
    if (dict && CFGetTypeID(dict) == CFDictionaryGetTypeID() &&
        TMRBoolPref(CFSTR("overrideSource"), NO) &&
        state == 1023) {
        rewritten = TMRRewriteUpstream(dict);
    }
    int r = tmr_origNETRBSetState ? tmr_origNETRBSetState(client, state, rewritten ?: dict) : -1;
    if (rewritten) {
        TMRLOG(@"netrb 接受改写后的字典，返回 %d（0 = 成功）", r);
        CFRelease(rewritten);
    }
    return r;
}

static void TMRInstallNETRBHooks(void) {
    void *h = dlopen("/System/Library/PrivateFrameworks/Netrb.framework/Netrb", RTLD_LAZY);
    const char *names[] = {
        "_NETRBClientSetGlobalServiceState",
        "netrb_client_set_global_service_state",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        void *sym = dlsym(RTLD_DEFAULT, names[i]);
        if (!sym && h) sym = dlsym(h, names[i]);
        if (!sym) continue;
        if (TMRHookSymbolRaw(sym, (void *)tmr_setGlobalServiceState,
                             (void **)&tmr_origNETRBSetState, names[i])) {
            return;
        }
    }
    TMRLOG(@"本进程里找不到 Netrb 的设置状态函数");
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
        TMRLOG(@"已注入 %@", proc);

        _dyld_register_func_for_add_image(TMRImageAdded);

        TMRImageAdded(NULL, 0);

        if ([proc isEqualToString:@"SpringBoard"] && !tmr_springboardHooked) {
            tmr_springboardHooked = YES;
            TMRInstallSpringBoardHooks();
        }
    }
}
