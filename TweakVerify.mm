#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <os/log.h>
#import <string.h>
#import <stdlib.h>
#import <stdio.h>
#import <stdarg.h>
#import <unistd.h>

/*
 * TetherMe Reborn — 阶段 1 最小验证版
 *
 * 只做三件事：
 * 1. 在目标进程加载时打一条 marker 日志（apelin_package_confirm_loaded 可见）；
 * 2. dlsym 找 CoreTelephony 私有常量，验证当前进程能否拿到运营商权益；
 * 3. 注册 CTTelephonyCenter 数据连接状态通知（原版 tmCTClientDataDelegate 的
 *    等价最小实现），把收到的内容打到日志。
 * 不 hook 任何函数，不修改任何行为，卸载即恢复原状。
 */

#define TMR_LOG(fmt, ...) os_log(os_log_create("com.tmr.verify", "verify"), "[TMR-VERIFY] " fmt, ##__VA_ARGS__)

/* CoreTelephony 私有常量，运行时解析 */
static NSString *tmr_ct_string_constant(const char *name) {
    void *h = dlopen("/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony", RTLD_LAZY);
    if (!h) { TMR_LOG("CoreTelephony dlopen failed: %{public}s", dlerror()); return nil; }
    void *p = dlsym(h, name);
    if (!p) { TMR_LOG("dlsym %{public}s failed", name); return nil; }
    return (__bridge NSString *)(*(CFStringRef *)p);
}

static void tmr_trace(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void tmr_data_cb(CFNotificationCenterRef center, void *observer, CFNotificationName name, const void *object, CFDictionaryRef userInfo) {
    tmr_trace("data callback fired");
    if (userInfo) {
        NSDictionary *d = (__bridge NSDictionary *)userInfo;
        for (NSString *k in d) {
            id v = d[k];
            tmr_trace("  %s = %s", [k UTF8String], [[v description] UTF8String]);
        }
    }
}

static void tmr_trace(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void tmr_trace(const char *fmt, ...) {
    char buf[1024];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    TMR_LOG("%s", buf);
    /* 同时写文件：os_log 可能被过滤，文件一定能看到 */
    FILE *f = fopen("/var/mobile/Documents/tmr_verify.log", "a");
    if (f) { fprintf(f, "%s\n", buf); fclose(f); }
}

__attribute__((constructor))
static void tmr_verify_init(void) {
    /* 1. marker：确认加载 */
    tmr_trace("loaded into %s (pid %d)", getprogname(), getpid());

    /* 2. 验证 CoreTelephony 常量可解析 */
    NSString *tethering = tmr_ct_string_constant("kCTCarrierEntitlementKeyTethering");
    NSString *internet  = tmr_ct_string_constant("kCTDataConnectionServiceTypeInternet");
    tmr_trace("kCTCarrierEntitlementKeyTethering = %s, kCTDataConnectionServiceTypeInternet = %s",
              tethering ? [tethering UTF8String] : "(nil)", internet ? [internet UTF8String] : "(nil)");

    /* 3. 注册数据状态通知 */
    void *ct = dlopen("/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony", RTLD_LAZY);
    if (!ct) { tmr_trace("CoreTelephony dlopen failed"); return; }
    void *sym = dlsym(ct, "CTTelephonyCenterGetDefaultCenter");
    if (!sym) { tmr_trace("CTTelephonyCenterGetDefaultCenter not found"); return; }
    void *(*getCenter)(void) = (void *(*)(void))sym;
    CFNotificationCenterRef nc = (CFNotificationCenterRef)getCenter();
    if (nc) {
        CFNotificationCenterAddObserver(nc, NULL, tmr_data_cb,
                                        CFSTR("com.apple.coretelephony.dataconnection.statuschanged"),
                                        NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
        tmr_trace("observer registered for dataconnection statuschanged");
    }
}
