/*
 * toggletether — 在命令行开关「个人热点」。
 *
 *   toggletether            切换
 *   toggletether on|off     直接开 / 关
 *   toggletether restart    关闭后重新开启（改上联后用它生效）
 *   toggletether status     打印状态（1023 = 已开，1022 = 已关）
 *   toggletether source ... 查看 / 设置共享上联（vpn、utun3、default）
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
            fprintf(stderr, "用法: toggletether [on|off|status|toggle|restart|source <ifname|vpn|default>]\n");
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
