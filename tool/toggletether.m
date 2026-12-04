/*
 * toggletether — switch Personal Hotspot on/off from a shell.
 *
 *   toggletether            toggle
 *   toggletether on|off     set
 *   toggletether status     print state (1023 = on, 1022 = off)
 *
 * Same two private calls TetherMe's original /usr/bin/toggleTether used:
 *   NETRBClientSetGlobalServiceState(client, 1023/1022)
 *   WiFiManagerClientSetMISDiscoveryState(manager, on)
 */

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#import <stdio.h>
#import <string.h>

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

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *framework = "/System/Library/PrivateFrameworks/Netrb.framework/Netrb";
        void *netrb = dlopen(framework, RTLD_LAZY);
        if (!netrb) netrb = dlopen("/System/Library/PrivateFrameworks/Netrb.framework/Netrb", RTLD_LAZY);

        NETRBClientCreate_t create = (NETRBClientCreate_t)find("_NETRBClientCreate", framework);
        NETRBSetState_t setState = (NETRBSetState_t)find("_NETRBClientSetGlobalServiceState", framework);
        NETRBGetState_t getState = (NETRBGetState_t)find("_NETRBClientGetGlobalServiceState", framework);
        NETRBDestroy_t destroy = (NETRBDestroy_t)find("_NETRBClientDestroy", framework);

        if (!create || !setState) {
            fprintf(stderr, "toggletether: Netrb framework unavailable\n");
            return 2;
        }

        void *client = create(kCFAllocatorDefault, CFSTR("toggleTether"), NULL, NULL);
        if (!client) {
            fprintf(stderr, "toggletether: could not create Netrb client\n");
            return 2;
        }

        int current = 0;
        if (getState) getState(client, &current);

        BOOL want;
        if (argc < 2 || strcmp(argv[1], "toggle") == 0) {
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
            fprintf(stderr, "usage: toggletether [on|off|status|toggle]\n");
            if (destroy) destroy(client);
            return 64;
        }

        int rc = setState(client, want ? MIS_ON : MIS_OFF, NULL);
        if (rc != 0) fprintf(stderr, "toggletether: SetGlobalServiceState -> %d\n", rc);

        /* Keep Wi-Fi discovery in sync, exactly like the original binary. */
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
