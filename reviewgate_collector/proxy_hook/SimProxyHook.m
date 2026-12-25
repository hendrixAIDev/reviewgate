#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

/* =========================================================================
 * Part 1: Per-Process Pre-ATT NSURLSession Proxy Hook (Guideline 5.1.1)
 * ========================================================================= */

static NSString *rg_proxy_host(void) {
    const char *env = getenv("REVIEWGATE_PROXY_HOST");
    if (env && env[0] != '\0') {
        return [NSString stringWithUTF8String:env];
    }
    return @"127.0.0.1";
}

static NSInteger rg_proxy_port(void) {
    const char *env = getenv("REVIEWGATE_PROXY_PORT");
    if (env && env[0] != '\0') {
        NSInteger p = atoi(env);
        if (p > 0 && p < 65536) return p;
    }
    return 18888;
}

static NSDictionary *rg_proxy_dict(void) {
    NSString *host = rg_proxy_host();
    NSNumber *port = @(rg_proxy_port());
    return @{
        @"HTTPEnable": @1,
        @"HTTPProxy": host,
        @"HTTPPort": port,
        @"HTTPSEnable": @1,
        @"HTTPSProxy": host,
        @"HTTPSPort": port,
        @"ProxyAutoConfigEnable": @0,
        @"ProxyAutoDiscoveryEnable": @0
    };
}

static void rg_apply_proxy(NSURLSessionConfiguration *config) {
    if (!config) return;
    NSMutableDictionary *merged = [NSMutableDictionary dictionary];
    if (config.connectionProxyDictionary) {
        [merged addEntriesFromDictionary:config.connectionProxyDictionary];
    }
    [merged addEntriesFromDictionary:rg_proxy_dict()];
    config.connectionProxyDictionary = merged;
}

@implementation NSURLSessionConfiguration (ReviewGateProxy)

+ (NSURLSessionConfiguration *)rg_defaultSessionConfiguration {
    NSURLSessionConfiguration *cfg = [self rg_defaultSessionConfiguration];
    rg_apply_proxy(cfg);
    return cfg;
}

+ (NSURLSessionConfiguration *)rg_ephemeralSessionConfiguration {
    NSURLSessionConfiguration *cfg = [self rg_ephemeralSessionConfiguration];
    rg_apply_proxy(cfg);
    return cfg;
}

+ (NSURLSessionConfiguration *)rg_backgroundSessionConfigurationWithIdentifier:(NSString *)identifier {
    NSURLSessionConfiguration *cfg = [self rg_backgroundSessionConfigurationWithIdentifier:identifier];
    rg_apply_proxy(cfg);
    return cfg;
}

@end

static NSURLSession *gSharedProxiedSession = nil;

@implementation NSURLSession (ReviewGateProxy)

+ (NSURLSession *)rg_sharedSession {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration defaultSessionConfiguration];
        rg_apply_proxy(cfg);
        gSharedProxiedSession = [NSURLSession sessionWithConfiguration:cfg];
    });
    return gSharedProxiedSession;
}

+ (NSURLSession *)rg_sessionWithConfiguration:(NSURLSessionConfiguration *)configuration {
    rg_apply_proxy(configuration);
    return [self rg_sessionWithConfiguration:configuration];
}

+ (NSURLSession *)rg_sessionWithConfiguration:(NSURLSessionConfiguration *)configuration
                                     delegate:(id<NSURLSessionDelegate>)delegate
                                delegateQueue:(NSOperationQueue *)queue {
    rg_apply_proxy(configuration);
    return [self rg_sessionWithConfiguration:configuration delegate:delegate delegateQueue:queue];
}

@end

static void swizzle_class_method(Class cls, SEL origSel, SEL newSel) {
    Method origMethod = class_getClassMethod(cls, origSel);
    Method newMethod = class_getClassMethod(cls, newSel);
    if (origMethod && newMethod) {
        method_exchangeImplementations(origMethod, newMethod);
    }
}

/* =========================================================================
 * Part 2: Safe Read-Only Headless UI Explorer (Gate 3)
 * Activated ONLY when REVIEWGATE_EXPLORE_MODE=1.
 * Strictly restricted to verifiable read-only tab/segment switching
 * (UITabBarController / UISegmentedControl). NEVER triggers destructive,
 * purchase, login, delete, submit, or unknown action controls.
 * ========================================================================= */

static BOOL rg_is_unsafe_label(NSString *rawLabel) {
    if (!rawLabel || rawLabel.length == 0) return NO;
    NSString *lower = [rawLabel lowercaseString];
    NSArray<NSString *> *denylist = @[
        @"delete", @"remove", @"logout", @"log out", @"sign out", @"sign in", @"login",
        @"buy", @"purchase", @"subscribe", @"pay", @"checkout", @"order", @"upgrade",
        @"submit", @"send", @"post", @"confirm", @"reset", @"erase", @"clear",
        @"cancel", @"account", @"add", @"create", @"save"
    ];
    for (NSString *bad in denylist) {
        if ([lower containsString:bad]) return YES;
    }
    return NO;
}

static UIWindow *rg_key_window(void) {
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *w in ws.windows) {
                if (w.isKeyWindow && !w.isHidden) return w;
            }
            if (ws.windows.count > 0) return ws.windows.firstObject;
        }
    }
    return nil;
}

static UITabBarController *rg_find_tab_bar_controller(UIViewController *vc) {
    if (!vc) return nil;
    if ([vc isKindOfClass:[UITabBarController class]]) {
        return (UITabBarController *)vc;
    }
    if (vc.presentedViewController) {
        UITabBarController *found = rg_find_tab_bar_controller(vc.presentedViewController);
        if (found) return found;
    }
    for (UIViewController *child in vc.childViewControllers) {
        UITabBarController *found = rg_find_tab_bar_controller(child);
        if (found) return found;
    }
    return nil;
}

static NSString *rg_tab_label(UITabBarController *tbc, NSUInteger idx) {
    if (idx >= tbc.viewControllers.count) return @"";
    UIViewController *vc = tbc.viewControllers[idx];
    return vc.tabBarItem.title ?: vc.tabBarItem.accessibilityLabel ?: vc.title ?: [NSString stringWithFormat:@"tab_%lu", (unsigned long)idx];
}

static void rg_run_safe_explore_step(NSInteger step) {
    @try {
        UIWindow *win = rg_key_window();
        if (!win || !win.rootViewController) {
            NSLog(@"[ReviewGateNav] step=%ld skipped: no_key_window", (long)step);
            return;
        }

        // 1) Primary safe navigation: UITabBarController tab switching (skipping any denylisted tab label)
        UITabBarController *tbc = rg_find_tab_bar_controller(win.rootViewController);
        if (tbc && tbc.viewControllers.count >= 2) {
            NSUInteger count = tbc.viewControllers.count;
            NSMutableArray<NSNumber *> *safeIndices = [NSMutableArray array];
            // Prefer last tab first (often Settings/Info), then index 1, then index 2..count-2
            if (count >= 2) [safeIndices addObject:@(count - 1)];
            for (NSUInteger i = 1; i + 1 < count; i++) {
                [safeIndices addObject:@(i)];
            }

            NSMutableArray<NSNumber *> *filtered = [NSMutableArray array];
            for (NSNumber *num in safeIndices) {
                NSUInteger idx = [num unsignedIntegerValue];
                NSString *lbl = rg_tab_label(tbc, idx);
                if (rg_is_unsafe_label(lbl)) {
                    NSLog(@"[ReviewGateNav] skipped_unsafe_tab index=%lu label=%@", (unsigned long)idx, lbl);
                    continue;
                }
                [filtered addObject:num];
            }

            NSUInteger pickPos = (NSUInteger)(step - 1);
            if (pickPos < filtered.count) {
                NSUInteger targetIdx = [filtered[pickPos] unsignedIntegerValue];
                NSString *lbl = rg_tab_label(tbc, targetIdx);
                tbc.selectedIndex = targetIdx;
                NSLog(@"[ReviewGateNav] step=%ld switched=UITabBarController index=%lu label=%@", (long)step, (unsigned long)targetIdx, lbl);
                return;
            }
            NSLog(@"[ReviewGateNav] step=%ld skipped: no_more_safe_tabs", (long)step);
            return;
        }

        // Strictly UITabBarController tabs only in default safe mode (never trigger UISegmentedControl or arbitrary buttons)
        NSLog(@"[ReviewGateNav] step=%ld skipped: no_safe_tab_bar_controller", (long)step);
    } @catch (NSException *ex) {
        NSLog(@"[ReviewGateNav] step=%ld exception: %@", (long)step, ex.reason);
    }
}

static void rg_schedule_shallow_explorer(void) {
    NSLog(@"[ReviewGateNav] Safe read-only headless explorer armed (UITabBarController tabs only; steps at 3.5s, 8.5s, 13.5s)");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        rg_run_safe_explore_step(1);
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        rg_run_safe_explore_step(2);
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(13.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        rg_run_safe_explore_step(3);
    });
}

__attribute__((constructor))
static void rg_proxy_hook_init(void) {
    const char *proxy_enabled = getenv("REVIEWGATE_PROXY_ENABLED");
    if (!proxy_enabled || strcmp(proxy_enabled, "0") != 0) {
        @autoreleasepool {
            Class cfgCls = [NSURLSessionConfiguration class];
            swizzle_class_method(cfgCls, @selector(defaultSessionConfiguration), @selector(rg_defaultSessionConfiguration));
            swizzle_class_method(cfgCls, @selector(ephemeralSessionConfiguration), @selector(rg_ephemeralSessionConfiguration));
            swizzle_class_method(cfgCls, @selector(backgroundSessionConfigurationWithIdentifier:), @selector(rg_backgroundSessionConfigurationWithIdentifier:));

            Class sessCls = [NSURLSession class];
            swizzle_class_method(sessCls, @selector(sharedSession), @selector(rg_sharedSession));
            swizzle_class_method(sessCls, @selector(sessionWithConfiguration:), @selector(rg_sessionWithConfiguration:));
            swizzle_class_method(sessCls, @selector(sessionWithConfiguration:delegate:delegateQueue:), @selector(rg_sessionWithConfiguration:delegate:delegateQueue:));

            const char *run_id = getenv("REVIEWGATE_RUN_ID");
            int pid = [[NSProcessInfo processInfo] processIdentifier];
            if (run_id && run_id[0] != '\0') {
                NSLog(@"[ReviewGateHook] Active -> %@:%ld run=%s pid=%d", rg_proxy_host(), (long)rg_proxy_port(), run_id, pid);
            } else {
                NSLog(@"[ReviewGateHook] Active -> %@:%ld pid=%d", rg_proxy_host(), (long)rg_proxy_port(), pid);
            }
        }
    }

    const char *explore_mode = getenv("REVIEWGATE_EXPLORE_MODE");
    if (explore_mode && strcmp(explore_mode, "1") == 0) {
        @autoreleasepool {
            rg_schedule_shallow_explorer();
        }
    }
}
