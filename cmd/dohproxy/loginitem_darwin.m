// loginitem_darwin.m
// Objective-C implementation for SMAppService login item management
#import <Foundation/Foundation.h>
#import <ServiceManagement/ServiceManagement.h>

// C-compatible functions for CGO
extern int SMAppService_Register(char **errorOut);
extern int SMAppService_Unregister(char **errorOut);
extern int SMAppService_GetStatus(void);

// Helper to convert NSError to C string
static char* CopyErrorString(NSError *error) {
    if (!error) return NULL;
    
    NSString *desc = [error localizedDescription];
    const char *utf8 = [desc UTF8String];
    if (!utf8) return NULL;
    
    return strdup(utf8);  // Caller must free()
}

int SMAppService_Register(char **errorOut) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            SMAppService *service = [SMAppService mainAppService];
            
            // Check current status first
            SMAppServiceStatus currentStatus = service.status;
            if (currentStatus == SMAppServiceStatusEnabled) {
                // Already registered and enabled
                return 1;
            }
            
            NSError *error = nil;
            BOOL success = [service registerAndReturnError:&error];
            
            if (!success) {
                if (errorOut && error) {
                    *errorOut = CopyErrorString(error);
                }
                return 0;
            }
            
            return 1;
        } else {
            if (errorOut) {
                *errorOut = strdup("SMAppService requires macOS 13.0 or later");
            }
            return 0;
        }
    }
}

int SMAppService_Unregister(char **errorOut) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            SMAppService *service = [SMAppService mainAppService];
            
            // Check if already unregistered
            SMAppServiceStatus currentStatus = service.status;
            if (currentStatus == SMAppServiceStatusNotRegistered) {
                return 1;  // Already unregistered
            }
            
            NSError *error = nil;
            BOOL success = [service unregisterAndReturnError:&error];
            
            if (!success) {
                if (errorOut && error) {
                    *errorOut = CopyErrorString(error);
                }
                return 0;
            }
            
            return 1;
        } else {
            if (errorOut) {
                *errorOut = strdup("SMAppService requires macOS 13.0 or later");
            }
            return 0;
        }
    }
}

int SMAppService_GetStatus(void) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            SMAppService *service = [SMAppService mainAppService];
            return (int)service.status;
        }
        return -1;  // Unsupported platform
    }
}
