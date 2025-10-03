//go:build darwin
// +build darwin

package main

/*
#cgo CFLAGS: -x objective-c -fmodules -fblocks
#cgo LDFLAGS: -framework Foundation -framework ServiceManagement

#include <stdlib.h>

extern int SMAppService_Register(char **errorOut);
extern int SMAppService_Unregister(char **errorOut);
extern int SMAppService_GetStatus(void);
*/
import "C"
import (
	"fmt"
	"unsafe"
)

// LoginItemStatus represents SMAppServiceStatus values
type LoginItemStatus int

const (
	// StatusNotRegistered means the app is not registered as a login item
	StatusNotRegistered LoginItemStatus = 0

	// StatusEnabled means the app is registered and will launch at login
	StatusEnabled LoginItemStatus = 1

	// StatusRequiresApproval means registration attempted but requires user approval in Settings
	StatusRequiresApproval LoginItemStatus = 2

	// StatusNotFound means the service couldn't be found
	StatusNotFound LoginItemStatus = 3

	// StatusUnsupported means the platform doesn't support this API
	StatusUnsupported LoginItemStatus = -1
)

// EnableLoginItem registers the application to launch at login using SMAppService
func EnableLoginItem() error {
	var cError *C.char

	result := C.SMAppService_Register(&cError)

	if cError != nil {
		defer C.free(unsafe.Pointer(cError))
		errMsg := C.GoString(cError)

		if result == 0 {
			return fmt.Errorf("failed to register login item: %s", errMsg)
		}
	}

	if result == 0 {
		return fmt.Errorf("failed to register login item: unknown error")
	}

	return nil
}

// DisableLoginItem unregisters the application from launching at login
func DisableLoginItem() error {
	var cError *C.char

	result := C.SMAppService_Unregister(&cError)

	if cError != nil {
		defer C.free(unsafe.Pointer(cError))
		errMsg := C.GoString(cError)

		if result == 0 {
			return fmt.Errorf("failed to unregister login item: %s", errMsg)
		}
	}

	if result == 0 {
		return fmt.Errorf("failed to unregister login item: unknown error")
	}

	return nil
}

// GetLoginItemStatus returns the current login item registration status
func GetLoginItemStatus() LoginItemStatus {
	status := C.SMAppService_GetStatus()
	return LoginItemStatus(status)
}

// IsLoginItemEnabled returns true if the app is fully enabled as a login item
func IsLoginItemEnabled() bool {
	return GetLoginItemStatus() == StatusEnabled
}

// RequiresUserApproval returns true if the login item requires approval in System Settings
func RequiresUserApproval() bool {
	return GetLoginItemStatus() == StatusRequiresApproval
}
