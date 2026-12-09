package notify

import (
	"fmt"
	"sync"

	"github.com/macadmins/osquery-extension/pkg/macos/dylib"
)

const libSystemPath = "/usr/lib/libSystem.B.dylib"

// thermalPressureLevelName is kOSThermalNotificationPressureLevelName from libkern/OSThermalNotification.h, the key powermetrics' thermal sampler reads.
const thermalPressureLevelName = "com.apple.system.thermalpressurelevel"

// statusOK is NOTIFY_STATUS_OK from notify.h.
const statusOK = 0

// libnotify holds the notify(3) functions, bound by hand to their C signatures in notify.h.
type libnotify struct {
	registerCheck func(name string, outToken *int32) uint32 // notify_register_check
	getState      func(token int32, state64 *uint64) uint32 // notify_get_state
	cancel        func(token int32) uint32                  // notify_cancel
}

// loadLibnotify binds libnotify the first time it is called and returns the same result, including a load error, on every later call.
var loadLibnotify = sync.OnceValues(func() (*libnotify, error) {
	var lib libnotify
	if err := dylib.Load(libSystemPath,
		dylib.Func{Name: "notify_register_check", Ptr: &lib.registerCheck},
		dylib.Func{Name: "notify_get_state", Ptr: &lib.getState},
		dylib.Func{Name: "notify_cancel", Ptr: &lib.cancel},
	); err != nil {
		return nil, err
	}
	return &lib, nil
})

// ThermalPressureLevel returns the current thermal pressure level, an OSThermalPressureLevel from libkern/OSThermalNotification.h: 0 nominal, 1 moderate, 2 heavy, 3 trapping, 4 sleeping. It does not need root and returns without sampling.
func ThermalPressureLevel() (int, error) {
	return thermalPressureLevel(loadLibnotify)
}

func thermalPressureLevel(load func() (*libnotify, error)) (int, error) {
	lib, err := load()
	if err != nil {
		return 0, err
	}

	state, err := lib.state(thermalPressureLevelName)
	if err != nil {
		return 0, err
	}
	return int(state), nil
}

// state registers for name, reads its 64-bit state and cancels the registration again.
func (lib *libnotify) state(name string) (uint64, error) {
	var token int32
	if status := lib.registerCheck(name, &token); status != statusOK {
		return 0, fmt.Errorf("notify_register_check %s: status %d", name, status)
	}
	defer lib.cancel(token)

	var state uint64
	if status := lib.getState(token, &state); status != statusOK {
		return 0, fmt.Errorf("notify_get_state %s: status %d", name, status)
	}
	return state, nil
}
