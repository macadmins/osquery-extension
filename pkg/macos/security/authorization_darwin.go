package security

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/macadmins/osquery-extension/pkg/macos/corefoundation"
	"github.com/macadmins/osquery-extension/pkg/macos/dylib"
)

const securityPath = "/System/Library/Frameworks/Security.framework/Security"

// errAuthorizationSuccess is errAuthorizationSuccess from Security/Authorization.h.
const errAuthorizationSuccess = 0

// libsecurity holds AuthorizationRightGet, bound by hand to its C signature in Security/AuthorizationDB.h, and the CoreFoundation functions that write out and release the dictionary it returns.
type libsecurity struct {
	rightGet func(rightName string, rightDefinition *uintptr) int32 // AuthorizationRightGet
	cf       *corefoundation.Lib
}

// loadSecurity binds Security.framework and CoreFoundation the first time it is called and returns the same result, including a load error, on every later call.
var loadSecurity = sync.OnceValues(func() (*libsecurity, error) {
	cf, err := corefoundation.Load()
	if err != nil {
		return nil, err
	}
	lib := libsecurity{cf: cf}
	if err := dylib.Load(securityPath,
		dylib.Func{Name: "AuthorizationRightGet", Ptr: &lib.rightGet},
	); err != nil {
		return nil, err
	}
	return &lib, nil
})

// rightTimeout bounds one AuthorizationRightGet call, which asks authd and answers in about a millisecond.
const rightTimeout = 15 * time.Second

// errRightTimeout is returned (wrapped) when authd has not answered within the timeout.
var errRightTimeout = errors.New("timed out")

// abandoned counts AuthorizationRightGet calls that ran past their deadline and have not returned yet. A blocked C call cannot be cancelled, so rightDefinition starts no new call while one is still out, and returns an error wrapping errRightTimeout instead, so threads do not pile up behind a stuck authd.
var abandoned atomic.Int32

// RightDefinition returns the definition of the authorization right name as authd reports it through AuthorizationRightGet, written as an XML plist by CFPropertyListCreateData, which is what `security authorizationdb read` prints. It does not need root.
//
// The call is bounded by rightTimeout, and a call that runs past it is an error. While such a call has not returned, RightDefinition asks authd nothing and returns an error too. If Security.framework or CoreFoundation cannot be loaded, that is the error.
func RightDefinition(name string) ([]byte, error) {
	return rightDefinition(loadSecurity, name, rightTimeout)
}

func rightDefinition(load func() (*libsecurity, error), name string, timeout time.Duration) ([]byte, error) {
	// The name is passed as a C string, which would end at a NUL and name a different right.
	if strings.ContainsRune(name, 0) {
		return nil, fmt.Errorf("authorization right name %q contains a NUL byte", name)
	}

	lib, err := load()
	if err != nil {
		return nil, fmt.Errorf("AuthorizationRightGet %s: %w", name, err)
	}

	if abandoned.Load() > 0 {
		return nil, fmt.Errorf("AuthorizationRightGet %s: not called, an earlier call has not returned: %w", name, errRightTimeout)
	}

	type result struct {
		definition []byte
		err        error
	}
	done := make(chan result, 1)
	go func() {
		definition, err := lib.rightDefinition(name)
		done <- result{definition, err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.definition, r.err
	case <-timer.C:
		abandoned.Add(1)
		go func() {
			<-done
			abandoned.Add(-1)
		}()
		return nil, fmt.Errorf("AuthorizationRightGet %s: no answer after %s: %w", name, timeout, errRightTimeout)
	}
}

// rightDefinition makes the call and releases the dictionary it returns, which the caller owns.
func (lib *libsecurity) rightDefinition(name string) ([]byte, error) {
	var ref uintptr
	if status := lib.rightGet(name, &ref); status != errAuthorizationSuccess {
		return nil, fmt.Errorf("AuthorizationRightGet %s: OSStatus %d", name, status)
	}
	if ref == 0 {
		return nil, fmt.Errorf("AuthorizationRightGet %s: no definition returned", name)
	}
	defer lib.cf.Release(ref)

	definition, err := lib.cf.XMLPropertyList(ref)
	if err != nil {
		return nil, fmt.Errorf("AuthorizationRightGet %s: %w", name, err)
	}
	return definition, nil
}
