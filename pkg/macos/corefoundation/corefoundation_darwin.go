package corefoundation

import (
	"fmt"
	"sync"

	"github.com/macadmins/osquery-extension/pkg/macos/dylib"
)

const coreFoundationPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"

// Constants from CFString.h and CFPropertyList.h.
const (
	stringEncodingUTF8      = 0x08000100 // kCFStringEncodingUTF8
	propertyListXMLFormatV1 = 100        // kCFPropertyListXMLFormat_v1_0
)

// cfRange is CFRange from CFBase.h.
type cfRange struct {
	location int
	length   int
}

// prefix is the range of the first length characters or bytes.
func prefix(length int) cfRange {
	return cfRange{location: 0, length: length}
}

// Lib holds the CoreFoundation functions String, Bytes, XMLPropertyList and Release use, bound by hand to their C signatures in the CoreFoundation headers. A CFTypeRef is passed as a uintptr, a CFIndex as an int and a Boolean or UInt8 as a uint8.
type Lib struct {
	// CFGetTypeID
	getTypeID func(cf uintptr) uint
	// CFRelease
	release func(cf uintptr)
	// CFStringGetLength
	stringGetLength func(str uintptr) int
	// CFStringGetBytes
	stringGetBytes func(str uintptr, rng cfRange, encoding uint32, lossByte, isExternal uint8, buffer []byte, maxBufLen int, usedBufLen *int) int
	// CFDataGetLength
	dataGetLength func(data uintptr) int
	// CFDataGetBytes
	dataGetBytes func(data uintptr, rng cfRange, buffer []byte)
	// CFPropertyListCreateData
	propertyListCreateData func(allocator, propertyList uintptr, format int, options uint, err *uintptr) uintptr

	stringTypeID, dataTypeID uint
}

// load binds CoreFoundation the first time it is called and returns the same result, including a load error, on every later call.
var load = sync.OnceValues(func() (*Lib, error) {
	var lib Lib
	var stringTypeID, dataTypeID func() uint
	if err := dylib.Load(coreFoundationPath,
		dylib.Func{Name: "CFGetTypeID", Ptr: &lib.getTypeID},
		dylib.Func{Name: "CFRelease", Ptr: &lib.release},
		dylib.Func{Name: "CFStringGetLength", Ptr: &lib.stringGetLength},
		dylib.Func{Name: "CFStringGetBytes", Ptr: &lib.stringGetBytes},
		dylib.Func{Name: "CFDataGetLength", Ptr: &lib.dataGetLength},
		dylib.Func{Name: "CFDataGetBytes", Ptr: &lib.dataGetBytes},
		dylib.Func{Name: "CFPropertyListCreateData", Ptr: &lib.propertyListCreateData},
		dylib.Func{Name: "CFStringGetTypeID", Ptr: &stringTypeID},
		dylib.Func{Name: "CFDataGetTypeID", Ptr: &dataTypeID},
	); err != nil {
		return nil, err
	}
	lib.stringTypeID = stringTypeID()
	lib.dataTypeID = dataTypeID()
	return &lib, nil
})

// Load returns CoreFoundation's functions, binding them the first time it is called.
func Load() (*Lib, error) {
	return load()
}

// Release calls CFRelease on ref, which the caller owns (it came from a Create or Copy function).
func (lib *Lib) Release(ref uintptr) {
	lib.release(ref)
}

// String returns the contents of the CFString ref as UTF-8, including any NUL characters in it.
// It does not release ref.
func (lib *Lib) String(ref uintptr) (string, error) {
	if err := lib.checkType(ref, lib.stringTypeID, "CFString"); err != nil {
		return "", err
	}

	whole := prefix(lib.stringGetLength(ref))
	// The first call only measures the UTF-8 length.
	var size int
	if converted := lib.stringGetBytes(ref, whole, stringEncodingUTF8, 0, 0, nil, 0, &size); converted != whole.length {
		return "", fmt.Errorf("CFStringGetBytes: %d of %d characters convert to UTF-8", converted, whole.length)
	}
	if size == 0 {
		return "", nil
	}

	buffer := make([]byte, size)
	if converted := lib.stringGetBytes(ref, whole, stringEncodingUTF8, 0, 0, buffer, size, &size); converted != whole.length {
		return "", fmt.Errorf("CFStringGetBytes: %d of %d characters convert to UTF-8", converted, whole.length)
	}
	return string(buffer[:size]), nil
}

// Bytes returns a copy of the contents of the CFData ref. It does not release ref.
func (lib *Lib) Bytes(ref uintptr) ([]byte, error) {
	if err := lib.checkType(ref, lib.dataTypeID, "CFData"); err != nil {
		return nil, err
	}

	length := lib.dataGetLength(ref)
	buffer := make([]byte, length)
	if length > 0 {
		lib.dataGetBytes(ref, prefix(length), buffer)
	}
	return buffer, nil
}

// XMLPropertyList returns the property list ref written by CFPropertyListCreateData as an XML plist, the format `plutil -convert xml1` and the security command print. It does not release ref.
func (lib *Lib) XMLPropertyList(ref uintptr) ([]byte, error) {
	if ref == 0 {
		return nil, fmt.Errorf("NULL CoreFoundation object")
	}

	data := lib.propertyListCreateData(0, ref, propertyListXMLFormatV1, 0, nil)
	if data == 0 {
		return nil, fmt.Errorf("CFPropertyListCreateData: not a property list")
	}
	defer lib.release(data)

	return lib.Bytes(data)
}

func (lib *Lib) checkType(ref uintptr, typeID uint, name string) error {
	if ref == 0 {
		return fmt.Errorf("NULL CoreFoundation object, want a %s", name)
	}
	if got := lib.getTypeID(ref); got != typeID {
		return fmt.Errorf("CoreFoundation type ID %d, want a %s (%d)", got, name, typeID)
	}
	return nil
}
