package dylib

import (
	"fmt"

	"github.com/ebitengine/purego"
)

// Func pairs the name of a C function with a pointer to the Go function variable it is bound to, for example Func{"getpid", &getpid} where getpid is a func() int32. The Go signature is declared by hand and has to match the C one, which nothing checks at build time.
type Func struct {
	Name string
	Ptr  any
}

// Load opens the library at path and binds every function in funcs.
//
// A library that cannot be opened, a missing symbol or a Ptr purego cannot bind is returned as an error rather than a panic, so the caller can return it as the query's error. After an error the function variables must not be used, since some of them may not be set. The library is never closed, because the bound functions point into it.
func Load(path string, funcs ...Func) (err error) {
	handle, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return fmt.Errorf("opening %s: %w", path, err)
	}

	for _, f := range funcs {
		addr, err := purego.Dlsym(handle, f.Name)
		if err != nil {
			return fmt.Errorf("resolving %s in %s: %w", f.Name, path, err)
		}
		if err := register(f, addr); err != nil {
			return err
		}
	}

	return nil
}

// register turns the panic purego.RegisterFunc raises for an unsupported Go signature into an error.
func register(f Func, addr uintptr) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("binding %s: %v", f.Name, r)
		}
	}()
	purego.RegisterFunc(f.Ptr, addr)
	return nil
}
