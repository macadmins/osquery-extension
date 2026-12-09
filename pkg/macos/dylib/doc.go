// Package dylib binds C functions in macOS system libraries to Go function variables through purego, so the extension calls them without cgo and still cross-compiles with CGO_ENABLED=0.
//
// It is macOS only. Callers import it from _darwin.go files and give other platforms a stub, and wrap their Load call in sync.OnceValues so a library is opened the first time a table needs it rather than when the extension starts.
package dylib
