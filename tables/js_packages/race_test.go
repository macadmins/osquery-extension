//go:build race

package js_packages

// raceEnabled is true when the tests run under the race detector, which inflates what each
// allocation costs, so a bound on the bytes a parse allocates does not apply.
const raceEnabled = true
