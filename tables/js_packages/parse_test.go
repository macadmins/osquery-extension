package js_packages

import (
	"crypto/sha1" //nolint:gosec // builds a sha1 integrity record
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
)

// sri builds an integrity record of the given algorithm over a seed.
func sri(algorithm, seed string) string {
	switch algorithm {
	case "sha1":
		sum := sha1.Sum([]byte(seed)) //nolint:gosec // a fixture
		return "sha1-" + base64.StdEncoding.EncodeToString(sum[:])
	case "sha512":
		sum := sha512.Sum512([]byte(seed))
		return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	}
	panic("unknown algorithm " + algorithm)
}

var (
	integrityA = sri("sha512", "a")
	integrityB = sri("sha512", "b")
	integrityC = sri("sha512", "c")
)

// brief renders an entry as "name@version relationship/dependency type kind host integrity", with
// "-" for an empty part and "+" or "-" for the integrity record, so a table lists what each case
// yields.
func brief(entry lockEntry) string {
	part := func(text string) string {
		if text == "" {
			return "-"
		}
		return text
	}
	recorded := "-"
	if entry.IntegrityRecorded {
		recorded = "+"
		if entry.Integrity != "" {
			recorded = "++"
		}
	}
	return fmt.Sprintf("%s@%s %s/%s %s %s %s", entry.Name, entry.Version, part(entry.Relationship),
		part(entry.DependencyType), part(entry.Kind), part(entry.Host), recorded)
}

func briefs(result parseResult) []string {
	var out []string
	for _, entry := range result.Entries {
		out = append(out, brief(entry))
	}
	return out
}

func clean(t *testing.T, result parseResult) {
	t.Helper()
	if result.Malformed || result.Unsupported || result.Dropped != 0 || result.DroppedValues != 0 ||
		result.Truncated {
		t.Errorf("result = %+v, want a clean parse", result)
	}
}

// npmV3 is a version 3 package-lock.json with a root project that declares lodash and typescript,
// a scoped package, an indirect package installed at the top level, one nested under another, an
// alias, a link to a workspace member and the member itself, a link to a `file:` directory and its
// target, a file dependency and a git dependency.
var npmV3 = `{
  "name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": {"name": "app", "version": "1.0.0",
      "dependencies": {"lodash": "^4.17.21", "@scope/pkg": "^1.0.0", "alias": "npm:real@^1.0.0", "local": "file:../local", "gitdep": "github:owner/repo"},
      "devDependencies": {"typescript": "^5.0.0"}, "workspaces": ["packages/*"]},
    "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "integrity": "` + integrityA + `"},
    "node_modules/typescript": {"version": "5.3.3", "resolved": "https://registry.npmjs.org/typescript/-/typescript-5.3.3.tgz", "integrity": "` + integrityB + `", "dev": true},
    "node_modules/@scope/pkg": {"version": "1.0.0", "resolved": "https://npm.corp.example.com:8443/@scope/pkg/-/pkg-1.0.0.tgz", "integrity": "` + integrityC + `"},
    "node_modules/hoisted": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/hoisted/-/hoisted-2.0.0.tgz", "optional": true},
    "node_modules/lodash/node_modules/inner": {"version": "0.1.0", "resolved": "https://registry.npmjs.org/inner/-/inner-0.1.0.tgz", "peer": true},
    "node_modules/alias": {"name": "real", "version": "1.2.0", "resolved": "https://registry.npmjs.org/real/-/real-1.2.0.tgz", "integrity": "` + integrityA + `"},
    "node_modules/local": {"resolved": "../local", "link": true},
    "../local": {"name": "local", "version": "0.5.0", "dependencies": {"left-pad": "^1.3.0"}},
    "node_modules/app-lib": {"resolved": "packages/lib", "link": true},
    "packages/lib": {"name": "app-lib", "version": "1.0.0", "dependencies": {"left-pad": "^1.3.0"}},
    "packages/lib/node_modules/left-pad": {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
    "node_modules/filedep": {"version": "1.0.0", "resolved": "file:../filedep"},
    "node_modules/gitdep": {"version": "3.0.0", "resolved": "git+ssh://git@github.com/owner/repo.git#0123456789abcdef"}
  }
}`

func TestParseNPMVersion3(t *testing.T) {
	result := parseNPM([]byte(npmV3))
	clean(t, result)
	got := briefs(result)
	for _, line := range []string{
		"@scope/pkg@1.0.0 direct_root/prod remote npm.corp.example.com:8443 ++",
		"filedep@1.0.0 indirect/prod local - -",
		"gitdep@3.0.0 direct_root/prod git github.com -",
		"hoisted@2.0.0 indirect/optional remote registry.npmjs.org -",
		"inner@0.1.0 indirect/peer remote registry.npmjs.org -",
		"left-pad@1.3.0 direct_workspace/prod remote registry.npmjs.org -",
		"local@0.5.0 direct_root/prod local - -",
		"lodash@4.17.21 direct_root/prod remote registry.npmjs.org ++",
		"real@1.2.0 direct_root/prod remote registry.npmjs.org ++",
		"typescript@5.3.3 direct_root/dev remote registry.npmjs.org ++",
	} {
		found := false
		for _, entry := range got {
			found = found || entry == line
		}
		if !found {
			t.Errorf("missing %q in %q", line, got)
		}
	}
	if len(got) != 10 {
		t.Errorf("%d entries, want 10: %q", len(got), got)
	}
	for _, entry := range result.Entries {
		if entry.LockfileVersion != "3" {
			t.Errorf("lockfile version %q, want 3", entry.LockfileVersion)
		}
	}
}

func TestParseNPMVersion2PrefersPackages(t *testing.T) {
	data := `{"lockfileVersion": 2,
	  "packages": {"": {"dependencies": {"a": "^1"}}, "node_modules/a": {"version": "1.0.0"}},
	  "dependencies": {"a": {"version": "1.0.0"}, "b": {"version": "2.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"a@1.0.0 direct_root/prod - - -"}) {
		t.Errorf("entries = %q, want only the packages map's", got)
	}
	if len(result.Entries) == 0 {
		t.Fatal("no entries")
	}
	if result.Entries[0].LockfileVersion != "2" {
		t.Errorf("lockfile version = %q", result.Entries[0].LockfileVersion)
	}
}

func TestParseNPMVersion1(t *testing.T) {
	data := `{"name": "app", "lockfileVersion": 1, "requires": true, "dependencies": {
	  "lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "integrity": "` + integrityA + `",
	    "dependencies": {"nested": {"version": "1.0.0", "dev": true, "dependencies": {"deep": {"version": "0.0.1", "optional": true}}}}},
	  "@scope/pkg": {"version": "1.0.0"},
	  "gitdep": {"version": "github:owner/repo#abcdef"}}}`
	result := parseNPM([]byte(data))
	// The git dependency records no semantic version, so it is skipped without a count.
	clean(t, result)
	want := []string{
		"@scope/pkg@1.0.0 -/prod - - -",
		"deep@0.0.1 -/optional - - -",
		"lodash@4.17.21 -/prod remote registry.npmjs.org ++",
		"nested@1.0.0 -/dev - - -",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestParseNPMNoLockfileVersionIsTheVersion1Layout(t *testing.T) {
	result := parseNPM([]byte(`{"dependencies": {"a": {"version": "1.0.0"}}}`))
	clean(t, result)
	if len(result.Entries) != 1 || result.Entries[0].LockfileVersion != "" {
		t.Errorf("entries = %+v, want one with no declared version", result.Entries)
	}
}

func TestParseNPMDuplicatesMerge(t *testing.T) {
	// a@1.0.0 is at the top, a dev dependency, and nested under b, where it ships, with the same
	// source and integrity: one entry, direct_root, with the broader dependency type.
	data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^1"}, "devDependencies": {"b": "^1"}},
	  "node_modules/a": {"version": "1.0.0", "dev": true, "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "` + integrityA + `"},
	  "node_modules/b": {"version": "1.0.0", "dev": true},
	  "node_modules/b/node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "` + integrityA + `"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 direct_root/prod remote registry.npmjs.org ++", "b@1.0.0 direct_root/dev - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestParseNPMTwoSourcesAreTwoEntries(t *testing.T) {
	// The same name and version from two registries, from a registry and git, and with another
	// integrity are four artifacts.
	data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^1"}},
	  "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "` + integrityA + `"},
	  "node_modules/b/node_modules/a": {"version": "1.0.0", "resolved": "https://npm.corp.example.com/a/-/a-1.0.0.tgz", "integrity": "` + integrityA + `"},
	  "node_modules/c/node_modules/a": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/a.git#abc"},
	  "node_modules/d/node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "` + integrityB + `"},
	  "node_modules/e/node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "` + integrityA + `"}}}`
	result := parseNPM([]byte(data))
	if result.Dropped != 0 || result.Malformed || result.Truncated {
		t.Errorf("result = %+v, want a clean parse", result)
	}
	want := []string{
		"a@1.0.0 indirect/prod git github.com -",
		"a@1.0.0 indirect/prod remote npm.corp.example.com ++",
		"a@1.0.0 direct_root/prod remote registry.npmjs.org ++",
		"a@1.0.0 indirect/prod remote registry.npmjs.org ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestParseNPMRootWorkspaceAndIndirect(t *testing.T) {
	// The root declares root-dep, a member declares both member-dep, which npm installs at the top,
	// and root-dep, and the member has its own copy of own-dep. A package neither declares is
	// indirect.
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"dependencies": {"root-dep": "^1"}, "workspaces": ["packages/*"]},
	  "packages/lib": {"dependencies": {"member-dep": "^1", "root-dep": "^1", "own-dep": "^1"}},
	  "node_modules/lib": {"resolved": "packages/lib", "link": true},
	  "node_modules/root-dep": {"version": "1.0.0"},
	  "node_modules/member-dep": {"version": "1.0.0"},
	  "node_modules/own-dep": {"version": "9.0.0"},
	  "packages/lib/node_modules/own-dep": {"version": "1.0.0"},
	  "node_modules/transitive": {"version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{
		"member-dep@1.0.0 direct_workspace/prod - - -",
		"own-dep@1.0.0 direct_workspace/prod - - -",
		"own-dep@9.0.0 indirect/prod - - -",
		"root-dep@1.0.0 direct_root/prod - - -",
		"transitive@1.0.0 indirect/prod - - -",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseNPMDevOptionalIsOptional: npm sets devOptional on a package that both a dev dependency
// and a production optional dependency reach, and `--omit=dev` keeps it, so it is optional.
func TestParseNPMDevOptionalIsOptional(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {
	  "node_modules/both": {"version": "1.0.0", "devOptional": true},
	  "node_modules/dev": {"version": "1.0.0", "dev": true},
	  "node_modules/dev-and-optional": {"version": "1.0.0", "dev": true, "optional": true},
	  "node_modules/optional": {"version": "1.0.0", "optional": true}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{
		"both@1.0.0 -/optional - - -",
		"dev@1.0.0 -/dev - - -",
		"dev-and-optional@1.0.0 -/dev - - -",
		"optional@1.0.0 -/optional - - -",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseNPMLinks: npm records a `file:` directory dependency and a workspace member alike, as a
// link and its target. A target the project's workspace patterns match is skipped, any other is
// listed as a local package from its own entry, and one without a usable version is counted.
func TestParseNPMLinks(t *testing.T) {
	for name, testCase := range map[string]struct {
		packages string
		want     []string
		dropped  int
	}{
		"a file dependency and no workspaces": {
			packages: `"": {"dependencies": {"review-external": "file:../external"}},
			  "node_modules/review-external": {"resolved": "../external", "link": true},
			  "../external": {"name": "review-external", "version": "1.0.0", "integrity": "` + integrityA + `"}`,
			want: []string{"review-external@1.0.0 direct_root/prod local - ++"},
		},
		"a dev file dependency named by its key": {
			packages: `"": {"devDependencies": {"tool": "file:tools/tool"}},
			  "node_modules/tool": {"resolved": "tools/tool", "link": true, "dev": true},
			  "tools/tool": {"version": "0.1.0"}`,
			want: []string{"tool@0.1.0 direct_root/dev local - -"},
		},
		// npm writes a linked package's flags on its target and none on the link.
		"flags on the target give the link's dependency type": {
			packages: `"": {"devDependencies": {"devtool": "file:../devtool", "both": "file:../both"},
			    "optionalDependencies": {"opt": "file:../opt"}, "peerDependencies": {"peerdep": "file:../peerdep"}},
			  "node_modules/devtool": {"resolved": "../devtool", "link": true},
			  "../devtool": {"name": "devtool", "version": "1.0.0", "dev": true},
			  "node_modules/both": {"resolved": "../both", "link": true},
			  "../both": {"name": "both", "version": "1.0.0", "devOptional": true},
			  "node_modules/opt": {"resolved": "../opt", "link": true},
			  "../opt": {"name": "opt", "version": "1.0.0", "optional": true},
			  "node_modules/peerdep": {"resolved": "../peerdep", "link": true},
			  "../peerdep": {"name": "peerdep", "version": "1.0.0", "peer": true}`,
			want: []string{"both@1.0.0 direct_root/optional local - -", "devtool@1.0.0 direct_root/dev local - -",
				"opt@1.0.0 direct_root/optional local - -", "peerdep@1.0.0 direct_root/peer local - -"},
		},
		"flags on the target win over flags on the link": {
			packages: `"": {"optionalDependencies": {"opt": "file:../opt"}},
			  "node_modules/opt": {"resolved": "../opt", "link": true, "dev": true},
			  "../opt": {"name": "opt", "version": "1.0.0", "optional": true}`,
			want: []string{"opt@1.0.0 direct_root/optional local - -"},
		},
		"a file dependency inside the project declares nothing for the project": {
			packages: `"": {"dependencies": {"localdep": "file:./packages/localdep"}},
			  "node_modules/localdep": {"resolved": "packages/localdep", "link": true},
			  "packages/localdep": {"name": "localdep", "version": "1.0.0", "dependencies": {"left-pad": "^1.3.0"}},
			  "node_modules/left-pad": {"version": "1.3.0"}`,
			want: []string{"left-pad@1.3.0 indirect/prod - - -", "localdep@1.0.0 direct_root/prod local - -"},
		},
		"a workspace member": {
			packages: `"": {"workspaces": ["packages/*"]},
			  "node_modules/lib": {"resolved": "packages/lib", "link": true},
			  "packages/lib": {"name": "lib", "version": "1.0.0"}`,
		},
		"workspace patterns in an object, with ** and an exclusion": {
			packages: `"": {"workspaces": {"packages": ["./apps/**", "!apps/legacy", "tools/one/"]}},
			  "node_modules/site": {"resolved": "apps/web/site", "link": true},
			  "apps/web/site": {"name": "site", "version": "1.0.0"},
			  "node_modules/one": {"resolved": "tools/one", "link": true},
			  "tools/one": {"name": "one", "version": "1.0.0"},
			  "node_modules/legacy": {"resolved": "apps/legacy", "link": true},
			  "apps/legacy": {"name": "legacy", "version": "2.0.0"}`,
			want: []string{"legacy@2.0.0 indirect/prod local - -"},
		},
		// A target without a version is skipped without a count, and a link whose target the
		// file does not record is counted.
		"a target without a version, and a link without a target": {
			packages: `"": {},
			  "node_modules/nover": {"resolved": "../nover", "link": true},
			  "../nover": {"name": "nover"},
			  "node_modules/gone": {"resolved": "../gone", "link": true}`,
			dropped: 1,
		},
		"no project entry": {
			packages: `"node_modules/outside": {"resolved": "../outside", "link": true},
			  "../outside": {"name": "outside", "version": "1.0.0"},
			  "node_modules/inside": {"resolved": "packages/inside", "link": true},
			  "packages/inside": {"name": "inside", "version": "1.0.0"}`,
			want: []string{"outside@1.0.0 -/prod local - -"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			result := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {` + testCase.packages + `}}`))
			if got := briefs(result); !reflect.DeepEqual(got, testCase.want) || result.Dropped != testCase.dropped ||
				result.Malformed || result.DroppedValues != 0 || result.Truncated {
				t.Errorf("entries = %q, %+v, want %q and %d dropped", got, result, testCase.want, testCase.dropped)
			}
		})
	}
}

func TestGlobMatch(t *testing.T) {
	for _, testCase := range []struct {
		pattern, target string
		want            bool
	}{
		{"packages/*", "packages/lib", true},
		{"packages/*", "packages/lib/inner", false},
		{"packages/**", "packages/lib/inner", true},
		{"packages/**", "packages", true},
		{"**/lib", "a/b/lib", true},
		{"**", "anything/at/all", true},
		{"packages/*", "packages/.local", false},
		{"packages/?local", "packages/.local", false},
		{"packages/[.]local", "packages/.local", false},
		{"packages/**", "packages/.hidden/lib", false},
		{"**/lib", ".hidden/lib", false},
		{"packages/.*", "packages/.local", true},
		{"packages/.local", "packages/.local", true},
		{"packages/.hidden/*", "packages/.hidden/lib", true},
		{"packages/**", "packages/a.b/lib", true},
		{"pack?ges/[a-l]ib", "packages/lib", true},
		{"packages/[", "packages/lib", false},
		{strings.Repeat("**/", 50) + "x", strings.Repeat("a/", 50) + "y", false},
	} {
		if got := globMatch(testCase.pattern, testCase.target); got != testCase.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", testCase.pattern, testCase.target, got, testCase.want)
		}
	}
}

// TestNPMWorkspaceWildcardSkipsDotDirectories: `packages/*` does not match `packages/.local`, as
// minimatch without its dot option does not, so a file: dependency there is listed, and a pattern
// that names the dot segment makes it a member.
func TestNPMWorkspaceWildcardSkipsDotDirectories(t *testing.T) {
	build := func(pattern string) string {
		return `{"lockfileVersion": 3, "packages": {
		  "": {"workspaces": ["` + pattern + `"], "dependencies": {"local": "file:packages/.local"}},
		  "node_modules/local": {"resolved": "packages/.local", "link": true},
		  "packages/.local": {"name": "local", "version": "1.0.0"}}}`
	}
	if got := briefs(parseNPM([]byte(build("packages/*")))); !reflect.DeepEqual(got,
		[]string{"local@1.0.0 direct_root/prod local - -"}) {
		t.Errorf("packages/*: entries = %q, want the file: dependency listed", got)
	}
	result := parseNPM([]byte(build("packages/.*")))
	clean(t, result)
	if got := briefs(result); len(got) != 0 {
		t.Errorf("packages/.*: entries = %q, want the member skipped", got)
	}
}

// TestParseNPMEntryOfAnotherTypeIsDropped: an entry under node_modules that is not an object, or
// has a field of a type npm does not write, is counted and the rest are listed. A declaration of
// its name still resolves to its directory, so the top-level copy of the package stays indirect.
func TestParseNPMEntryOfAnotherTypeIsDropped(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"name": "app", "workspaces": ["packages/lib"]},
	  "packages/lib": {"name": "lib", "version": "1.0.0", "dependencies": {"a": "^2.0.0"}},
	  "node_modules/lib": {"resolved": "packages/lib", "link": true},
	  "packages/lib/node_modules/a": {"version": "2.0.0", "dev": "yes"},
	  "node_modules/a": {"version": "1.0.0"},
	  "node_modules/b": ["b", "1.0.0"],
	  "node_modules/c": {"version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	if result.Malformed || result.Dropped != 2 || result.DroppedValues != 0 {
		t.Errorf("result = %+v, want two dropped and the file read", result)
	}
	want := []string{"a@1.0.0 indirect/prod - - -", "c@1.0.0 indirect/prod - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestParseNPMMalformedAndUnsupported(t *testing.T) {
	for name, data := range map[string]string{
		"truncated":              `{"lockfileVersion": 3, "packages": {`,
		"not an object":          `["lodash"]`,
		"a wrong type":           `{"lockfileVersion": "3"}`,
		"a root flag of a type":  `{"lockfileVersion": 3, "packages": {"": {"name": "app", "dev": "yes"}, "node_modules/a": {"version": "1.0.0"}}}`,
		"a member not an object": `{"lockfileVersion": 3, "packages": {"packages/lib": [], "node_modules/a": {"version": "1.0.0"}}}`,
		"packages not an object": `{"lockfileVersion": 3, "packages": []}`,
		"empty":                  ``,
		"binary":                 "\x00\x01\xff",
	} {
		t.Run(name, func(t *testing.T) {
			if result := parseNPM([]byte(data)); !result.Malformed || len(result.Entries) != 0 {
				t.Errorf("result = %+v, want malformed", result)
			}
		})
	}
	if result := parseNPM([]byte("{\n\"a\": 1,\n\"b\": }")); result.ErrorLine != 3 {
		t.Errorf("error line = %d, want 3", result.ErrorLine)
	}
	for _, version := range []string{"4", "-1", "99"} {
		if result := parseNPM([]byte(`{"lockfileVersion": ` + version + `}`)); !result.Unsupported {
			t.Errorf("lockfileVersion %s: %+v, want unsupported", version, result)
		}
	}
}

func TestParseNPMOversizedAndCaps(t *testing.T) {
	longName := strings.Repeat("a", maxNameLen+1)
	longVersion := "1.0.0-" + strings.Repeat("a", maxVersionLen)
	data := `{"lockfileVersion": 3, "packages": {
	  "node_modules/` + longName + `": {"version": "1.0.0"},
	  "node_modules/long-version": {"version": "` + longVersion + `"},
	  "node_modules/no-version": {"resolved": "https://registry.npmjs.org/x.tgz"},
	  "node_modules/` + strings.Repeat("a", maxNameLen) + `": {"version": "1.0.0"},
	  "node_modules/ok": {"version": "1.0.0", "resolved": "https://` + strings.Repeat("a", maxResolvedLen) + `.example.com/x.tgz"}}}`
	result := parseNPM([]byte(data))
	if result.Dropped != 3 || result.DroppedValues != 1 || len(result.Entries) != 2 {
		t.Errorf("result = %+v, want 3 dropped, 1 value dropped and 2 entries", result)
	}
	for _, entry := range result.Entries {
		if len(entry.Name) > maxNameLen || entry.Host != "" {
			t.Errorf("an oversized value was kept: %+v", entry)
		}
	}

	var many strings.Builder
	many.WriteString(`{"lockfileVersion": 3, "packages": {`)
	for index := range maxEntriesPerFile + 5 {
		if index > 0 {
			many.WriteString(",")
		}
		many.WriteString(`"node_modules/p` + strconv.Itoa(index) + `": {"version": "1.0.0"}`)
	}
	many.WriteString("}}")
	result = parseNPM([]byte(many.String()))
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("truncated = %v with %d entries, want the cap of %d", result.Truncated, len(result.Entries), maxEntriesPerFile)
	}
}

func TestParseNPMVersion1Depth(t *testing.T) {
	nest := func(depth int) string {
		var text strings.Builder
		for level := range depth {
			text.WriteString(`{"version": "1.0.` + strconv.Itoa(level) + `", "dependencies": {"p` + strconv.Itoa(level) + `": `)
		}
		text.WriteString(`{"version": "9.9.9"}`)
		text.WriteString(strings.Repeat("}}", depth))
		return `{"lockfileVersion": 1, "dependencies": {"top": ` + text.String() + `}}`
	}
	if result := parseNPM([]byte(nest(maxNestingDepth - 2))); result.Dropped != 0 || result.Malformed {
		t.Errorf("a tree within the bound: %+v", result)
	}
	result := parseNPM([]byte(nest(maxNestingDepth + 10)))
	if result.Dropped == 0 || result.Malformed || len(result.Entries) > maxNestingDepth+3 {
		t.Errorf("a tree past the bound: dropped %d, %d entries", result.Dropped, len(result.Entries))
	}
}

func TestParseNPMCredentialShapedValues(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {}},
	  "node_modules/` + token + `": {"version": "1.0.0"},
	  "node_modules/tokenversion": {"version": "1.0.0-glpat-` + strings.Repeat("x", 24) + `"},
	  "node_modules/password": {"version": "1.0.0", "resolved": "https://user:hunter2@registry.example.com/p/-/p-1.0.0.tgz"},
	  "node_modules/user": {"version": "1.0.0", "resolved": "https://deploy@registry.example.com/p/-/p-1.0.0.tgz"},
	  "node_modules/query": {"version": "1.0.0", "resolved": "https://registry.example.com/p.tgz?token=abc"},
	  "node_modules/intoken": {"version": "1.0.0", "resolved": "https://registry.example.com/` + token + `/p.tgz"},
	  "node_modules/gituser": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/r.git#abc"},
	  "node_modules/badintegrity": {"version": "1.0.0", "integrity": "sha512-short"},
	  "node_modules/multiintegrity": {"version": "1.0.0", "integrity": "` + integrityA + ` ` + integrityB + `"}}}`
	result := parseNPM([]byte(data))
	if result.Dropped != 2 || result.DroppedValues != 6 {
		t.Errorf("result = %+v, want 2 entries and 6 values dropped", result)
	}
	for _, entry := range result.Entries {
		text := fmt.Sprintf("%+v", entry)
		for _, leak := range []string{"hunter2", "ghp_", "glpat-", "token=", "deploy"} {
			if strings.Contains(text, leak) {
				t.Errorf("%q reached an entry: %s", leak, text)
			}
		}
		switch entry.Name {
		case "password", "user", "query":
			if entry.Host != "registry.example.com" || entry.Kind != kindRemote {
				t.Errorf("a location with a stripped credential = %+v", entry)
			}
		case "intoken":
			if entry.Host != "registry.example.com" || entry.Kind != kindRemote {
				t.Errorf("a location with a token in its path = %+v", entry)
			}
		case "gituser":
			if entry.Host != "github.com" || entry.Kind != kindGit {
				t.Errorf("an ssh git location with the git user = %+v", entry)
			}
		case "badintegrity", "multiintegrity":
			if !entry.IntegrityRecorded || entry.Integrity != "" {
				t.Errorf("an unusable integrity record = %+v", entry)
			}
		}
	}
}

const pnpmV9 = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      '@scope/pkg':
        specifier: ^1.0.0
        version: 1.0.0(react@18.2.0)
      lodash:
        specifier: ^4.17.21
        version: 4.17.21
    devDependencies:
      typescript:
        specifier: ^5.0.0
        version: 5.3.3

  packages/app:
    dependencies:
      local:
        specifier: workspace:*
        version: link:../local
      left-pad:
        specifier: ^1.3.0
        version: 1.3.0

packages:

  '@scope/pkg@1.0.0':
    resolution: {integrity: ` + "INTEGRITY_A" + `}
    peerDependencies:
      react: '*'

  left-pad@1.3.0:
    resolution: {integrity: INTEGRITY_B}

  lodash@4.17.21:
    resolution: {integrity: INTEGRITY_A}

  typescript@5.3.3:
    resolution: {integrity: INTEGRITY_B}
    engines: {node: '>=14.17'}
    hasBin: true

  transitive@2.0.0:
    resolution: {integrity: INTEGRITY_C, tarball: 'https://npm.corp.example.com/transitive/-/transitive-2.0.0.tgz'}

  tarball-dep@https://codeload.github.com/o/r/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/o/r/tar.gz/abc}
    version: 1.2.3

  git-dep@github.com/o/r/abcdef:
    resolution: {commit: abcdef, repo: 'https://github.com/o/r.git', type: git}
    version: 0.1.0

  dir-dep@file:../x:
    resolution: {directory: ../x, type: directory}
    version: 1.0.0

snapshots:

  lodash@4.17.21: {}
`

func fill(text string) string {
	return strings.NewReplacer("INTEGRITY_A", integrityA, "INTEGRITY_B", integrityB, "INTEGRITY_C", integrityC).Replace(text)
}

func TestParsePnpmVersion9(t *testing.T) {
	result := parsePnpm([]byte(fill(pnpmV9)))
	clean(t, result)
	want := []string{
		"@scope/pkg@1.0.0 direct_root/prod remote - ++",
		"dir-dep@1.0.0 indirect/- local - -",
		"git-dep@0.1.0 indirect/- git github.com -",
		"left-pad@1.3.0 direct_workspace/prod remote - ++",
		"lodash@4.17.21 direct_root/prod remote - ++",
		"tarball-dep@1.2.3 indirect/- remote codeload.github.com -",
		"transitive@2.0.0 indirect/- remote npm.corp.example.com ++",
		"typescript@5.3.3 direct_root/dev remote - ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if len(result.Entries) == 0 {
		t.Fatal("no entries")
	}
	if result.Entries[0].LockfileVersion != "9.0" {
		t.Errorf("lockfile version = %q", result.Entries[0].LockfileVersion)
	}
}

func TestParsePnpmVersion6(t *testing.T) {
	data := fill(`lockfileVersion: '6.0'

dependencies:
  lodash:
    specifier: ^4.17.21
    version: 4.17.21
  '@scope/pkg':
    specifier: ^1.0.0
    version: 1.0.0(react@18.2.0)

devDependencies:
  typescript:
    specifier: ^5.0.0
    version: 5.3.3

packages:

  /@scope/pkg@1.0.0(react@17.0.0):
    resolution: {integrity: INTEGRITY_A}
    dev: false

  /@scope/pkg@1.0.0(react@18.2.0):
    resolution: {integrity: INTEGRITY_A}
    dev: false

  /lodash@4.17.21:
    resolution: {integrity: INTEGRITY_B}
    dev: false

  /typescript@5.3.3:
    resolution: {integrity: INTEGRITY_C}
    dev: true

  /dev-only@1.0.0:
    resolution: {integrity: INTEGRITY_C}
    dev: true

  /opt@1.0.0:
    resolution: {integrity: INTEGRITY_C}
    requiresBuild: true
    dev: false
    optional: true
`)
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{
		"@scope/pkg@1.0.0 direct_root/prod remote - ++",
		"dev-only@1.0.0 indirect/dev remote - ++",
		"lodash@4.17.21 direct_root/prod remote - ++",
		"opt@1.0.0 indirect/optional remote - ++",
		"typescript@5.3.3 direct_root/dev remote - ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q (peer variants are one entry)", got, want)
	}
}

func TestParsePnpmVersion5(t *testing.T) {
	data := fill(`lockfileVersion: 5.4

specifiers:
  lodash: ^4.17.21

dependencies:
  lodash: 4.17.21

devDependencies:
  typescript: 5.3.3

packages:

  /@scope/pkg/1.0.0_react@18.2.0:
    resolution: {integrity: INTEGRITY_A}
    dev: false

  /lodash/4.17.21:
    resolution: {integrity: INTEGRITY_B}
    dev: false

  /typescript/5.3.3:
    resolution: {integrity: INTEGRITY_C}
    dev: true

  github.com/o/r/abcdef:
    resolution: {tarball: https://codeload.github.com/o/r/tar.gz/abcdef}
    name: gh-dep
    version: 2.0.0
    dev: false
`)
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{
		"@scope/pkg@1.0.0 indirect/prod remote - ++",
		"gh-dep@2.0.0 indirect/prod remote codeload.github.com -",
		"lodash@4.17.21 direct_root/prod remote - ++",
		"typescript@5.3.3 direct_root/dev remote - ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestParsePnpmRootWorkspaceAndIndirect(t *testing.T) {
	// both is declared by the root and by a member, so the root wins.
	data := fill(`lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      both:
        specifier: ^1.0.0
        version: 1.0.0
      root-dep:
        specifier: ^1.0.0
        version: 1.0.0

  packages/lib:
    dependencies:
      both:
        specifier: ^1.0.0
        version: 1.0.0
      member-dep:
        specifier: ^1.0.0
        version: 1.0.0

packages:

  both@1.0.0:
    resolution: {integrity: INTEGRITY_A}

  member-dep@1.0.0:
    resolution: {integrity: INTEGRITY_A}

  root-dep@1.0.0:
    resolution: {integrity: INTEGRITY_A}

  transitive@1.0.0:
    resolution: {integrity: INTEGRITY_A}
`)
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{
		"both@1.0.0 direct_root/prod remote - ++",
		"member-dep@1.0.0 direct_workspace/prod remote - ++",
		"root-dep@1.0.0 direct_root/prod remote - ++",
		"transitive@1.0.0 indirect/- remote - ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestParsePnpmPeerVariantsAreOneEntry(t *testing.T) {
	// The variants of one version share one tarball and integrity, and differ only in which peer
	// versions resolve at run time.
	data := fill(`lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      react-dom:
        specifier: ^18.0.0
        version: 18.2.0(react@18.2.0)

packages:

  react-dom@18.2.0:
    resolution: {integrity: INTEGRITY_A}

snapshots:

  react-dom@18.2.0(react@17.0.0):
    dependencies:
      react: 17.0.0

  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
`)
	result := parsePnpm([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"react-dom@18.2.0 direct_root/prod remote - ++"}) {
		t.Errorf("entries = %q, want one", got)
	}
	// v6 writes each variant under `packages:`, with the same resolution.
	data = fill(`lockfileVersion: '6.0'
packages:

  /react-dom@18.2.0(react@17.0.0):
    resolution: {integrity: INTEGRITY_A}

  /react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: INTEGRITY_A}
`)
	result = parsePnpm([]byte(data))
	clean(t, result)
	if len(result.Entries) != 1 {
		t.Errorf("entries = %q, want one", briefs(result))
	}
}

func TestParsePnpmTwoSourcesAreTwoEntries(t *testing.T) {
	data := fill(`lockfileVersion: '9.0'
packages:

  a@1.0.0:
    resolution: {integrity: INTEGRITY_A}

  a@https://codeload.github.com/o/a/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/o/a/tar.gz/abc}
    version: 1.0.0

  a@npm.corp.example.com:
    resolution: {integrity: INTEGRITY_B, tarball: 'https://npm.corp.example.com/a/-/a-1.0.0.tgz'}
    version: 1.0.0
`)
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{
		"a@1.0.0 -/- remote - ++",
		"a@1.0.0 -/- remote codeload.github.com -",
		"a@1.0.0 -/- remote npm.corp.example.com ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestParsePnpmWithoutImportersSaysNothingAboutRelationship(t *testing.T) {
	result := parsePnpm([]byte("lockfileVersion: 5.4\npackages:\n  /a/1.0.0:\n    dev: false\n"))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"a@1.0.0 -/prod remote - -"}) {
		t.Errorf("entries = %q", got)
	}
}

func TestParsePnpmMalformedAndUnsupported(t *testing.T) {
	for name, data := range map[string]string{
		"no version line": "packages:\n  /a/1.0.0:\n    dev: false\n",
		"a bad version":   "lockfileVersion: latest\npackages:\n",
		"a tab":           "lockfileVersion: '9.0'\npackages:\n\ta@1.0.0:\n",
		"empty":           "",
	} {
		t.Run(name, func(t *testing.T) {
			if result := parsePnpm([]byte(data)); !result.Malformed || len(result.Entries) != 0 {
				t.Errorf("result = %+v, want malformed", result)
			}
		})
	}
	for _, version := range []string{"'7.0'", "'10.0'", "4.0", "'12.0'"} {
		if result := parsePnpm([]byte("lockfileVersion: " + version + "\n")); !result.Unsupported {
			t.Errorf("lockfileVersion %s: %+v, want unsupported", version, result)
		}
	}
	if result := parsePnpm([]byte("lockfileVersion: '9.0'\n\nimporters: {}\n")); result.Malformed || len(result.Entries) != 0 {
		t.Errorf("a lockfile with no packages = %+v", result)
	}
}

func TestParsePnpmDropsAndCaps(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	data := "lockfileVersion: '9.0'\npackages:\n" +
		"  'bad name@1.0.0':\n    resolution: {integrity: " + integrityA + "}\n" +
		"  nover@latest:\n    resolution: {integrity: " + integrityA + "}\n" +
		"  tok@1.0.0-glpat-" + strings.Repeat("x", 24) + ":\n" +
		"  creds@1.0.0:\n    resolution: {tarball: 'https://u:pw@registry.example.com/c.tgz', integrity: sha512-bad}\n" +
		"  inurl@1.0.0:\n    resolution: {tarball: 'https://registry.example.com/" + token + "/c.tgz'}\n"
	result := parsePnpm([]byte(data))
	if result.Dropped != 3 || result.DroppedValues != 3 || len(result.Entries) != 2 {
		t.Errorf("result = %+v, want 3 entries and 3 values dropped, 2 listed", result)
	}
	var many strings.Builder
	many.WriteString("lockfileVersion: '9.0'\npackages:\n")
	for index := range maxEntriesPerFile + 5 {
		many.WriteString("  p" + strconv.Itoa(index) + "@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n")
	}
	result = parsePnpm([]byte(many.String()))
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("truncated = %v with %d entries", result.Truncated, len(result.Entries))
	}
}

func TestSplitLockKey(t *testing.T) {
	for key, want := range map[string][2]string{
		"lodash@4.17.21":                    {"lodash", "4.17.21"},
		"/lodash@4.17.21":                   {"lodash", "4.17.21"},
		"/lodash/4.17.21":                   {"lodash", "4.17.21"},
		"@scope/pkg@1.0.0":                  {"@scope/pkg", "1.0.0"},
		"/@scope/pkg@1.0.0(react@18.2.0)":   {"@scope/pkg", "1.0.0"},
		"/@scope/pkg/1.0.0_react@18.2.0":    {"@scope/pkg", "1.0.0"},
		"/a@1.0.0-beta.1(b@2.0.0)(c@3.0.0)": {"a", "1.0.0-beta.1"},
		"a@https://example.com/a.tgz":       {"a", "https://example.com/a.tgz"},
		"@scope":                            {"@scope", ""},
		"plain":                             {"plain", ""},
	} {
		if name, version := splitLockKey(key); name != want[0] || version != want[1] {
			t.Errorf("splitLockKey(%q) = %q, %q, want %q, %q", key, name, version, want[0], want[1])
		}
	}
}

var yarnClassic = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@scope/pkg@^1.0.0", "@scope/pkg@^1.1.0":
  version "1.2.0"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.2.0.tgz#0123456789abcdef0123456789abcdef01234567"
  integrity ` + integrityA + `
  dependencies:
    lodash "^4.17.0"
    "@other/x" "^1"

alias@npm:real@^1.0.0:
  version "1.0.5"
  resolved "https://registry.yarnpkg.com/real/-/real-1.0.5.tgz#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  integrity ` + integrityB + `

lodash@^4.17.0:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c"
  integrity sha1-Z5WRxWTDv/quhFTPCz3zcMPWkRw=

old@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/old/-/old-1.0.0.tgz#bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

"local@file:../local":
  version "1.0.0"

"gitdep@git+ssh://git@github.com/o/r.git#abc":
  version "0.2.0"
  resolved "git+ssh://git@github.com/o/r.git#abc"
`

func TestParseYarnClassic(t *testing.T) {
	result := parseYarn([]byte(yarnClassic))
	clean(t, result)
	want := []string{
		"@scope/pkg@1.2.0 -/- remote registry.yarnpkg.com ++",
		"gitdep@0.2.0 -/- git github.com -",
		"local@1.0.0 -/- local - -",
		"lodash@4.17.21 -/- remote registry.yarnpkg.com ++",
		"old@1.0.0 -/- remote registry.yarnpkg.com -",
		"real@1.0.5 -/- remote registry.yarnpkg.com ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if len(result.Entries) == 0 {
		t.Fatal("no entries")
	}
	if result.Entries[0].LockfileVersion != "1" {
		t.Errorf("lockfile version = %q", result.Entries[0].LockfileVersion)
	}
}

var yarnBerry = `# This file is generated by running "yarn install" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 8
  cacheKey: 10c0

"@scope/pkg@npm:^1.0.0":
  version: 1.2.0
  resolution: "@scope/pkg@npm:1.2.0"
  dependencies:
    lodash: "npm:^4.17.0"
  checksum: 10c0/0123456789abcdef
  languageName: node
  linkType: hard

"alias@npm:real@^1.0.0":
  version: 1.0.5
  resolution: "real@npm:1.0.5"
  checksum: 10c0/aaaa
  languageName: node
  linkType: hard

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    "@scope/pkg": "npm:^1.0.0"
    alias: "npm:real@^1.0.0"
    typescript: "patch:typescript@npm%3A^5.0.0#optional!builtin<compat/typescript>"
  languageName: unknown
  linkType: soft

"lodash@npm:^4.17.0, lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  checksum: 10c0/bbbb
  languageName: node
  linkType: hard

"typescript@patch:typescript@npm%3A^5.0.0#optional!builtin<compat/typescript>":
  version: 5.3.3
  resolution: "typescript@patch:typescript@npm%3A5.3.3#optional!builtin<compat/typescript>::version=5.3.3&hash=e012d7"
  languageName: node
  linkType: hard

"gitdep@https://github.com/o/r.git#commit=abc":
  version: 0.2.0
  resolution: "gitdep@https://github.com/o/r.git#commit=abc"
  languageName: node
  linkType: hard

"local@portal:../local::locator=app%40workspace%3A.":
  version: 1.0.0
  resolution: "local@portal:../local::locator=app%40workspace%3A."
  languageName: node
  linkType: soft

"tarball@https://example.com/t.tgz":
  version: 3.0.0
  resolution: "tarball@https://example.com/t.tgz"
  checksum: 10c0/cccc
  languageName: node
  linkType: hard
`

func TestParseYarnBerry(t *testing.T) {
	result := parseYarn([]byte(yarnBerry))
	clean(t, result)
	want := []string{
		"@scope/pkg@1.2.0 direct_root/- remote - +",
		"gitdep@0.2.0 indirect/- git github.com -",
		"local@1.0.0 indirect/- local - -",
		"lodash@4.17.21 indirect/- remote - +",
		"real@1.0.5 direct_root/- remote - +",
		"tarball@3.0.0 indirect/- remote example.com +",
		"typescript@5.3.3 direct_root/- - - -",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if len(result.Entries) == 0 {
		t.Fatal("no entries")
	}
	if result.Entries[0].LockfileVersion != "8" {
		t.Errorf("lockfile version = %q", result.Entries[0].LockfileVersion)
	}
	for _, entry := range result.Entries {
		if entry.Integrity != "" {
			t.Errorf("a Berry cache checksum was reported as integrity: %+v", entry)
		}
	}
}

// TestParseYarnBerryExplicitKeyHeader: Berry's stringifySyml writes a header longer than 1,024
// characters as `? header` with `:` alone on the next line. Such a header is read like any other,
// and a `? header` that no `:` line follows is malformed at the header, as is one in Classic.
func TestParseYarnBerryExplicitKeyHeader(t *testing.T) {
	var descriptors []string
	for index := range 60 {
		descriptors = append(descriptors, "lodash@npm:^4.17."+strconv.Itoa(index))
	}
	header := `"` + strings.Join(descriptors, ", ") + `"`
	if len(header) <= 1024 {
		t.Fatalf("header is %d characters, want over 1,024", len(header))
	}
	data := "__metadata:\n  version: 8\n\n" +
		"\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
		"  dependencies:\n    lodash: \"npm:^4.17.59\"\n\n" +
		"? " + header + "\n:\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n\n" +
		"\"other@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"other@npm:1.0.0\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"lodash@4.17.21 direct_root/- remote - -", "other@1.0.0 indirect/- remote - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"berry, fields without the colon line": {"__metadata:\n  version: 8\n\n? " + header +
			"\n  version: 4.17.21\n", 4},
		"berry, at the end of the file": {"__metadata:\n  version: 8\n\n? " + header + "\n", 4},
		"berry, another header after it": {"__metadata:\n  version: 8\n\n? " + header +
			"\n\"other@npm:^1.0.0\":\n  version: 1.0.0\n", 4},
		"classic": {"# yarn lockfile v1\n\n? " + header + "\n:\n  version \"4.17.21\"\n", 3},
	} {
		if result := parseYarn([]byte(testCase.data)); !result.Malformed ||
			result.ErrorLine != testCase.line || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed at line %d", name, result, testCase.line)
		}
	}
}

func TestParseYarnBerryRootWorkspaceAndIndirect(t *testing.T) {
	// both is declared by the root and by a member, so the root wins.
	data := `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    both: "npm:^1.0.0"
    root-dep: "npm:^1.0.0"

"lib@workspace:packages/lib":
  version: 0.0.0-use.local
  resolution: "lib@workspace:packages/lib"
  dependencies:
    both: "npm:^1.0.0"
    member-dep: "npm:^1.0.0"

"both@npm:^1.0.0":
  version: 1.0.0
  resolution: "both@npm:1.0.0"

"member-dep@npm:^1.0.0":
  version: 1.0.0
  resolution: "member-dep@npm:1.0.0"

"root-dep@npm:^1.0.0":
  version: 1.0.0
  resolution: "root-dep@npm:1.0.0"

"transitive@npm:^1.0.0":
  version: 1.0.0
  resolution: "transitive@npm:1.0.0"
`
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{
		"both@1.0.0 direct_root/- remote - -",
		"member-dep@1.0.0 direct_workspace/- remote - -",
		"root-dep@1.0.0 direct_root/- remote - -",
		"transitive@1.0.0 indirect/- remote - -",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseYarnBerryLocatorBinding: Yarn appends `::locator=` to a header's range with a relative
// path, naming the workspace the path is relative to, and the declaration of the range does not
// include it. The declared portal, link and patch are direct. A range with another parameter after
// the locator is compared in full, so the one declared without it stays indirect.
func TestParseYarnBerryLocatorBinding(t *testing.T) {
	data := `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    portal-dep: "portal:../portal-dep"
    patched: "patch:patched@npm%3A1.0.0#./patches/patched.patch"
    other: "portal:../other"

"lib@workspace:packages/lib":
  version: 0.0.0-use.local
  resolution: "lib@workspace:packages/lib"
  dependencies:
    link-dep: "link:../link-dep"

"portal-dep@portal:../portal-dep::locator=app%40workspace%3A.":
  version: 1.0.0
  resolution: "portal-dep@portal:../portal-dep::locator=app%40workspace%3A."

"link-dep@link:../link-dep::locator=lib%40workspace%3Apackages%2Flib":
  version: 2.0.0
  resolution: "link-dep@link:../link-dep::locator=lib%40workspace%3Apackages%2Flib"

"patched@patch:patched@npm%3A1.0.0#./patches/patched.patch::locator=app%40workspace%3A.":
  version: 1.0.0
  resolution: "patched@patch:patched@npm%3A1.0.0#./patches/patched.patch::version=1.0.0&hash=abc123&locator=app%40workspace%3A."

"other@portal:../other::locator=app%40workspace%3A.&extra=1":
  version: 3.0.0
  resolution: "other@portal:../other::locator=app%40workspace%3A.&extra=1"
`
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{
		"link-dep@2.0.0 direct_workspace/- local - -",
		"other@3.0.0 indirect/- local - -",
		"patched@1.0.0 direct_root/- - - -",
		"portal-dep@1.0.0 direct_root/- local - -",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseYarnBerryHeaderDecodedWhole: Berry's stringifySyml writes a quoted header as one JSON
// string, so a `\"` in a portal's path is decoded before the list is split, as the workspace's
// declaration of it is, and the portal is direct_root. The layout is Yarn 4.0.2's. A decoded list
// is still split at each comma and space.
func TestParseYarnBerryHeaderDecodedWhole(t *testing.T) {
	data := `__metadata:
  version: 8
  cacheKey: 10c0

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    foo: "portal:../foo\"bar"
    plain: "portal:../plain\\x"
  languageName: unknown
  linkType: soft

"foo@portal:../foo\"bar::locator=app%40workspace%3A.":
  version: 0.0.0-use.local
  resolution: "foo@portal:../foo\"bar::locator=app%40workspace%3A."
  languageName: node
  linkType: soft

"plain@portal:../plain::locator=app%40workspace%3A., plain@portal:../plain\\x::locator=app%40workspace%3A.":
  version: 1.0.0
  resolution: "plain@portal:../plain::locator=app%40workspace%3A."
  languageName: node
  linkType: soft
`
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"foo@0.0.0-use.local direct_root/- local - -", "plain@1.0.0 direct_root/- local - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestSplitLocator(t *testing.T) {
	for spec, want := range map[string][2]string{
		"portal:../foo::locator=app%40workspace%3A.": {"portal:../foo", "app@workspace:."},
		"portal:../foo": {"portal:../foo", ""},
		"npm:1.0.0::__archiveUrl=https%3A%2F%2Fexample.com": {"npm:1.0.0::__archiveUrl=https%3A%2F%2Fexample.com", ""},
		"portal:../foo::locator=app%40workspace%3A.&x=1":    {"portal:../foo::locator=app%40workspace%3A.&x=1", ""},
		"portal:../foo::locator=app%4":                      {"portal:../foo::locator=app%4", ""},
	} {
		if base, locator := splitLocator(spec); base != want[0] || locator != want[1] {
			t.Errorf("splitLocator(%q) = %q, %q, want %q", spec, base, locator, want)
		}
	}
}

func TestParseYarnTwoSourcesAreTwoEntries(t *testing.T) {
	berry := `__metadata:
  version: 8

"a@npm:^1.0.0":
  version: 1.0.0
  resolution: "a@npm:1.0.0"

"a@https://example.com/a.tgz":
  version: 1.0.0
  resolution: "a@https://example.com/a.tgz"
`
	result := parseYarn([]byte(berry))
	clean(t, result)
	want := []string{"a@1.0.0 -/- remote - -", "a@1.0.0 -/- remote example.com -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("berry entries = %q, want %q", got, want)
	}
	classic := "# yarn lockfile v1\n\n" +
		"a@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n\n" +
		"\"a@https://example.com/a.tgz\":\n  version \"1.0.0\"\n  resolved \"https://example.com/a.tgz\"\n"
	result = parseYarn([]byte(classic))
	clean(t, result)
	want = []string{"a@1.0.0 -/- remote example.com -", "a@1.0.0 -/- remote registry.yarnpkg.com -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("classic entries = %q, want %q", got, want)
	}
}

func TestParseYarnMalformedAndDrops(t *testing.T) {
	for name, data := range map[string]string{
		"neither marker":         "lodash@^4:\n  version \"4.0.0\"\n",
		"berry version":          "__metadata:\n  cacheKey: 10c0\n",
		"classic marker v10":     "# yarn lockfile v10\n\nlodash@^4:\n  version \"4.0.0\"\n",
		"classic marker trailed": "# yarn lockfile v1 extra\n\nlodash@^4:\n  version \"4.0.0\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			if result := parseYarn([]byte(data)); !result.Malformed || len(result.Entries) != 0 {
				t.Errorf("result = %+v, want malformed", result)
			}
		})
	}
	// A line at column 0 that does not end with a colon, such as a header cut short, is malformed.
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"classic, truncated header": {"# yarn lockfile v1\n\nlodash@^4:\n  version \"4.0.0\"\n\n\"left-pad@^1\n  version \"1.0.0\"\n", 6},
		"berry, stray text":         {"__metadata:\n  version: 8\n\nstray\n", 4},
	} {
		if result := parseYarn([]byte(testCase.data)); !result.Malformed || result.ErrorLine != testCase.line ||
			len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed at line %d", name, result, testCase.line)
		}
	}
	for name, data := range map[string]string{"empty": "", "comments only": "# yarn lockfile v1\n\n",
		"a marker ending in CRLF":                  "# yarn lockfile v1\r\n\r\nx@^1:\r\n  version \"1.0.0\"\r\n",
		"comments and blank lines between entries": "# yarn lockfile v1\n\n# a\nx@^1:\n  version \"1.0.0\"\n\n# b\n\n"} {
		if result := parseYarn([]byte(data)); result.Malformed || result.Dropped != 0 {
			t.Errorf("%s: %+v, want a clean lockfile", name, result)
		}
	}
	token := "ghp_" + strings.Repeat("A1b2", 9)
	data := "# yarn lockfile v1\n\n" +
		"noversion@^1:\n  resolved \"https://registry.yarnpkg.com/x.tgz\"\n\n" +
		"\"@\":\n  version \"1.0.0\"\n\n" +
		token + "@^1:\n  version \"1.0.0\"\n\n" +
		"ok@^1:\n  version \"1.0.0\"\n  resolved \"https://u:pw@registry.yarnpkg.com/ok.tgz\"\n  integrity sha512-bad\n"
	result := parseYarn([]byte(data))
	if result.Dropped != 3 || result.DroppedValues != 2 || len(result.Entries) != 1 {
		t.Errorf("result = %+v, want 3 dropped, 2 values dropped and 1 listed", result)
	}
	var many strings.Builder
	many.WriteString("# yarn lockfile v1\n\n")
	for index := range maxEntriesPerFile + 5 {
		many.WriteString("p" + strconv.Itoa(index) + "@^1:\n  version \"1.0.0\"\n\n")
	}
	result = parseYarn([]byte(many.String()))
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("truncated = %v with %d entries", result.Truncated, len(result.Entries))
	}
}

func TestParseYarnCapCountsArtifacts(t *testing.T) {
	// One name and version from many hosts is many artifacts, and the same source repeated is one.
	var many strings.Builder
	many.WriteString("# yarn lockfile v1\n\n")
	for index := range maxEntriesPerFile + 5 {
		many.WriteString("a@^" + strconv.Itoa(index) + ":\n  version \"1.0.0\"\n  resolved \"https://h" +
			strconv.Itoa(index) + ".example.com/a.tgz\"\n\n")
	}
	result := parseYarn([]byte(many.String()))
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("truncated = %v with %d entries", result.Truncated, len(result.Entries))
	}
	many.Reset()
	many.WriteString("# yarn lockfile v1\n\n")
	for index := range maxEntriesPerFile + 5 {
		many.WriteString("a@^" + strconv.Itoa(index) + ":\n  version \"1.0.0\"\n\n")
	}
	result = parseYarn([]byte(many.String()))
	if result.Truncated || len(result.Entries) != 1 {
		t.Errorf("truncated = %v with %d entries, want one", result.Truncated, len(result.Entries))
	}
}

func TestParseYarnBerryWithoutWorkspaceSaysNothingAboutRelationship(t *testing.T) {
	data := "__metadata:\n  version: 6\n\n\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"a@1.0.0 -/- remote - -"}) {
		t.Errorf("entries = %q", got)
	}
}

var bunFixture = `{
  // bun.lock is JSONC
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": {"lodash": "^4.17.21", "@scope/pkg": "^1.0.0", "alias": "npm:real@^1.0.0"},
      "devDependencies": {"typescript": "^5.0.0"},
    },
    "packages/lib": {"name": "lib", "dependencies": {"left-pad": "^1.3.0"}},
  },
  "packages": {
    "lodash": ["lodash@4.17.21", "", {}, "` + integrityA + `"],
    "@scope/pkg": ["@scope/pkg@1.0.0", "https://npm.corp.example.com/", {"dependencies": {"x": "^1"}}, "` + integrityB + `"],
    "typescript": ["typescript@5.3.3", "", {"bin": {"tsc": "bin/tsc"}}, "` + integrityC + `"],
    "lib": ["lib@workspace:packages/lib"],
    "alias": ["real@1.0.0", "", {}, "` + integrityA + `"],
    "lodash/inner": ["inner@0.1.0", "", {}, "` + integrityB + `"],
    "left-pad": ["left-pad@1.3.0", "", {}, ""],
    "gitdep": ["gitdep@github:o/r#abcdef", {}, "o-r-abcdef"],
    "localdep": ["localdep@file:../x", {}],
    "tarball": ["tarball@https://example.com/t.tgz", {}],
  }
}`

func TestParseBun(t *testing.T) {
	result := parseBun([]byte(bunFixture))
	// The git, path and tarball entries record no semantic version, so they are skipped and not
	// counted.
	clean(t, result)
	want := []string{
		"@scope/pkg@1.0.0 direct_root/prod remote npm.corp.example.com ++",
		"inner@0.1.0 indirect/- remote - ++",
		"left-pad@1.3.0 direct_workspace/prod remote - -",
		"lodash@4.17.21 direct_root/prod remote - ++",
		"real@1.0.0 direct_root/prod remote - ++",
		"typescript@5.3.3 direct_root/dev remote - ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if len(result.Entries) == 0 {
		t.Fatal("no entries")
	}
	if result.Entries[0].LockfileVersion != "1" {
		t.Errorf("lockfile version = %q", result.Entries[0].LockfileVersion)
	}
}

func TestParseBunAliasForms(t *testing.T) {
	data := `{"lockfileVersion": 0, "workspaces": {"": {"dependencies": {"a": "npm:b@^1"}}},
	  "packages": {"a": ["a@npm:b@1.2.3", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"b@1.2.3 direct_root/prod remote - ++"}) {
		t.Errorf("entries = %q", got)
	}
}

func TestParseBunRootWorkspaceAndIndirect(t *testing.T) {
	// both is declared by the root and by a member, so the root wins.
	data := `{"lockfileVersion": 1, "workspaces": {
	  "": {"dependencies": {"both": "^1", "root-dep": "^1"}},
	  "packages/lib": {"dependencies": {"both": "^1", "member-dep": "^1"}}},
	  "packages": {
	    "both": ["both@1.0.0", "", {}, "` + integrityA + `"],
	    "member-dep": ["member-dep@1.0.0", "", {}, "` + integrityA + `"],
	    "root-dep": ["root-dep@1.0.0", "", {}, "` + integrityA + `"],
	    "transitive": ["transitive@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	want := []string{
		"both@1.0.0 direct_root/prod remote - ++",
		"member-dep@1.0.0 direct_workspace/prod remote - ++",
		"root-dep@1.0.0 direct_root/prod remote - ++",
		"transitive@1.0.0 indirect/- remote - ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseBunUnresolvedOptionalDependencies: an optional dependency a workspace lists as
// unresolved, as Bun 1.4.4 and later write one the install did not resolve although the tree has
// another package of its name, makes that package nothing direct, and an unresolved list that is
// not an array of strings makes the file malformed, as Bun's reader refuses it.
func TestParseBunUnresolvedOptionalDependencies(t *testing.T) {
	lockfile := func(unresolved string) string {
		return `{"lockfileVersion": 2, "workspaces": {"": {"name": "app",
		  "dependencies": {"chokidar": "^2", "fsevents": "^1"},
		  "optionalDependencies": {"fsevents": "^2"}` + unresolved + `}},
		  "packages": {
		    "chokidar": ["chokidar@2.1.8", "", {"optionalDependencies": {"fsevents": "^1"}}, "` + integrityA + `"],
		    "fsevents": ["fsevents@1.2.13", "", {}, "` + integrityA + `"]}}`
	}
	result := parseBun([]byte(lockfile(`, "unresolved": ["fsevents"]`)))
	clean(t, result)
	want := []string{"chokidar@2.1.8 direct_root/prod remote - ++", "fsevents@1.2.13 direct_root/prod remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	data := strings.Replace(lockfile(`, "unresolved": ["fsevents"]`), `"fsevents": "^1"}`, `}`, 1)
	want = []string{"chokidar@2.1.8 direct_root/prod remote - ++", "fsevents@1.2.13 indirect/- remote - ++"}
	if got := briefs(parseBun([]byte(data))); !reflect.DeepEqual(got, want) {
		t.Errorf("only optional: entries = %q, want %q", got, want)
	}
	for _, unresolved := range []string{`, "unresolved": null`, `, "unresolved": "fsevents"`, `, "unresolved": [1]`} {
		if result := parseBun([]byte(lockfile(unresolved))); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", unresolved, result)
		}
	}
}

func TestParseBunTwoSourcesAreTwoEntries(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "^1"}}},
	  "packages": {
	    "a": ["a@1.0.0", "", {}, "` + integrityA + `"],
	    "b/a": ["a@1.0.0", "https://npm.corp.example.com/", {}, "` + integrityA + `"],
	    "c/a": ["a@1.0.0", "", {}, "` + integrityB + `"],
	    "d/a": ["a@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	want := []string{
		"a@1.0.0 direct_root/prod remote - ++",
		"a@1.0.0 indirect/- remote - ++",
		"a@1.0.0 indirect/- remote npm.corp.example.com ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestParseBunMalformedAndUnsupported(t *testing.T) {
	for name, data := range map[string]string{
		"unterminated comment": `{"lockfileVersion": 1, /* never closed`,
		"truncated":            `{"lockfileVersion": 1, "packages": {`,
		"a wrong type":         `{"lockfileVersion": "1"}`,
		"empty":                "",
	} {
		t.Run(name, func(t *testing.T) {
			if result := parseBun([]byte(data)); !result.Malformed || len(result.Entries) != 0 {
				t.Errorf("result = %+v, want malformed", result)
			}
		})
	}
	if result := parseBun([]byte(`{"lockfileVersion": 4}`)); !result.Unsupported {
		t.Errorf("lockfileVersion 4: %+v, want unsupported", result)
	}
	if result := parseBun([]byte("\xef\xbb\xbf" + `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {}}`)); result.Malformed {
		t.Errorf("a byte-order mark: %+v", result)
	}
}

func TestParseBunDropsAndCaps(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
	  "notarray": "x",
	  "empty": [],
	  "numeric": [1],
	  "badname": ["bad name@1.0.0"],
	  "token": ["` + token + `@1.0.0"],
	  "long": ["` + strings.Repeat("a", maxNameLen+1) + `@1.0.0"],
	  "creds": ["creds@1.0.0", "https://u:pw@npm.example.com/", {}, "sha512-bad"],
	  "ok": ["ok@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	if result.Dropped != 6 || result.DroppedValues != 2 || len(result.Entries) != 2 {
		t.Errorf("result = %+v, want 6 dropped, 2 values dropped and 2 listed", result)
	}
	var many strings.Builder
	many.WriteString(`{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {`)
	for index := range maxEntriesPerFile + 5 {
		if index > 0 {
			many.WriteString(",")
		}
		many.WriteString(`"p` + strconv.Itoa(index) + `": ["p` + strconv.Itoa(index) + `@1.0.0", "", {}, ""]`)
	}
	many.WriteString("}}")
	result = parseBun([]byte(many.String()))
	if !result.Truncated || len(result.Entries) != maxEntriesPerFile {
		t.Errorf("truncated = %v with %d entries", result.Truncated, len(result.Entries))
	}
}

func TestResolvedInfo(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	for _, testCase := range []struct {
		name, raw  string
		kind, host string
		ok         bool
	}{
		{"empty", "", "", "", true},
		{"registry", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", kindRemote, "registry.npmjs.org", true},
		{"uppercase scheme with fragment", "HTTPS://registry.npmjs.org/a.tgz#sha", kindRemote,
			"registry.npmjs.org", true},
		// A host is reported as written or not at all, never lowercased, and the kind is kept.
		{"mixed case host", "https://Registry.NPMJS.org/a.tgz", kindRemote, "", false},
		{"uppercase host", "https://Registry.Example.COM/a/-/a-1.0.0.tgz", kindRemote, "", false},
		{"IPv4 host", "http://192.0.2.10:4873/a/-/a-1.0.0.tgz", kindRemote, "192.0.2.10:4873", true},
		{"port", "http://npm.corp.example.com:4873/a.tgz", kindRemote, "npm.corp.example.com:4873", true},
		{"scoped path", "https://registry.corp.example.com/@scope/pkg/-/pkg-1.0.0.tgz", kindRemote,
			"registry.corp.example.com", true},
		{"token in userinfo", "https://" + token + "@registry.corp.example.com/a.tgz", kindRemote,
			"registry.corp.example.com", false},
		{"user and password", "https://user:hunter2@registry.corp.example.com/a.tgz", kindRemote,
			"registry.corp.example.com", false},
		{"user only", "https://deploy@registry.corp.example.com/a.tgz", kindRemote,
			"registry.corp.example.com", false},
		{"token query", "https://registry.corp.example.com/a.tgz?token=abc", kindRemote,
			"registry.corp.example.com", false},
		{"empty query", "https://registry.corp.example.com/a.tgz?", kindRemote,
			"registry.corp.example.com", false},
		{"password in query", "https://registry.corp.example.com/a.tgz?x=--password=hunter2", kindRemote,
			"registry.corp.example.com", false},
		{"fragment", "https://registry.corp.example.com/a.tgz#sha1-abc", kindRemote,
			"registry.corp.example.com", true},
		{"git+https", "git+https://github.com/o/r.git#abc", kindGit, "github.com", true},
		{"git+ssh with git user", "git+ssh://git@github.com/o/r.git#abc", kindGit, "github.com", true},
		{"git+ssh with port", "git+ssh://git@git.corp.example.com:7999/o/r.git", kindGit,
			"git.corp.example.com:7999", true},
		{"git+https with credentials", "git+https://x-access-token:abc@github.com/o/r.git", kindGit,
			"github.com", false},
		{"git scheme", "git://github.com/o/r.git", kindGit, "github.com", true},
		{"scp style", "git@github.com:o/r.git", kindGit, "github.com", true},
		{"scp style mixed case host", "git@GitHub.com:o/r.git", kindGit, "", false},
		{"scp style with fragment", "git@github.com:o/r.git#abc", kindGit, "github.com", true},
		{"github shortcut", "github:o/r#abc", kindGit, "github.com", true},
		{"gitlab shortcut", "gitlab:o/r", kindGit, "gitlab.com", true},
		{"shortcut with query", "github:o/r?token=abc", kindGit, "github.com", false},
		{"file", "file:../x", kindLocal, "", true},
		{"link", "link:../x", kindLocal, "", true},
		{"portal", "portal:../x", kindLocal, "", true},
		{"file with token", "file:../" + token, kindLocal, "", false},
		{"alias", "npm:other@^1", "", "", true},
		{"unknown scheme", "exec:./gen.js", "", "", true},
		{"token in path", "https://registry.corp.example.com/" + token + "/a.tgz", kindRemote,
			"registry.corp.example.com", false},
		// The broad check reads only the userinfo and the query: a path is never reported, and a
		// package name such as sk-design-system-components is not a credential.
		{"secret assignment in path", "https://registry.corp.example.com/--password=hunter2/a.tgz",
			kindRemote, "registry.corp.example.com", true},
		{"package name like a key in path", "https://registry.npmjs.org/sk-design-system-components/-/" +
			"sk-design-system-components-1.0.0.tgz", kindRemote, "registry.npmjs.org", true},
		{"broad format in userinfo", "git+ssh://git:sk-" + strings.Repeat("a", 24) + "@github.com/o/r.git",
			kindGit, "github.com", false},
		{"path escaped", "https://registry.corp.example.com/a\"b.tgz", kindRemote,
			"registry.corp.example.com", true},
		{"IPv6 literal", "https://[::1]/a.tgz", kindRemote, "", false},
		{"IPv6 literal with port", "https://[2001:db8::1]:8443/a.tgz", kindRemote, "", false},
		{"no host", "https:///a.tgz", kindRemote, "", false},
		{"space in host", "https://exa mple.com/a.tgz", "", "", false},
		{"token in host", "https://" + token + ".example.com/a.tgz", kindRemote, "", false},
		{"overlong", "https://registry.corp.example.com/" + strings.Repeat("a", maxResolvedLen) + ".tgz",
			"", "", false},
		{"overlong host", "https://" + strings.Repeat("a", maxHostLen) + ".com/a.tgz", kindRemote, "", false},
	} {
		resolved, ok := resolvedInfo(testCase.raw)
		want := resolution{Kind: testCase.kind, Host: testCase.host}
		if resolved != want || ok != testCase.ok {
			t.Errorf("%s: resolvedInfo(%q) = %+v, %v, want %+v, %v", testCase.name, testCase.raw, resolved,
				ok, want, testCase.ok)
		}
	}
}

func TestValidIntegrity(t *testing.T) {
	sha256Record := "sha256-" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	sha384Record := "sha384-" + base64.StdEncoding.EncodeToString(make([]byte, 48))
	for record, want := range map[string]bool{
		integrityA:                           true,
		sri("sha1", "a"):                     true,
		sha256Record:                         true,
		sha384Record:                         true,
		"":                                   false,
		"sha512-":                            false,
		"sha512-short":                       false,
		"md5-" + sha256Record[7:]:            false,
		"sha256-" + sha384Record[7:]:         false,
		integrityA + "?opt":                  false,
		integrityA + " " + integrityB:        false,
		"sha512-" + strings.Repeat("A", 200): false,
		// Padding bits must be zero, so a digest has one spelling.
		"sha256-" + sha256Record[7:len(sha256Record)-2] + "B=": false,
		// The base64 decoder skips carriage returns and newlines, so a record with a line break
		// decodes to the right length and is refused because it is not its digest's encoding.
		integrityA[:20] + "\n" + integrityA[20:]: false,
		integrityA + "\r\n":                      false,
		// Canonical base64 of a 64-byte digest that contains an AWS access key id.
		"sha512-AKIAIOSFODNN7EXAMPLE" + strings.Repeat("A", 64) + "AA==": false,
	} {
		if got := validIntegrity(record); got != want {
			t.Errorf("validIntegrity(%q) = %v, want %v", record, got, want)
		}
	}
}

func TestNameAndVersionGrammar(t *testing.T) {
	for name, want := range map[string]bool{
		"lodash": true, "@scope/pkg": true, "JSONStream": true, "a.b_c-d~e": true, "@a/b.js": true,
		"": false, "@scope": false, "@scope/": false, "a b": false, "-a": false, "_a": false, ".a": false,
		"a/b": false, "@a/b/c": false, "a;b": false, "a\nb": false, "../a": false,
		"ghp_" + strings.Repeat("A1b2", 9): false,
		strings.Repeat("a", maxNameLen):    true, strings.Repeat("a", maxNameLen+1): false,
	} {
		if got := validName(name); got != want {
			t.Errorf("validName(%q) = %v, want %v", name, got, want)
		}
	}
	for version, want := range map[string]bool{
		"1.0.0": true, "0.0.0": true, "1.2.3-beta.1": true, "1.2.3+build.5": true, "1.2.3-rc.1+b": true,
		"": false, "1.0": false, "v1.0.0": false, "01.0.0": false, "^1.0.0": false, "1.0.0 ": false,
		"github:o/r": false, "file:../x": false, "1.0.0-glpat-" + strings.Repeat("x", 24): false,
		// Each numeric part must fit a uint64.
		"18446744073709551615.0.0": true, "18446744073709551616.0.0": false,
		"1.18446744073709551616.0": false, "1.0.99999999999999999999": false,
		// A numeric pre-release identifier has no leading zero, and a build identifier may.
		"1.0.0-01": false, "1.0.0-0": true, "1.0.0-rc.01": false, "1.0.0-0a": true, "1.0.0-00a": true,
		"1.0.0+01": true, "1.0.0-0+007": true,
	} {
		if got := validVersion(version); got != want {
			t.Errorf("validVersion(%q) = %v, want %v", version, got, want)
		}
	}
}

// installScripts maps each entry's name@version to its install-script mark, "-" for none.
func installScripts(result parseResult) map[string]string {
	marks := make(map[string]string, len(result.Entries))
	for _, entry := range result.Entries {
		mark := entry.InstallScript
		if mark == "" {
			mark = "-"
		}
		marks[entry.Name+"@"+entry.Version] = mark
	}
	return marks
}

// TestInstallScriptMarks covers the three states: 1 and 0 where the format records the mark,
// writing it only when true, and empty where it does not. Bun gives 1 or empty, because some Bun
// versions never write the mark.
func TestInstallScriptMarks(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		parse func([]byte) parseResult
		data  string
		want  map[string]string
	}{
		{"npm version 3", parseNPM, `{"lockfileVersion": 3, "packages": {"": {},
		  "node_modules/esbuild": {"version": "0.19.0", "hasInstallScript": true},
		  "node_modules/lodash": {"version": "4.17.21"}}}`,
			map[string]string{"esbuild@0.19.0": "1", "lodash@4.17.21": "0"}},
		{"npm version 2", parseNPM, `{"lockfileVersion": 2, "packages": {"": {},
		  "node_modules/fsevents": {"version": "2.3.3", "optional": true, "hasInstallScript": true}},
		  "dependencies": {"fsevents": {"version": "2.3.3"}}}`,
			map[string]string{"fsevents@2.3.3": "1"}},
		{"npm version 1", parseNPM, `{"lockfileVersion": 1, "dependencies": {
		  "esbuild": {"version": "0.19.0", "hasInstallScript": true}}}`,
			map[string]string{"esbuild@0.19.0": "-"}},
		{"a merged npm package marked at one place", parseNPM, `{"lockfileVersion": 3, "packages": {"": {},
		  "node_modules/a": {"version": "1.0.0"},
		  "node_modules/b/node_modules/a": {"version": "1.0.0", "hasInstallScript": true}}}`,
			map[string]string{"a@1.0.0": "1"}},
		{"pnpm 6.0", parsePnpm, "lockfileVersion: '6.0'\n\npackages:\n\n" +
			"  /esbuild@0.19.0:\n    resolution: {integrity: " + integrityA + "}\n    requiresBuild: true\n    dev: false\n\n" +
			"  /lodash@4.17.21:\n    resolution: {integrity: " + integrityB + "}\n    dev: false\n",
			map[string]string{"esbuild@0.19.0": "1", "lodash@4.17.21": "0"}},
		{"pnpm 5.4", parsePnpm, "lockfileVersion: 5.4\n\npackages:\n\n" +
			"  /esbuild/0.19.0:\n    resolution: {integrity: " + integrityA + "}\n    requiresBuild: true\n",
			map[string]string{"esbuild@0.19.0": "1"}},
		{"pnpm 9.0", parsePnpm, "lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  esbuild@0.19.0:\n    resolution: {integrity: " + integrityA + "}\n    requiresBuild: true\n",
			map[string]string{"esbuild@0.19.0": "-"}},
		{"Yarn Classic", parseYarn, "# yarn lockfile v1\n\nesbuild@^0.19.0:\n  version \"0.19.0\"\n",
			map[string]string{"esbuild@0.19.0": "-"}},
		{"Yarn Berry", parseYarn, "__metadata:\n  version: 8\n\n\"esbuild@npm:^0.19.0\":\n" +
			"  version: 0.19.0\n  resolution: \"esbuild@npm:0.19.0\"\n",
			map[string]string{"esbuild@0.19.0": "-"}},
		{"Bun", parseBun, `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
		  "esbuild": ["esbuild@0.19.0", "", {"optionalDependencies": {"x": "1"}, "hasInstallScript": true}, "` + integrityA + `"],
		  "lodash": ["lodash@4.17.21", "", {}, "` + integrityB + `"],
		  "bad": ["bad@1.0.0", "", {"hasInstallScript": "yes"}, "` + integrityC + `"],
		  "unmarked": ["unmarked@1.0.0", "", {"hasInstallScript": false}, "` + integrityA + `"]}}`,
			map[string]string{"esbuild@0.19.0": "1", "lodash@4.17.21": "-", "bad@1.0.0": "-",
				"unmarked@1.0.0": "-"}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result := testCase.parse([]byte(testCase.data))
			clean(t, result)
			if got := installScripts(result); !reflect.DeepEqual(got, testCase.want) {
				t.Errorf("install-script marks = %v, want %v", got, testCase.want)
			}
		})
	}
}

// TestParseYarnBerryAliasAfterTheRealName covers a header listing several descriptors, where the
// workspace declares the alias that comes second.
func TestParseYarnBerryAliasAfterTheRealName(t *testing.T) {
	data := `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    my-lodash: "npm:lodash@^4.17.21"

"lib@workspace:packages/lib":
  version: 0.0.0-use.local
  resolution: "lib@workspace:packages/lib"
  dependencies:
    other: "npm:helper@^1.0.0"

"lodash@npm:^4.17.21, my-lodash@npm:lodash@^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"

"helper@npm:^1.0.0, other@npm:helper@^1.0.0, third@npm:helper@^1.0.0":
  version: 1.0.0
  resolution: "helper@npm:1.0.0"
`
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"helper@1.0.0 direct_workspace/- remote - -", "lodash@4.17.21 direct_root/- remote - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseNPMVersion1Alias covers a version 1 entry keyed by its alias, whose row has the
// package it installs.
func TestParseNPMVersion1Alias(t *testing.T) {
	data := `{"lockfileVersion": 1, "dependencies": {
	  "my-abbrev": {"version": "npm:abbrev@1.1.1", "resolved": "https://registry.npmjs.org/abbrev/-/abbrev-1.1.1.tgz", "integrity": "` + integrityA + `"},
	  "scoped-alias": {"version": "npm:@scope/real@2.0.0"},
	  "broken-alias": {"version": "npm:abbrev"}}}`
	result := parseNPM([]byte(data))
	if result.Dropped != 1 || result.DroppedValues != 0 || result.Malformed {
		t.Errorf("result = %+v, want only the alias with no version dropped", result)
	}
	want := []string{"@scope/real@2.0.0 -/prod - - -", "abbrev@1.1.1 -/prod remote registry.npmjs.org ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseNPMVersion1Flags: npm 7 and later write devOptional and peer on a version 1 entry, as on
// version 2 and 3, and they set the dependency type the same way. A flag of another type drops the
// entry.
func TestParseNPMVersion1Flags(t *testing.T) {
	data := `{"lockfileVersion": 1, "dependencies": {
	  "a": {"version": "1.0.0", "devOptional": true},
	  "b": {"version": "1.0.0", "peer": true},
	  "c": {"version": "1.0.0", "dev": true, "peer": true},
	  "d": {"version": "1.0.0", "devOptional": "yes"}}}`
	result := parseNPM([]byte(data))
	if result.Dropped != 1 || result.Malformed {
		t.Errorf("result = %+v, want one dropped", result)
	}
	want := []string{"a@1.0.0 -/optional - - -", "b@1.0.0 -/peer - - -", "c@1.0.0 -/dev - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseNPMEntriesThatAreNotObjects: an entry value that is not an object, null included, is
// dropped and counted under node_modules and makes the file malformed elsewhere, and {} is an
// entry.
func TestParseNPMEntriesThatAreNotObjects(t *testing.T) {
	for _, value := range []string{"null", "[]", `"x"`, "1", "true"} {
		data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^1"}},
		  "node_modules/a": ` + value + `, "node_modules/b": {"version": "1.0.0"}}}`
		result := parseNPM([]byte(data))
		want := []string{"b@1.0.0 indirect/prod - - -"}
		if got := briefs(result); result.Malformed || result.Dropped != 1 || !reflect.DeepEqual(got, want) {
			t.Errorf("node_modules/a %s: entries = %q, dropped %d, malformed %v, want %q and one dropped",
				value, got, result.Dropped, result.Malformed, want)
		}
		for _, key := range []string{"", "packages/x"} {
			data := `{"lockfileVersion": 3, "packages": {"` + key + `": ` + value + `, "node_modules/b": {"version": "1.0.0"}}}`
			if result := parseNPM([]byte(data)); !result.Malformed {
				t.Errorf("%q %s: %+v, want malformed", key, value, result)
			}
		}
	}
	data := `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/b": {"version": "1.0.0"}}}`
	if result := parseNPM([]byte(data)); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("{}: %+v, want one entry", result)
	}
}

// TestJSONMembersWithEscapedKeys: a key written with escapes is decoded, so `"p\u0061ckages"` is
// the packages member and a key with an escaped quote keeps it.
func TestJSONMembersWithEscapedKeys(t *testing.T) {
	data := `{"lockfileVersion": 3, "p\u0061ckages": {"node_modules/\u0061": {"version": "1.0.0"}}}`
	if got := briefs(parseNPM([]byte(data))); !reflect.DeepEqual(got, []string{"a@1.0.0 -/prod - - -"}) {
		t.Errorf("entries = %q", got)
	}
	var keys []string
	jsonMembers([]byte(`{"a\"b": 1, "plain": 2}`), func(key string, _ []byte) bool {
		keys = append(keys, key)
		return true
	})
	if !reflect.DeepEqual(keys, []string{`a"b`, "plain"}) {
		t.Errorf("keys = %q", keys)
	}
}

// TestDroppedValuesAreCountedOncePerListedEntry covers a value dropped at several places of one
// artifact, and at a place past the per-file cap.
func TestDroppedValuesAreCountedOncePerListedEntry(t *testing.T) {
	// a@1.0.0 is at three places with the same location, which has a query, and a bad integrity:
	// one entry, one dropped location and one dropped integrity.
	data := `{"lockfileVersion": 3, "packages": {"": {},
	  "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.example.com/a.tgz?token=one", "integrity": "sha512-short"},
	  "node_modules/b/node_modules/a": {"version": "1.0.0", "resolved": "https://registry.example.com/a.tgz?token=one", "integrity": "sha512-short"},
	  "node_modules/c/node_modules/a": {"version": "1.0.0", "resolved": "https://registry.example.com/a.tgz?token=one", "integrity": "sha512-short"}}}`
	result := parseNPM([]byte(data))
	if len(result.Entries) != 1 || result.DroppedValues != 2 || result.Dropped != 0 {
		t.Errorf("result = %+v, want one entry and two dropped values", result)
	}

	// Past the cap, neither an entry nor a value is counted.
	var many strings.Builder
	many.WriteString(`{"lockfileVersion": 3, "packages": {`)
	for index := range maxEntriesPerFile {
		many.WriteString(`"node_modules/p` + fmt.Sprintf("%05d", index) + `": {"version": "1.0.0"},`)
	}
	many.WriteString(`"node_modules/q1": {"version": "1.0.0", "integrity": "sha512-short"},`)
	many.WriteString(`"node_modules/q2": {"version": "not-a-version"}}}`)
	result = parseNPM([]byte(many.String()))
	if !result.Truncated || result.Dropped != 0 || result.DroppedValues != 0 {
		t.Errorf("truncated %v, dropped %d, dropped values %d: want only the truncation", result.Truncated,
			result.Dropped, result.DroppedValues)
	}
}

// within parses the file build makes at 256 KiB and at 1 MiB and fails the test when the larger
// allocates more than ten times what the smaller does, where a linear parse allocates four times
// and one that copies a growing part of the file for each record sixteen. An allocation under
// 64 KiB counts as 64 KiB, so a parse that allocates almost nothing at both sizes passes. The bytes
// allocated do not depend on how loaded the runner is, and the race detector, which inflates them,
// skips that check. A parse of the larger file that returns after more than 20 seconds fails, and
// one that does not return is stopped by go test's -timeout. It returns the parse of the larger
// file.
func within(t *testing.T, parse func([]byte) parseResult, build func(size int) string) parseResult {
	t.Helper()
	small, large := []byte(build(1<<18)), []byte(build(1<<20))
	if !raceEnabled {
		_, smallAllocated := allocatedBy(parse, small)
		_, largeAllocated := allocatedBy(parse, large)
		if floor := uint64(64 << 10); max(largeAllocated, floor) > 10*max(smallAllocated, floor) {
			t.Errorf("parsing %d bytes allocated %d bytes and %d bytes allocated %d, more than linear",
				len(small), smallAllocated, len(large), largeAllocated)
		}
	}
	start := time.Now()
	result := parse(large)
	if elapsed := time.Since(start); elapsed > 20*time.Second {
		t.Errorf("parsing %d bytes took %v", len(large), elapsed)
	}
	return result
}

// fixed is a build for within that makes the same file at every size.
func fixed(data string) func(int) string { return func(int) string { return data } }

// TestJSONNestingIsBoundedBeforeDecoding covers the depth check that runs before a JSON lockfile
// is decoded, including nesting under a key the decoder would otherwise skip.
func TestJSONNestingIsBoundedBeforeDecoding(t *testing.T) {
	deep := strings.Repeat("[", maxJSONDepth) + strings.Repeat("]", maxJSONDepth)
	for name, testCase := range map[string]struct {
		parse func([]byte) parseResult
		build func(int) string
	}{
		"npm, an unknown key":   {parseNPM, fixed(`{"lockfileVersion": 3, "extra": ` + deep + `, "packages": {}}`)},
		"npm, a package field":  {parseNPM, fixed(`{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "funding": ` + deep + `}}}`)},
		"Bun, an unknown key":   {parseBun, fixed(`{"lockfileVersion": 1, "extra": ` + deep + `, "packages": {}}`)},
		"Bun, a package's info": {parseBun, fixed(`{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {"a": ["a@1.0.0", "", {"x": ` + deep + `}, ""]}}`)},
		"npm, brackets":         {parseNPM, func(size int) string { return strings.Repeat("[", size) }},
		"Bun, braces":           {parseBun, func(size int) string { return strings.Repeat(`{"a":`, size/5) }},
	} {
		t.Run(name, func(t *testing.T) {
			if result := within(t, testCase.parse, testCase.build); !result.Malformed || len(result.Entries) != 0 {
				t.Errorf("result = %+v, want malformed", result)
			}
		})
	}
	// Brackets inside a string are not nesting.
	inString := `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0", "description": "` +
		strings.Repeat("[{", maxJSONDepth) + `"}}}`
	if result := parseNPM([]byte(inString)); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("brackets in a string: %+v", result)
	}
}

// TestCraftedFilesParseInLinearTime covers the line-based parsers and the npm version 1 walk with
// crafted files of up to 1 MiB: YAML anchors and aliases, which the pnpm scanner reads as text
// rather than expanding, a Yarn header with tens of thousands of descriptors, written as Berry
// writes a header over 1,024 characters, and an npm version 1 tree at the deepest level the walk
// reads with a large subtree at the bottom.
func TestCraftedFilesParseInLinearTime(t *testing.T) {
	laughs := func(size int) string {
		var built strings.Builder
		built.WriteString("lockfileVersion: '6.0'\n\npackages:\n\n  /a@1.0.0:\n    resolution: {integrity: " +
			integrityA + ", tarball: &l0 a}\n")
		for index := 1; built.Len() < size; index++ {
			fmt.Fprintf(&built, "  /p%d@1.0.0:\n    resolution: {tarball: &l%d [*l%d, *l%d, *l%d, *l%d]}\n", index,
				index, index-1, index-1, index-1, index-1)
		}
		return built.String()
	}
	result := within(t, parsePnpm, laughs)
	if result.Malformed || len(result.Entries) < 2 {
		t.Fatalf("anchors: %+v", result)
	}
	for _, entry := range result.Entries[1:] {
		if entry.Integrity != "" || entry.IntegrityRecorded {
			t.Errorf("an alias was expanded into %+v", entry)
		}
	}

	berry := func(size int) string {
		header := `"` + strings.Repeat("a@npm:^1.0.0, ", size/14) + `a@npm:^1.0.0"`
		return "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
			"  resolution: \"app@workspace:.\"\n  dependencies:\n    a: \"npm:^1.0.0\"\n\n? " + header +
			"\n:\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	}
	if result := within(t, parseYarn, berry); len(result.Entries) != 1 ||
		result.Entries[0].Relationship != relationshipDirectRoot {
		t.Errorf("a long header: %+v", result.Entries)
	}

	tree := func(size int) string {
		inner := `{"version": "1.0.0", "description": "` + strings.Repeat("a", size) + `"}`
		for level := range maxNestingDepth {
			inner = `{"version": "1.0.` + strconv.Itoa(level) + `", "dependencies": {"p` + strconv.Itoa(level) + `": ` +
				inner + `}}`
		}
		return `{"lockfileVersion": 1, "dependencies": {"top": ` + inner + `}}`
	}
	if result := within(t, parseNPM, tree); result.Malformed ||
		len(result.Entries) != maxNestingDepth+1 {
		t.Errorf("a deep version 1 tree: %d entries, %+v", len(result.Entries), result.Malformed)
	}
}

// TestParseBunNeedsTheRootWorkspace: Bun's reader refuses a bun.lock whose workspaces is missing,
// null or not an object, or has no workspace under the empty key, after it checks the version, and
// reads an empty root workspace.
func TestParseBunNeedsTheRootWorkspace(t *testing.T) {
	packages := `"packages": {"a": ["a@1.0.0", "", {}, ""]}}`
	for name, workspaces := range map[string]string{
		"missing":       ``,
		"null":          `"workspaces": null, `,
		"an array":      `"workspaces": [], `,
		"empty":         `"workspaces": {}, `,
		"a member only": `"workspaces": {"packages/w": {"name": "w"}}, `,
	} {
		if result := parseBun([]byte(`{"lockfileVersion": 1, ` + workspaces + packages)); !result.Malformed ||
			len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
		if result := parseBun([]byte(`{"lockfileVersion": 4, ` + workspaces + packages)); !result.Unsupported {
			t.Errorf("%s at version 4: %+v, want unsupported", name, result)
		}
	}
	result := parseBun([]byte(`{"lockfileVersion": 1, "workspaces": {"": {}}, ` + packages))
	if got := briefs(result); result.Malformed || !reflect.DeepEqual(got, []string{"a@1.0.0 indirect/- remote - -"}) {
		t.Errorf("an empty root workspace: %+v", result)
	}
}

// TestParseBunLockfileVersionMustBePresent: a bun.lock without a lockfileVersion, or with null,
// is malformed rather than read as version 0.
func TestParseBunLockfileVersionMustBePresent(t *testing.T) {
	for name, testCase := range map[string]struct {
		data                   string
		malformed, unsupported bool
	}{
		"missing": {`{"packages": {}}`, true, false},
		"null":    {`{"lockfileVersion": null, "packages": {}}`, true, false},
		"0":       {`{"lockfileVersion": 0, "workspaces": {"": {}}, "packages": {}}`, false, false},
		"1":       {`{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {}}`, false, false},
		"2":       {`{"lockfileVersion": 2, "workspaces": {"": {}}, "packages": {}}`, false, false},
		"3":       {`{"lockfileVersion": 3, "workspaces": {"": {}}, "packages": {}}`, false, false},
		"4":       {`{"lockfileVersion": 4, "workspaces": {"": {}}, "packages": {}}`, false, true},
	} {
		result := parseBun([]byte(testCase.data))
		if result.Malformed != testCase.malformed || result.Unsupported != testCase.unsupported {
			t.Errorf("%s: %+v, want malformed %v and unsupported %v", name, result, testCase.malformed,
				testCase.unsupported)
		}
	}
}

// TestParseBunWorkspaceNestedCopies: a workspace whose copy of a dependency differs from the
// top-level one has it under `<workspace package name>/<dependency>`, and its declaration makes
// that nested key direct. The top-level copy is direct only when the root or another workspace
// declares it, and the root's declarations match only top-level keys.
func TestParseBunWorkspaceNestedCopies(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {
	  "": {"name": "app", "dependencies": {"shared": "^2"}},
	  "packages/lib": {"name": "lib", "dependencies": {"left-pad": "^1", "only": "^2", "shared": "^1"}},
	  "packages/web": {"name": "web", "devDependencies": {"left-pad": "^2"}}},
	  "packages": {
	    "lib": ["lib@workspace:packages/lib"],
	    "web": ["web@workspace:packages/web"],
	    "left-pad": ["left-pad@2.0.0", "", {}, "` + integrityA + `"],
	    "lib/left-pad": ["left-pad@1.3.0", "", {}, "` + integrityA + `"],
	    "only": ["only@1.0.0", "", {}, "` + integrityA + `"],
	    "lib/only": ["only@2.0.0", "", {}, "` + integrityA + `"],
	    "shared": ["shared@2.0.0", "", {}, "` + integrityA + `"],
	    "lib/shared": ["shared@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	want := []string{
		"left-pad@1.3.0 direct_workspace/prod remote - ++",
		"left-pad@2.0.0 direct_workspace/dev remote - ++",
		"only@1.0.0 indirect/- remote - ++",
		"only@2.0.0 direct_workspace/prod remote - ++",
		"shared@1.0.0 direct_workspace/prod remote - ++",
		"shared@2.0.0 direct_root/prod remote - ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseYarnBerryDirectMatchesTheDeclaredRange: a workspace's `name: range` makes direct only
// the entry whose header has that descriptor, so another version of the same package stays
// indirect. An alias matches its header descriptor, and a range without `npm:` matches one with.
func TestParseYarnBerryDirectMatchesTheDeclaredRange(t *testing.T) {
	data := `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    lodash: "npm:^4.17.21"
    left-pad: ^1.3.0

"lib@workspace:packages/lib":
  version: 0.0.0-use.local
  resolution: "lib@workspace:packages/lib"
  dependencies:
    old-lodash: "npm:lodash@^4.0.0"

"lodash@npm:^1.0.0":
  version: 1.3.1
  resolution: "lodash@npm:1.3.1"

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"

"old-lodash@npm:lodash@^4.0.0":
  version: 4.0.0
  resolution: "lodash@npm:4.0.0"

"left-pad@npm:^1.3.0":
  version: 1.3.0
  resolution: "left-pad@npm:1.3.0"
  dependencies:
    lodash: "npm:^1.0.0"
`
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{
		"left-pad@1.3.0 direct_root/- remote - -",
		"lodash@1.3.1 indirect/- remote - -",
		"lodash@4.0.0 direct_workspace/- remote - -",
		"lodash@4.17.21 direct_root/- remote - -",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParsePnpmAliasImporters: an importer's aliased dependency names the package it resolves to
// as its version, and that package is direct. A link: or file: value names no package.
func TestParsePnpmAliasImporters(t *testing.T) {
	for name, data := range map[string]string{
		"9.0": "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
			"      my-lodash:\n        specifier: npm:lodash@^4.17.21\n        version: lodash@4.17.21\n" +
			"      local:\n        specifier: link:../local\n        version: link:../local\n\n" +
			"packages:\n\n  lodash@4.17.21:\n    resolution: {integrity: " + integrityA + "}\n",
		"6.0": "lockfileVersion: '6.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
			"      my-lodash:\n        specifier: npm:lodash@^4.17.21\n        version: /lodash@4.17.21\n" +
			"      filedep:\n        specifier: file:../x\n        version: file:../x\n\n" +
			"packages:\n\n  /lodash@4.17.21:\n    resolution: {integrity: " + integrityA + "}\n    dev: false\n",
		"5.4": "lockfileVersion: 5.4\n\ndependencies:\n  my-lodash: /lodash/4.17.21\n  local: link:../local\n\n" +
			"packages:\n\n  /lodash/4.17.21:\n    resolution: {integrity: " + integrityA + "}\n    dev: false\n",
	} {
		result := parsePnpm([]byte(data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, []string{"lodash@4.17.21 direct_root/prod remote - ++"}) {
			t.Errorf("%s: entries = %q", name, got)
		}
	}
	for _, value := range []string{"link:../x", "file:../x"} {
		if _, version := splitLockKey(value); version != "" && version[0] >= '0' && version[0] <= '9' {
			t.Errorf("splitLockKey(%q) gives the version %q", value, version)
		}
	}
}

// TestParsePnpmAliasOfADigitName: an alias whose target's name starts with a digit names that
// package, and a version with a peer suffix stays a version.
func TestParsePnpmAliasOfADigitName(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
		"      op:\n        specifier: npm:1password-cli@^1.0.0\n        version: 1password-cli@1.0.0\n" +
		"      peered:\n        specifier: ^2.0.0\n        version: 2.0.0(react@18.2.0)\n\n" +
		"packages:\n\n  1password-cli@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
		"  peered@2.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{"1password-cli@1.0.0 direct_root/prod remote - ++", "peered@2.0.0 direct_root/prod remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	for value, want := range map[string]bool{"1.0.0": true, "1.0.0(react@18.2.0)": true,
		"1.0.0_react@18.2.0": true, "10.20.30-rc.1": true, "1password-cli@1.0.0": false, "1.0": false,
		"1.0.x": false, "": false, "/1.0.0": false} {
		if got := pnpmVersionValue(value, true); got != want {
			t.Errorf("pnpmVersionValue(%q) = %v, want %v", value, got, want)
		}
	}
}

// TestParsePnpmEquallyDirectDeclarationsKeepTheBroadestType: two workspace importers declaring
// one version as dev and as prod give prod in either order.
func TestParsePnpmEquallyDirectDeclarationsKeepTheBroadestType(t *testing.T) {
	importer := func(name, group string) string {
		return "  packages/" + name + ":\n    " + group + ":\n      shared:\n        specifier: ^1.0.0\n" +
			"        version: 1.0.0\n\n"
	}
	for name, importers := range map[string]string{
		"dev first":  importer("a", "devDependencies") + importer("b", "dependencies"),
		"prod first": importer("a", "dependencies") + importer("b", "devDependencies"),
	} {
		data := "lockfileVersion: '9.0'\n\nimporters:\n\n" + importers +
			"packages:\n\n  shared@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
		result := parsePnpm([]byte(data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, []string{"shared@1.0.0 direct_workspace/prod remote - ++"}) {
			t.Errorf("%s: entries = %q", name, got)
		}
	}
}

// maxParseAllocation bounds the bytes one parse of a file at the size cap may allocate. The file is
// 16 MiB, and a parse may copy it once, as Bun's comment stripping does, and convert it line by
// line to strings, as the line scanners do. The records and names a parse keeps are bounded by
// maxRecordsPerFile, at a few hundred bytes each. A parse that allocates in proportion to the
// number of records in the file goes far past this.
const maxParseAllocation = 64 << 20

// lockfileAtTheCap builds a file just under maxLockfileSize from a prefix, as many records as fit
// and a suffix, with separator between records.
func lockfileAtTheCap(prefix, separator, suffix string, record func(index int) string) []byte {
	var built strings.Builder
	built.Grow(maxLockfileSize)
	built.WriteString(prefix)
	for index := 0; ; index++ {
		next := record(index)
		if index > 0 {
			next = separator + next
		}
		if built.Len()+len(next)+len(suffix) > maxLockfileSize {
			break
		}
		built.WriteString(next)
	}
	built.WriteString(suffix)
	return []byte(built.String())
}

// allocatedBy returns what parse yields for data and the bytes it allocated doing so.
func allocatedBy(parse func([]byte) parseResult, data []byte) (parseResult, uint64) {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result := parse(data)
	runtime.ReadMemStats(&after)
	return result, after.TotalAlloc - before.TotalAlloc
}

// sizeCapFixture is a file at the size cap made of the smallest records of one format.
type sizeCapFixture struct {
	parse                     func([]byte) parseResult
	prefix, separator, suffix string
	record                    func(index int) string
}

// checkParseAllocation parses each fixture once and checks that it is truncated and that the
// parse allocated less than maxParseAllocation.
func checkParseAllocation(t *testing.T, fixtures map[string]sizeCapFixture) {
	t.Helper()
	for name, fixture := range fixtures {
		t.Run(name, func(t *testing.T) {
			data := lockfileAtTheCap(fixture.prefix, fixture.separator, fixture.suffix, fixture.record)
			result, allocated := allocatedBy(fixture.parse, data)
			t.Logf("%s: %d bytes: %d entries, %d dropped, %.1f MiB allocated", name, len(data),
				len(result.Entries), result.Dropped, float64(allocated)/(1<<20))
			if result.Malformed || result.Unsupported || !result.Truncated || !result.RecordCapReached {
				t.Errorf("result: malformed %v, unsupported %v, truncated %v at the record cap %v, want truncated there",
					result.Malformed, result.Unsupported, result.Truncated, result.RecordCapReached)
			}
			// A fixture named with no qualifier after a comma, such as ", rejected", is made of
			// records that are listed, so it lists the entry cap's worth before the record cap.
			if listed := !strings.Contains(name, ", "); listed && len(result.Entries) != maxEntriesPerFile {
				t.Errorf("%d entries, want %d", len(result.Entries), maxEntriesPerFile)
			}
			// The race detector inflates allocations, so only the record cap is checked under it.
			if !raceEnabled && allocated > maxParseAllocation {
				t.Errorf("allocated %d bytes, want at most %d", allocated, maxParseAllocation)
			}
		})
	}
}

// TestParsersBoundMemoryAtTheSizeCap: a lockfile at the size cap made of the smallest records,
// whether listed or each rejected, is read only up to the record cap, so a parse allocates a
// bounded amount however many records the file has.
func TestParsersBoundMemoryAtTheSizeCap(t *testing.T) {
	number := strconv.Itoa
	checkParseAllocation(t, map[string]sizeCapFixture{
		"npm version 3": {parseNPM, `{"lockfileVersion": 3, "packages": {`, ",", "}}",
			func(index int) string { return `"node_modules/p` + number(index) + `":{"version":"1.0.0"}` }},
		"npm version 3, rejected": {parseNPM, `{"lockfileVersion": 3, "packages": {`, ",", "}}",
			func(index int) string { return `"node_modules/p` + number(index) + `":{}` }},
		"npm version 1": {parseNPM, `{"lockfileVersion": 1, "dependencies": {`, ",", "}}",
			func(index int) string { return `"p` + number(index) + `":{"version":"1.0.0"}` }},
		"npm version 1, rejected": {parseNPM, `{"lockfileVersion": 1, "dependencies": {`, ",", "}}",
			func(index int) string { return `"p ` + number(index) + `":{"version":"1.0.0"}` }},
		"Bun": {parseBun, `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {`, ",", "}}",
			func(index int) string { return `"p` + number(index) + `":["p` + number(index) + `@1.0.0","",{},""]` }},
		"Bun, rejected": {parseBun, `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {`, ",", "}}",
			func(index int) string { return `"p` + number(index) + `":["p ` + number(index) + `@1.0.0"]` }},
		"pnpm": {parsePnpm, "lockfileVersion: '9.0'\npackages:\n", "", "",
			func(index int) string { return "  p" + number(index) + "@1.0.0:\n" }},
		"pnpm, rejected": {parsePnpm, "lockfileVersion: '9.0'\npackages:\n", "", "",
			func(index int) string { return "  p" + number(index) + "@x:\n" }},
		"Yarn Classic": {parseYarn, "# yarn lockfile v1\n", "", "",
			func(index int) string { return "p" + number(index) + "@1:\n  version \"1.0.0\"\n" }},
		"Yarn Classic, rejected": {parseYarn, "# yarn lockfile v1\n", "", "",
			func(index int) string { return "p" + number(index) + "@1:\n" }},
		"Yarn Berry": {parseYarn, "__metadata:\n  version: 8\n", "", "",
			func(index int) string {
				return "p" + number(index) + "@1:\n  version: 1.0.0\n  resolution: \"p" + number(index) + "@npm:1.0.0\"\n"
			}},
	})
}

// TestGitRevisionsAreSeparateEntries: one git repository at two commits, with no integrity record,
// is two entries, and the same commit at two places is one.
func TestGitRevisionsAreSeparateEntries(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {
	  "node_modules/dep": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/r.git#aaaaaaaa"},
	  "node_modules/x/node_modules/dep": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/r.git#bbbbbbbb"},
	  "node_modules/y/node_modules/dep": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/r.git#aaaaaaaa"},
	  "node_modules/x": {"version": "1.0.0"}, "node_modules/y": {"version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	got := briefs(result)
	want := []string{"dep@1.0.0 -/prod git github.com -", "dep@1.0.0 -/prod git github.com -",
		"x@1.0.0 -/prod - - -", "y@1.0.0 -/prod - - -"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestInvalidIntegrityRecordsAreOneEntry: two places with different invalid integrity records are
// one entry with integrity_recorded set and one dropped value.
func TestInvalidIntegrityRecordsAreOneEntry(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {
	  "node_modules/a": {"version": "1.0.0", "integrity": "md5-aaa"},
	  "node_modules/x/node_modules/a": {"version": "1.0.0", "integrity": "md5-bbb"},
	  "node_modules/x": {"version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	if got := briefs(result); len(got) != 2 || got[0] != "a@1.0.0 -/prod - - +" {
		t.Errorf("entries = %q, want one a@1.0.0 with a recorded, unreported integrity", got)
	}
	if result.DroppedValues != 1 {
		t.Errorf("dropped values = %d, want 1", result.DroppedValues)
	}
}

// TestInvalidIntegrityKeysByURL: a tarball whose integrity record fails its check keys by its URL,
// like one with no record, so two tarball URLs at one version are two entries, two places at one
// URL are one, and URLs that share a valid integrity record are one, whose dropped locations count
// once.
func TestInvalidIntegrityKeysByURL(t *testing.T) {
	gathered := newCollector("3")
	for _, found := range []candidate{
		{name: "a", version: "1.0.0", resolved: "https://example.com/one/a.tgz", integrity: "md5-aaa"},
		{name: "a", version: "1.0.0", resolved: "https://example.com/two/a.tgz", integrity: "md5-aaa"},
		{name: "a", version: "1.0.0", resolved: "https://example.com/two/a.tgz", integrity: "md5-bbb"},
		{name: "b", version: "1.0.0", resolved: "https://example.com/one/b.tgz", integrity: sri("sha512", "b")},
		{name: "b", version: "1.0.0", resolved: "https://example.com/two/b.tgz", integrity: sri("sha512", "b")},
		{name: "b", version: "1.0.0", resolved: "https://example.com/b.tgz?token=one", integrity: sri("sha512", "b")},
		{name: "b", version: "1.0.0", resolved: "https://example.com/b.tgz?token=two", integrity: sri("sha512", "b")},
	} {
		gathered.add(found)
	}
	result := gathered.finish()
	want := []string{"a@1.0.0 -/- remote example.com +", "a@1.0.0 -/- remote example.com +",
		"b@1.0.0 -/- remote example.com ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if result.DroppedValues != 3 {
		t.Errorf("dropped values = %d, want 3: an invalid record for each a and one location for b",
			result.DroppedValues)
	}
}

// TestNothingIsCountedPastTheCap: once the per-file cap is reached, a later place of an entry
// already listed adds no count and changes nothing, whatever it writes.
func TestNothingIsCountedPastTheCap(t *testing.T) {
	gathered := newCollector("3")
	listed := candidate{name: "p", version: "1.0.0", resolved: "https://registry.npmjs.org/p/-/p-1.0.0.tgz",
		integrity: sri("sha512", "p"), relationship: relationshipIndirect}
	gathered.add(listed)
	for index := 1; index <= maxEntriesPerFile; index++ {
		gathered.add(candidate{name: "p" + strings.Repeat("a", index%7) + strconv.Itoa(index), version: "1.0.0"})
	}
	if !gathered.result.Truncated || gathered.result.DroppedValues != 0 {
		t.Fatalf("truncated %v, dropped values %d, want the cap reached with nothing counted",
			gathered.result.Truncated, gathered.result.DroppedValues)
	}
	// The same artifact, by name, version, kind, host and integrity, so it has the listed entry's
	// key, with a query that would be counted and a more direct relationship that would merge.
	again := listed
	again.resolved += "?token=x"
	again.relationship = relationshipDirectRoot
	gathered.add(again)
	gathered.add(candidate{name: "a b", version: "1.0.0"})
	if gathered.result.DroppedValues != 0 || gathered.result.Dropped != 0 {
		t.Errorf("dropped values %d, dropped %d, want nothing counted past the cap",
			gathered.result.DroppedValues, gathered.result.Dropped)
	}
	if got := gathered.result.Entries[0]; got.Name != "p" || got.Relationship != relationshipIndirect {
		t.Errorf("first entry = %s %s, want p still indirect", got.Name, got.Relationship)
	}
}

// TestAPathLikeABroadTokenIsNotDropped: a tarball path that repeats a package name sharing the
// bare sk- prefix is never reported and is not counted.
func TestAPathLikeABroadTokenIsNotDropped(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {"node_modules/sk-design-system-components": {"version": "1.0.0",
	  "resolved": "https://registry.npmjs.org/sk-design-system-components/-/sk-design-system-components-1.0.0.tgz"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	if got := briefs(result); len(got) != 1 || got[0] != "sk-design-system-components@1.0.0 -/prod remote registry.npmjs.org -" {
		t.Errorf("entries = %q", got)
	}
}

// TestAHostThatFailsItsCheckKeepsTheKind: an uppercase host and an IPv6 literal are left out and
// counted, and the entry keeps resolved_kind remote.
func TestAHostThatFailsItsCheckKeepsTheKind(t *testing.T) {
	for _, resolved := range []string{"https://Registry.Example.COM/a/-/a-1.0.0.tgz", "https://[2001:db8::1]/a/-/a-1.0.0.tgz"} {
		data := `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "resolved": "` + resolved + `"}}}`
		result := parseNPM([]byte(data))
		if got := briefs(result); len(got) != 1 || got[0] != "a@1.0.0 -/prod remote - -" || result.DroppedValues != 1 {
			t.Errorf("%s: entries %q, dropped values %d, want remote with no host and one dropped value",
				resolved, got, result.DroppedValues)
		}
	}
	data := `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "resolved": "http://192.0.2.10:4873/a/-/a-1.0.0.tgz"}}}`
	if got := briefs(parseNPM([]byte(data))); len(got) != 1 || got[0] != "a@1.0.0 -/prod remote 192.0.2.10:4873 -" {
		t.Errorf("IPv4 host: %q", got)
	}
}

// TestParseYarnClassicLocalWithoutResolved: a Classic entry with no `resolved` is local when its
// range is `file:`, `link:` or `portal:`, and remote otherwise.
func TestParseYarnClassicLocalWithoutResolved(t *testing.T) {
	data := "# yarn lockfile v1\n\n" +
		"\"a@file:./a\":\n  version \"1.0.0\"\n\n\"b@link:../b\":\n  version \"1.0.0\"\n\n" +
		"\"c@portal:../c\":\n  version \"1.0.0\"\n\nd@^1:\n  version \"1.0.0\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 -/- local - -", "b@1.0.0 -/- local - -", "c@1.0.0 -/- local - -",
		"d@1.0.0 -/- remote - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseYarnClassicLocalRangeIsCheckedForCredentials: a Classic entry with no `resolved` whose
// range is a local path is checked as that location, so a credential format in it is counted, the
// row is listed with only its kind, and two directories stay two rows.
func TestParseYarnClassicLocalRangeIsCheckedForCredentials(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	data := "# yarn lockfile v1\n\n" +
		"\"a@link:../" + token + "\":\n  version \"1.0.0\"\n\n" +
		"\"a@link:../other\":\n  version \"1.0.0\"\n"
	result := parseYarn([]byte(data))
	want := []string{"a@1.0.0 -/- local - -", "a@1.0.0 -/- local - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.DroppedValues != 1 || result.Dropped != 0 {
		t.Errorf("entries = %q, dropped values %d, dropped %d, want %q and one dropped value", got,
			result.DroppedValues, result.Dropped, want)
	}
}

// TestParseYarnClassicQuotedDescriptorWithComma: Classic quotes a descriptor that contains ", ", so
// the whole range is the one checked as the location.
func TestParseYarnClassicQuotedDescriptorWithComma(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	data := "# yarn lockfile v1\n\n\"a@link:../x, " + token + "\", \"a@link:../y\":\n  version \"1.0.0\"\n"
	result := parseYarn([]byte(data))
	want := []string{"a@1.0.0 -/- local - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.DroppedValues != 1 {
		t.Errorf("entries = %q, dropped values %d, want %q and one dropped value", got,
			result.DroppedValues, want)
	}
}

// bunV2Fixture follows what Bun 1.4 writes by default: lockfileVersion 2, configVersion, the
// project's `<name>@root:` entry, a workspace, an alias, git and tarball entries with no
// semantic version, and registry entries with and without hasInstallScript.
var bunV2Fixture = `{
  "lockfileVersion": 2,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": {"lodash": "^4.17.21", "alias": "npm:real@^1.0.0", "gitdep": "github:o/r", "tarball": "https://example.com/t.tgz"},
      "devDependencies": {"esbuild": "^0.20.0"},
    },
    "packages/lib": {"name": "lib", "dependencies": {"left-pad": "^1.3.0"}},
  },
  "trustedDependencies": ["esbuild"],
  "packages": {
    "app": ["app@root:", {"bin": {"app": "cli.js"}}],
    "lib": ["lib@workspace:packages/lib"],
    "lodash": ["lodash@4.17.21", "", {}, "` + integrityA + `"],
    "alias": ["real@1.0.0", "", {}, "` + integrityB + `"],
    "esbuild": ["esbuild@0.20.2", "", {"bin": {"esbuild": "bin/esbuild"}, "hasInstallScript": true}, "` + integrityC + `"],
    "left-pad": ["left-pad@1.3.0", "", {}, ""],
    "gitdep": ["gitdep@github:o/r#abcdef0", {}, "o-r-abcdef0"],
    "tarball": ["tarball@https://example.com/t.tgz", {}, "` + integrityA + `"],
  }
}`

// TestParseBunVersions2And3: Bun 1.4's lockfileVersion 2, with configVersion and the root entry,
// and version 3, with object-valued overrides, list the registry packages, and the root,
// workspace, git and tarball entries are skipped without a count.
func TestParseBunVersions2And3(t *testing.T) {
	result := parseBun([]byte(bunV2Fixture))
	clean(t, result)
	want := []string{
		"esbuild@0.20.2 direct_root/dev remote - ++",
		"left-pad@1.3.0 direct_workspace/prod remote - -",
		"lodash@4.17.21 direct_root/prod remote - ++",
		"real@1.0.0 direct_root/prod remote - ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("version 2: entries = %q, want %q", got, want)
	}
	if marks := installScripts(result); marks["esbuild@0.20.2"] != installScriptYes || marks["lodash@4.17.21"] != "-" {
		t.Errorf("install-script marks = %v", marks)
	}
	v3 := `{"lockfileVersion": 3, "configVersion": 1,
	  "workspaces": {"": {"name": "app", "dependencies": {"parent": "^2.0.0"}}},
	  "overrides": {"child": "1.0.0", "parent@^2": {".": "2.1.0", "child": "1.1.0", "child@^1": "1.2.0"}},
	  "packages": {"app": ["app@root:", {}],
	    "parent": ["parent@2.1.0", "", {"dependencies": {"child": "^1"}}, "` + integrityA + `"],
	    "parent/child": ["child@1.2.0", "", {}, "` + integrityB + `"]}}`
	result = parseBun([]byte(v3))
	clean(t, result)
	want = []string{"child@1.2.0 indirect/- remote - ++", "parent@2.1.0 direct_root/prod remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.Entries[0].LockfileVersion != "3" {
		t.Errorf("version 3: entries = %q, want %q", got, want)
	}
}

// TestParseBunIntegrityByPosition: the fourth element of a registry entry is its integrity,
// whatever its prefix, so an invalid one is counted and recorded. An empty one records none.
func TestParseBunIntegrityByPosition(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
	  "a": ["a@1.0.0", "", {}, "md5-abc"],
	  "c": ["c@1.0.0", "", {}, ""],
	  "d": ["d@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	want := []string{"a@1.0.0 indirect/- remote - +", "c@1.0.0 indirect/- remote - -", "d@1.0.0 indirect/- remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.DroppedValues != 1 || result.Dropped != 0 {
		t.Errorf("entries = %q, dropped values %d, dropped %d, want %q and one dropped value", got,
			result.DroppedValues, result.Dropped, want)
	}
}

// TestParseBunRegistryEntryNeedsFourElements: Bun's reader refuses a registry entry with no
// registry, metadata or integrity element (bun.lock.rs at bun-v1.4.5), so one with fewer than four
// elements is dropped and counted. A versionless entry with fewer is still skipped without a count.
func TestParseBunRegistryEntryNeedsFourElements(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
	  "a": ["a@1.0.0"],
	  "b": ["b@1.0.0", ""],
	  "c": ["c@1.0.0", "", {}],
	  "dir": ["dir@file:../dir", {}],
	  "ok": ["ok@1.0.0", "", {}, ""]}}`
	result := parseBun([]byte(data))
	want := []string{"ok@1.0.0 indirect/- remote - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.Dropped != 3 {
		t.Errorf("entries = %q, dropped %d, want %q and three dropped", got, result.Dropped, want)
	}
}

// TestParseBunRegistryElementTypes: Bun writes a registry entry as a string registry, empty for the
// default, a metadata object and a string integrity, so an entry with another type in one of those
// places is dropped and counted, and the rest are listed. A versionless entry is still skipped.
func TestParseBunRegistryElementTypes(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
	  "a": ["a@1.0.0", 5, {}, "` + integrityA + `"],
	  "b": ["b@1.0.0", null, {}, "` + integrityA + `"],
	  "c": ["c@1.0.0", "", "{}", "` + integrityA + `"],
	  "d": ["d@1.0.0", "", [], "` + integrityA + `"],
	  "e": ["e@1.0.0", "", {}, null],
	  "f": ["f@1.0.0", "", {}, {"sha512": "x"}],
	  "g": ["g@1.0.0", "https://npm.example.com/", {"hasInstallScript": true}, "` + integrityA + `"],
	  "h": ["h@github:o/h", {}, "abc"],
	  "ok": ["ok@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	want := []string{"g@1.0.0 indirect/- remote npm.example.com ++", "ok@1.0.0 indirect/- remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.Dropped != 6 ||
		result.DroppedValues != 0 || result.Entries[0].InstallScript != installScriptYes {
		t.Errorf("result = %+v, want %q and six dropped", result, want)
	}
}

// TestParseBunErrorLineAfterABlockComment: a syntax error after a multi-line block comment is
// reported at its line in the file.
func TestParseBunErrorLineAfterABlockComment(t *testing.T) {
	data := "{\n  /* one\n     two\n     three */\n  \"lockfileVersion\": 1,\n  \"packages\": {\"a\" \"b\"}\n}\n"
	if result := parseBun([]byte(data)); !result.Malformed || result.ErrorLine != 6 {
		t.Errorf("result = %+v, want malformed at line 6", result)
	}
}

// TestParsePnpmImporterURLDeclarations: pnpm 9 writes a git or tarball dependency's importer
// version as the URL, which matches the package's key after `name@`, so the package is direct
// with its dependency type. Two commits of one repository stay two entries.
func TestParsePnpmImporterURLDeclarations(t *testing.T) {
	url := "https://codeload.github.com/o/left-pad/tar.gz/0123456789abcdef0123456789abcdef01234567"
	other := "https://codeload.github.com/o/left-pad/tar.gz/fedcba9876543210fedcba9876543210fedcba98"
	data := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n" +
		"        specifier: github:o/left-pad\n        version: " + url + "\n" +
		"      lodash:\n        specifier: ^4.17.21\n        version: 4.17.21\n" +
		"    devDependencies:\n      say-hi:\n        specifier: github:o/hi\n        version: hi@" + other + "\n\n" +
		"packages:\n\n  left-pad@" + url + ":\n    resolution: {tarball: " + url + "}\n    version: 1.3.0\n\n" +
		"  left-pad@" + other + ":\n    resolution: {tarball: " + other + "}\n    version: 1.3.0\n\n" +
		"  hi@" + other + ":\n    resolution: {tarball: " + other + "}\n    version: 2.0.0\n\n" +
		"  lodash@4.17.21:\n    resolution: {integrity: " + integrityA + "}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{
		"hi@2.0.0 direct_root/dev remote codeload.github.com -",
		"left-pad@1.3.0 direct_root/prod remote codeload.github.com -",
		"left-pad@1.3.0 indirect/- remote codeload.github.com -",
		"lodash@4.17.21 direct_root/prod remote - ++",
	}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParsePnpmRegistryHostPrefixedKeys: pnpm 5 to 8 key a package from a registry other than the
// default by its host, `reg.example.com/qar/1.0.0` or `reg.example.com/qar@1.0.0`, and write the
// package's name and version in its entry, which are what is listed. The importer's value is the
// key, which makes the package direct.
func TestParsePnpmRegistryHostPrefixedKeys(t *testing.T) {
	for name, data := range map[string]string{
		"version 5": "lockfileVersion: 5.4\n\nspecifiers:\n  qar: ^1.0.0\n\ndependencies:\n  qar: reg.example.com/qar/1.0.0\n\n" +
			"packages:\n\n  reg.example.com/qar/1.0.0:\n    resolution: {integrity: " + integrityA +
			", registry: https://reg.example.com/, tarball: https://reg.example.com/qar/-/qar-1.0.0.tgz}\n" +
			"    name: qar\n    version: 1.0.0\n    dev: false\n",
		"version 6": "lockfileVersion: '6.0'\n\ndependencies:\n  qar:\n    specifier: ^1.0.0\n    version: reg.example.com/qar@1.0.0\n\n" +
			"packages:\n\n  reg.example.com/qar@1.0.0:\n    resolution: {integrity: " + integrityA +
			", tarball: https://reg.example.com/qar/-/qar-1.0.0.tgz}\n    name: qar\n    version: 1.0.0\n    dev: false\n",
	} {
		result := parsePnpm([]byte(data))
		clean(t, result)
		want := []string{"qar@1.0.0 direct_root/prod remote reg.example.com ++"}
		if got := briefs(result); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: entries = %q, want %q", name, got, want)
		}
	}
}

// TestParsePnpmUnversionedNonRegistryIsSkipped: a directory or git package with no semantic version
// is skipped without a count, and a versioned one is listed.
func TestParsePnpmUnversionedNonRegistryIsSkipped(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
		"  local@file:../local:\n    resolution: {directory: ../local, type: directory}\n\n" +
		"  versioned@file:../versioned:\n    resolution: {directory: ../versioned, type: directory}\n    version: 1.0.0\n\n" +
		"  gitdep@https://codeload.github.com/o/r/tar.gz/abc:\n    resolution: {tarball: https://codeload.github.com/o/r/tar.gz/abc}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"versioned@1.0.0 -/- local - -"}) {
		t.Errorf("entries = %q", got)
	}
}

// TestParsePnpmQuotedResolutionValues: a quoted resolution value containing ", " is one value, so
// a local tarball whose path has one is local with no host, and two single quotes inside single
// quotes are one.
func TestParsePnpmQuotedResolutionValues(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
		"  review@file:../review, common.tgz:\n" +
		"    resolution: {integrity: " + integrityA + ", tarball: 'file:../review, common.tgz'}\n" +
		"    version: 1.0.0\n\n" +
		"  quoted@file:../it's.tgz:\n" +
		"    resolution: {tarball: 'file:../it''s, here.tgz', integrity: " + integrityA + "}\n" +
		"    version: 2.0.0\n\n" +
		"  plain@file:../it's.tgz:\n" +
		"    resolution: {tarball: file:../it's.tgz, integrity: " + integrityA + "}\n" +
		"    version: 3.0.0\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{"plain@3.0.0 -/- local - ++", "quoted@2.0.0 -/- local - ++", "review@1.0.0 -/- local - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParsePnpmExplicitKeys: js-yaml writes a key over 1,024 characters as `? key`, and the first
// field of the entry on the next line after `: `, so that field is read, a block resolution
// included.
func TestParsePnpmExplicitKeys(t *testing.T) {
	peers := strings.Repeat("(peer-dependency-with-a-long-name@1.0.0)", 30)
	path := "../" + strings.Repeat("a-long-directory-name/", 60) + "local"
	if len(peers) <= 1024 || len(path) <= 1024 {
		t.Fatal("keys are not over 1,024 characters")
	}
	data := "lockfileVersion: '6.0'\n\npackages:\n\n" +
		"  ? /peered@1.0.0" + peers + "\n  : resolution: {integrity: " + integrityA + "}\n    dev: true\n\n" +
		"  ? /blocked@2.0.0" + peers + "\n  : resolution:\n      integrity: " + integrityA + "\n    dev: false\n\n" +
		"  ? /local@file:" + path + "\n  : resolution: {directory: " + path + ", type: directory}\n" +
		"    name: local\n    version: 3.0.0\n    dev: false\n\n" +
		"  /short@4.0.0:\n    resolution: {integrity: " + integrityA + "}\n    dev: false\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{"blocked@2.0.0 -/prod remote - ++", "local@3.0.0 -/prod local - -",
		"peered@1.0.0 -/dev remote - ++", "short@4.0.0 -/prod remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestGitFileRepositories: `git+file:`, which npm writes for a git dependency on this disk, is git
// with no host, and two commits are two rows.
func TestGitFileRepositories(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"gitpkg": "git+file:///tmp/gen/gitpkg"}},
	  "node_modules/gitpkg": {"version": "1.0.0", "resolved": "git+file:///tmp/gen/gitpkg#0123456789abcdef0123456789abcdef01234567"},
	  "node_modules/other/node_modules/gitpkg": {"version": "1.0.0", "resolved": "git+file:///tmp/gen/gitpkg#fedcba9876543210fedcba9876543210fedcba98"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"gitpkg@1.0.0 direct_root/prod git - -", "gitpkg@1.0.0 indirect/prod git - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	for raw, want := range map[string]bool{"git+file:///tmp/x#abc": true, "git+file:///tmp/x?q=1#abc": false} {
		if resolved, ok := resolvedInfo(raw); resolved.Kind != kindGit || resolved.Host != "" || ok != want {
			t.Errorf("%s: %+v, %v, want git with no host and ok %v", raw, resolved, ok, want)
		}
	}
}

// TestParseYarnClassicGitURLs: Classic clones an https URL ending in `.git`, or of an owner and a
// repository on a known git host, and writes it with `#<commit>` as `resolved`, which is git with
// its host, two commits being two rows. A tarball URL on that host stays remote.
func TestParseYarnClassicGitURLs(t *testing.T) {
	data := "# yarn lockfile v1\n\n" +
		"\"left-pad@https://github.com/stevemao/left-pad.git\":\n  version \"1.3.0\"\n" +
		"  resolved \"https://github.com/stevemao/left-pad.git#2fca6157dd2f4b4b3e7a8f9a1ec8c3e3b1c0d4e5\"\n\n" +
		"\"left-pad@https://github.com/stevemao/left-pad.git#v1.3.0\":\n  version \"1.3.0\"\n" +
		"  resolved \"https://github.com/stevemao/left-pad.git#0123456789abcdef0123456789abcdef01234567\"\n\n" +
		"\"hosted@https://gitlab.com/o/hosted\":\n  version \"2.0.0\"\n" +
		"  resolved \"https://gitlab.com/o/hosted#0123456789abcdef0123456789abcdef01234567\"\n\n" +
		"\"tarball@https://github.com/o/tarball/archive/v1.0.0.tar.gz\":\n  version \"1.0.0\"\n" +
		"  resolved \"https://github.com/o/tarball/archive/v1.0.0.tar.gz\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"hosted@2.0.0 -/- git gitlab.com -", "left-pad@1.3.0 -/- git github.com -",
		"left-pad@1.3.0 -/- git github.com -", "tarball@1.0.0 -/- remote github.com -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

func TestCutFlowItem(t *testing.T) {
	for text, want := range map[string][2]string{
		"a: 1, b: 2":             {"a: 1", "b: 2"},
		"a: 'x, y', b: 2":        {"a: 'x, y'", "b: 2"},
		`a: "x\", y", b: 2`:      {`a: "x\", y"`, "b: 2"},
		"a: 'it''s, here', b: 2": {"a: 'it''s, here'", "b: 2"},
		"a: it's, b: 'c'":        {"a: it's", "b: 'c'"},
		`"x, y", z`:              {`"x, y"`, "z"},
		"a: 'unterminated, b: 2": {"a: 'unterminated, b: 2", ""},
	} {
		if item, rest := cutFlowItem(text); item != want[0] || rest != want[1] {
			t.Errorf("%q: %q, %q, want %q, %q", text, item, rest, want[0], want[1])
		}
	}
	for text, want := range map[string]string{
		"'it''s'": "it's", `"a\"b"`: `a"b`, `"a\x41"`: `a\x41`, `"plain"`: "plain", "'x": "'x",
	} {
		if got := unquote(text); got != want {
			t.Errorf("unquote(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestParseNPMTheVersionPicksTheMap: the top level must be an object, and version 2 and 3 read
// only `packages`, even when it is empty, while version 1 reads only `dependencies`, as version 2
// and 3 do when `packages` is absent or null (arborist's Shrinkwrap.load).
func TestParseNPMTheVersionPicksTheMap(t *testing.T) {
	for _, data := range []string{"null", "[]", `"lockfile"`, "3"} {
		if result := parseNPM([]byte(data)); !result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want malformed", data, result)
		}
	}
	for name, testCase := range map[string]struct {
		data string
		want []string
	}{
		"version 3, empty packages and leftover dependencies": {
			`{"lockfileVersion": 3, "packages": {}, "dependencies": {"a": {"version": "1.0.0"}}}`, nil},
		"version 2, no packages": {
			`{"lockfileVersion": 2, "dependencies": {"a": {"version": "1.0.0", "integrity": "` + integrityA + `"}}}`,
			[]string{"a@1.0.0 -/prod - - ++"}},
		"version 3, null packages": {
			`{"lockfileVersion": 3, "packages": null, "dependencies": {"a": {"version": "1.0.0"}}}`,
			[]string{"a@1.0.0 -/prod - - -"}},
		"version 1, packages ignored": {
			`{"lockfileVersion": 1, "packages": {"node_modules/b": {"version": "2.0.0"}}, "dependencies": {"a": {"version": "1.0.0"}}}`,
			[]string{"a@1.0.0 -/prod - - -"}},
	} {
		result := parseNPM([]byte(testCase.data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: entries = %q, want %q", name, got, testCase.want)
		}
	}
	// With `packages` absent, `dependencies` is checked as version 1's is.
	if result := parseNPM([]byte(`{"lockfileVersion": 2, "dependencies": []}`)); !result.Malformed {
		t.Errorf("version 2, no packages, dependencies an array: %+v, want malformed", result)
	}
	if result := parseNPM([]byte(`{"lockfileVersion": 2, "packages": {}, "dependencies": []}`)); result.Malformed {
		t.Errorf("version 2, empty packages, dependencies an array: %+v, want a clean parse", result)
	}
}

// TestParseNPMNodeModulesIsAWholeComponent: a workspace directory whose name ends in node_modules
// is a workspace, not an install path, and a nested node_modules still is one.
func TestParseNPMNodeModulesIsAWholeComponent(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"workspaces": ["my-node_modules/*"]},
	  "node_modules/x": {"resolved": "my-node_modules/x", "link": true},
	  "my-node_modules/x": {"name": "x", "version": "1.0.0", "dependencies": {"lib": "^1"}},
	  "node_modules/lib": {"version": "1.0.0"},
	  "node_modules/a": {"version": "1.0.0"},
	  "node_modules/a/node_modules/lib": {"version": "2.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 indirect/prod - - -", "lib@1.0.0 direct_workspace/prod - - -",
		"lib@2.0.0 indirect/prod - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseNPMUnversionedNonRegistryIsSkipped: a git or path package npm recorded with no version
// is skipped without a count, a versioned file: package is listed as local, and a registry package
// with no version is counted.
func TestParseNPMUnversionedNonRegistryIsSkipped(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {
	  "node_modules/gitdep": {"resolved": "git+ssh://git@github.com/o/r.git#abc"},
	  "node_modules/filedep": {"resolved": "file:../filedep"},
	  "node_modules/versioned": {"version": "1.0.0", "resolved": "file:../versioned"},
	  "node_modules/ok": {"version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"ok@1.0.0 -/prod - - -", "versioned@1.0.0 -/prod local - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if result := parseNPM([]byte(`{"lockfileVersion": 3, "packages": {"node_modules/r": {"resolved": "https://registry.npmjs.org/r.tgz"}}}`)); result.Dropped != 1 {
		t.Errorf("a registry package with no version: %+v, want one dropped", result)
	}
}

// TestParsePnpmUnclosedInlineResolution: an inline resolution mapping with no closing brace makes
// the file malformed at its line, and complete inline and block mappings are read.
func TestParsePnpmUnclosedInlineResolution(t *testing.T) {
	broken := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "\n"
	if result := parsePnpm([]byte(broken)); !result.Malformed || result.ErrorLine != 6 {
		t.Errorf("unclosed: %+v, want malformed at line 6", result)
	}
	whole := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
		"  b@1.0.0:\n    resolution:\n      integrity: " + integrityB + "\n"
	result := parsePnpm([]byte(whole))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"a@1.0.0 -/- remote - ++", "b@1.0.0 -/- remote - ++"}) {
		t.Errorf("entries = %q", got)
	}
}

// TestNonRegistryEntryWithoutASemanticVersionIsSkipped: a package from git, a path or a URL whose
// file records a version that is not a semantic version is skipped without a count, in each
// format that records such a version, and a registry package with one is counted. Bun writes such
// a package's source as its version, which the Bun tests cover.
func TestNonRegistryEntryWithoutASemanticVersionIsSkipped(t *testing.T) {
	gitLocation := "git+ssh://git@github.com/o/hammer.js.git#0123456789abcdef"
	for name, testCase := range map[string]struct {
		result      parseResult
		want        []string
		wantDropped int
	}{
		"npm version 3": {result: parseNPM([]byte(`{"lockfileVersion": 3, "packages": {
		  "": {"dependencies": {"hammerjs": "git://github.com/o/hammer.js", "local": "file:../local"}},
		  "node_modules/hammerjs": {"version": "1.0.7dev", "resolved": "` + gitLocation + `"},
		  "node_modules/local": {"resolved": "../local", "link": true},
		  "../local": {"name": "local", "version": "dev"},
		  "node_modules/ok": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/ok/-/ok-1.0.0.tgz"},
		  "node_modules/bad": {"version": "1.0.7dev", "resolved": "https://registry.npmjs.org/bad/-/bad.tgz"}}}`)),
			want:        []string{"ok@1.0.0 indirect/prod remote registry.npmjs.org -"},
			wantDropped: 1},
		"npm version 1": {result: parseNPM([]byte(`{"lockfileVersion": 1, "dependencies": {
		  "hammerjs": {"version": "1.0.7dev", "resolved": "` + gitLocation + `",
		    "dependencies": {"child": {"version": "2.0.0"}}},
		  "nameless": {"resolved": "` + gitLocation + `"},
		  "bad": {"version": "1.0.x", "resolved": "https://registry.npmjs.org/bad/-/bad.tgz"}}}`)),
			want: []string{"child@2.0.0 -/prod - - -"}, wantDropped: 1},
		"Yarn Classic": {result: parseYarn([]byte("# yarn lockfile v1\n\n" +
			"\"hammerjs@git+https://github.com/o/hammer.js.git\":\n  version \"1.0.7dev\"\n" +
			"  resolved \"git+https://github.com/o/hammer.js.git#0123456789abcdef\"\n\n" +
			"shorthand@o/shorthand:\n  version \"dev\"\n  resolved \"https://codeload.github.com/o/shorthand/tar.gz/abc\"\n\n" +
			"local@file:../local:\n  version \"dev\"\n\n" +
			"bad@^1.0.0:\n  version \"1.0.x\"\n  resolved \"https://registry.yarnpkg.com/bad/-/bad-1.0.0.tgz\"\n")),
			wantDropped: 1},
		"Yarn Berry": {result: parseYarn([]byte("__metadata:\n  version: 8\n\n" +
			"\"hammerjs@https://github.com/o/hammer.js.git#commit=abc\":\n  version: 1.0.7dev\n" +
			"  resolution: \"hammerjs@https://github.com/o/hammer.js.git#commit=abc\"\n\n" +
			"\"local@portal:../local::locator=app%40workspace%3A.\":\n  version: dev\n" +
			"  resolution: \"local@portal:../local::locator=app%40workspace%3A.\"\n\n" +
			"\"patched@patch:patched@https%3A//example.com/patched.tgz#./p.patch\":\n  version: dev\n" +
			"  resolution: \"patched@patch:patched@https%3A//example.com/patched.tgz#./p.patch::version=dev&hash=1\"\n\n" +
			"\"bad@npm:^1.0.0\":\n  version: 1.0.x\n  resolution: \"bad@npm:1.0.0\"\n")),
			wantDropped: 1},
		"pnpm": {result: parsePnpm([]byte("lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  hammerjs@https://codeload.github.com/o/hammer.js/tar.gz/abc:\n" +
			"    resolution: {tarball: https://codeload.github.com/o/hammer.js/tar.gz/abc}\n    version: 1.0.7dev\n\n" +
			"  bad@1.0.x:\n    resolution: {integrity: " + integrityA + "}\n")),
			wantDropped: 1},
	} {
		if got := briefs(testCase.result); !reflect.DeepEqual(got, testCase.want) ||
			testCase.result.Dropped != testCase.wantDropped || testCase.result.Malformed {
			t.Errorf("%s: entries = %q, dropped %d, malformed %v, want %q and %d dropped", name, got,
				testCase.result.Dropped, testCase.result.Malformed, testCase.want, testCase.wantDropped)
		}
	}
}

// TestYarnBerryArchiveURLResolutionIsItsOwnEntry: a yarn.lock `npm:` resolution with
// `::__archiveUrl=` and the plain resolution at the same version are two entries, each with its
// own relationship, and the archive URL's host is reported.
func TestYarnBerryArchiveURLResolutionIsItsOwnEntry(t *testing.T) {
	archive := "npm:1.0.0::__archiveUrl=https%3A%2F%2Fmirror.example.com%2Fa-1.0.0.tgz"
	data := "__metadata:\n  version: 8\n\n" +
		"\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  checksum: 10c0/aaaa\n\n" +
		"\"a@" + archive + "\":\n  version: 1.0.0\n  resolution: \"a@" + archive + "\"\n  checksum: 10c0/bbbb\n\n" +
		"\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
		"  dependencies:\n    a: \"npm:1.0.0\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 direct_root/- remote - +", "a@1.0.0 indirect/- remote mirror.example.com +"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestYarnBerryArchiveURLIsCheckedAsTheLocation: a query or a credential format in an archive URL
// is counted in values_dropped and the row keeps its kind, and two archive URLs on one host are two
// rows.
func TestYarnBerryArchiveURLIsCheckedAsTheLocation(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	entry := func(url string) string {
		locator := "a@npm:1.0.0::__archiveUrl=" + url
		return "\"" + locator + "\":\n  version: 1.0.0\n  resolution: \"" + locator + "\"\n  checksum: 10c0/aaaa\n\n"
	}
	data := "__metadata:\n  version: 8\n\n" +
		entry("https%3A%2F%2Fmirror.example.com%2Fa-1.0.0.tgz%3Ftoken%3Done") +
		entry("https%3A%2F%2Fmirror.example.com%2F"+token+"%2Fa-1.0.0.tgz") +
		entry("https://mirror.example.com/plain+name.tgz")
	result := parseYarn([]byte(data))
	want := []string{"a@1.0.0 -/- remote mirror.example.com +", "a@1.0.0 -/- remote mirror.example.com +",
		"a@1.0.0 -/- remote mirror.example.com +"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.DroppedValues != 2 || result.Dropped != 0 {
		t.Errorf("entries = %q, dropped values %d, dropped %d, want %q and two dropped values", got,
			result.DroppedValues, result.Dropped, want)
	}
	for locator, want := range map[string]string{
		"npm:1.0.0": "", "npm:1.0.0::__archiveUrl=https%3A%2F%2Fa.example%2Fb+c.tgz": "https://a.example/b c.tgz",
		"npm:1.0.0::x=1&__archiveUrl=https%3A%2F%2Fa.example%2F": "https://a.example/",
	} {
		if got, unread := yarnArchiveURL(locator); got != want || unread {
			t.Errorf("yarnArchiveURL(%q) = %q, %v, want %q", locator, got, unread, want)
		}
	}
	if got, unread := yarnArchiveURL("npm:1.0.0::__archiveUrl=%zz"); got != "" || !unread {
		t.Errorf("an undecodable archive URL = %q, %v, want empty and unread", got, unread)
	}
}

// TestYarnArchiveURLThatDoesNotDecode: an `__archiveUrl` that does not decode is a dropped value,
// and the entry is still listed, with no host, apart from the plain locator.
func TestYarnArchiveURLThatDoesNotDecode(t *testing.T) {
	data := "__metadata:\n  version: 8\n\n" +
		"\"a@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fm.example.com%2Fa.tgz%zz\"\n  checksum: 10/aa\n\n" +
		"\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  checksum: 10/aa\n"
	result := parseYarn([]byte(data))
	want := []string{"a@1.0.0 -/- remote - +", "a@1.0.0 -/- remote - +"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.DroppedValues != 1 || result.Dropped != 0 {
		t.Errorf("entries = %q, dropped values %d, dropped %d, want %q and one dropped value", got,
			result.DroppedValues, result.Dropped, want)
	}
}

// TestYarnBerryPatchLocatorsAreSeparateEntries: two patches of one registry version are two
// entries, each recorded by Yarn's cache checksum, and neither merges with the unpatched package.
func TestYarnBerryPatchLocatorsAreSeparateEntries(t *testing.T) {
	patch := func(file, hash string) string {
		return "a@patch:a@npm%3A1.0.0#./" + file + "::version=1.0.0&hash=" + hash +
			"&locator=app%40workspace%3A."
	}
	data := "__metadata:\n  version: 8\n\n" +
		"\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  checksum: 10c0/aaaa\n\n" +
		"\"" + patch("one.patch", "111") + "\":\n  version: 1.0.0\n  resolution: \"" + patch("one.patch", "111") +
		"\"\n  checksum: 10c0/bbbb\n\n" +
		"\"" + patch("two.patch", "222") + "\":\n  version: 1.0.0\n  resolution: \"" + patch("two.patch", "222") +
		"\"\n  checksum: 10c0/cccc\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 -/- - - +", "a@1.0.0 -/- - - +", "a@1.0.0 -/- remote - +"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestLocalLocationsAreSeparateEntries: two directories with the same package name and version are
// two entries, and every reference to one directory is one entry.
func TestLocalLocationsAreSeparateEntries(t *testing.T) {
	portal := func(dir string) string { return "local@portal:" + dir + "::locator=app%40workspace%3A." }
	for name, testCase := range map[string]struct {
		result parseResult
		want   []string
	}{
		"Yarn Berry portals": {result: parseYarn([]byte("__metadata:\n  version: 8\n\n" +
			"\"" + portal("../one") + "\":\n  version: 1.0.0\n  resolution: \"" + portal("../one") + "\"\n\n" +
			"\"" + portal("../two") + "\":\n  version: 1.0.0\n  resolution: \"" + portal("../two") + "\"\n")),
			want: []string{"local@1.0.0 -/- local - -", "local@1.0.0 -/- local - -"}},
		"npm links": {result: parseNPM([]byte(`{"lockfileVersion": 3, "packages": {
			  "": {"dependencies": {"one": "file:../one", "two": "file:../two", "again": "file:../one"}},
			  "node_modules/one": {"resolved": "../one", "link": true},
			  "node_modules/again": {"resolved": "../one", "link": true},
			  "../one": {"name": "local", "version": "1.0.0"},
			  "node_modules/two": {"resolved": "../two", "link": true},
			  "../two": {"name": "local", "version": "1.0.0"}}}`)),
			want: []string{"local@1.0.0 direct_root/prod local - -", "local@1.0.0 direct_root/prod local - -"}},
		"Yarn Classic ranges": {result: parseYarn([]byte("# yarn lockfile v1\n\n" +
			"\"local@file:../one\":\n  version \"1.0.0\"\n\n\"local@file:../two\":\n  version \"1.0.0\"\n")),
			want: []string{"local@1.0.0 -/- local - -", "local@1.0.0 -/- local - -"}},
		"pnpm directories": {result: parsePnpm([]byte("lockfileVersion: '9.0'\n\npackages:\n\n" +
			"  local@file:../one:\n    resolution: {directory: ../one, type: directory}\n    version: 1.0.0\n\n" +
			"  local@file:../two:\n    resolution: {directory: ../two, type: directory}\n    version: 1.0.0\n")),
			want: []string{"local@1.0.0 -/- local - -", "local@1.0.0 -/- local - -"}},
	} {
		clean(t, testCase.result)
		if got := briefs(testCase.result); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: entries = %q, want %q", name, got, testCase.want)
		}
	}
}

// TestParseBunDeclarationsPastThePackageCap: a file with more package records than are read still
// has every workspace's declarations read, and reports the truncation.
func TestParseBunDeclarationsPastThePackageCap(t *testing.T) {
	var data strings.Builder
	data.WriteString(`{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"x": "1"},
	  "devDependencies": {"a": "1"}}}, "packages": {"a": ["a@1.0.0", "", {}, ""]`)
	for index := range maxRecordsPerFile {
		data.WriteString(`, "p` + strconv.Itoa(index) + `": ["p` + strconv.Itoa(index) + `@1.0.0", "", {}, ""]`)
	}
	data.WriteString("}}")
	result := parseBun([]byte(data.String()))
	if !result.Truncated || len(result.Entries) == 0 || brief(result.Entries[0]) != "a@1.0.0 direct_root/dev remote - -" {
		t.Errorf("truncated = %v, first entry %+v", result.Truncated, result.Entries[:min(1, len(result.Entries))])
	}
}

// TestParseBunVersionlessForms: the identifiers Bun writes for a package with no registry version
// are skipped without a count, and a registry identifier whose version is not a semantic version
// is counted.
func TestParseBunVersionlessForms(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {
	  "app": ["app@root:", {}],
	  "member": ["member@workspace:packages/member"],
	  "dir": ["dir@file:../dir", {}],
	  "linked": ["linked@link:linked", {}],
	  "gitdep": ["gitdep@git+https://example.com/o/r.git#abc", {}, "abc"],
	  "ghdep": ["ghdep@github:o/r#abc", {}, "o-r-abc"],
	  "remote": ["remote@https://example.com/remote.tgz", {}],
	  "localtgz": ["localtgz@vendor/localtgz-1.0.0.tgz", {}],
	  "baretgz": ["baretgz@baretgz-1.0.0.TGZ", {}],
	  "tar": ["tar@vendor/foo-1.2.3.tar", {}],
	  "baretar": ["baretar@baretar-1.0.0.TAR", {}],
	  "bad": ["bad@1.0.x", "", {}, ""],
	  "odd": ["odd@unknown:1.0.0", "", {}, ""],
	  "ok": ["ok@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	if result.Dropped != 2 || result.Malformed || !reflect.DeepEqual(briefs(result), []string{"ok@1.0.0 indirect/- remote - ++"}) {
		t.Errorf("result = %+v, want ok listed and bad counted", result)
	}
}

// TestParsePnpmPackagesPastTheNameCap: importers that declare more names than are kept do not stop
// the packages from being read.
func TestParsePnpmPackagesPastTheNameCap(t *testing.T) {
	var data strings.Builder
	data.WriteString("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n")
	for index := range maxRecordsPerFile + 1 {
		data.WriteString("      d" + strconv.Itoa(index) + ":\n        specifier: ^1.0.0\n        version: 1.0.0\n")
	}
	data.WriteString("\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n")
	result := parsePnpm([]byte(data.String()))
	if !result.Truncated || !reflect.DeepEqual(briefs(result), []string{"a@1.0.0 indirect/- remote - ++"}) {
		t.Errorf("truncated = %v, entries = %q", result.Truncated, briefs(result))
	}
}

// TestParsePnpmSourceKeysMatchOnlyByKey: a root declaration of a registry version makes the
// registry entry direct and not a tarball entry with the same name and version.
func TestParsePnpmSourceKeysMatchOnlyByKey(t *testing.T) {
	url := "https://example.com/foo-1.0.0.tgz"
	data := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
		"      foo:\n        specifier: ^1.0.0\n        version: 1.0.0\n\n" +
		"packages:\n\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
		"  foo@" + url + ":\n    resolution: {tarball: " + url + "}\n    version: 1.0.0\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{"foo@1.0.0 direct_root/prod remote - ++", "foo@1.0.0 indirect/- remote example.com -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParsePnpmRegistryQualifiedKeys: a `<name>@<registryName>:<version>` key, which pnpm writes for
// a named registry with no name, version or tarball fields, is listed at its version, apart from
// the default registry's copy with the same integrity, and the importer's value names its key.
func TestParsePnpmRegistryQualifiedKeys(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
		"      foo:\n        specifier: work:^1.0.0\n        version: work:1.0.0\n" +
		"      bar-alias:\n        specifier: work:bar@2.0.0\n        version: bar@work:2.0.0\n\n" +
		"packages:\n\n  'bar@work:2.0.0':\n    resolution: {integrity: " + integrityB + "}\n\n" +
		"  foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
		"  'foo@work:1.0.0':\n    resolution: {integrity: " + integrityA + "}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{"bar@2.0.0 direct_root/prod remote - ++", "foo@1.0.0 indirect/- remote - ++",
		"foo@1.0.0 direct_root/prod remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestNPMWorkspaceInclusionCancelsAnEarlierExclusion: an including pattern that an earlier
// exclusion matches cancels it, as npm does, and an exclusion after an including pattern applies.
func TestNPMWorkspaceInclusionCancelsAnEarlierExclusion(t *testing.T) {
	for patterns, members := range map[string]map[string]bool{
		`["packages/**", "!packages/b/**", "packages/b/a"]`: {"packages/b/a": true, "packages/b/x": true, "packages/c": true},
		`["packages/*", "!packages/b"]`:                     {"packages/b": false, "packages/c": true},
		`["!packages/b", "packages/b"]`:                     {"packages/b": true},
		`["packages/**", "!packages/b/**", "packages/c"]`:   {"packages/b/x": false, "packages/c": true},
	} {
		var budget recordBudget
		workspaces := npmWorkspacePatterns([]byte(patterns), &budget)
		for target, want := range members {
			if got := workspaces.match(target); got != want {
				t.Errorf("%s: match(%q) = %v, want %v", patterns, target, got, want)
			}
		}
	}
}

// TestParseNPMVersion1ChildrenOfAnUnversionedEntry: a registry entry with no version is counted,
// and the packages nested under it are still listed.
func TestParseNPMVersion1ChildrenOfAnUnversionedEntry(t *testing.T) {
	data := `{"lockfileVersion": 1, "dependencies": {
	  "parent": {"resolved": "https://registry.npmjs.org/parent/-/parent-1.0.0.tgz",
	    "dependencies": {"child": {"version": "2.0.0", "integrity": "` + integrityA + `"}}}}}`
	result := parseNPM([]byte(data))
	if result.Dropped != 1 || !reflect.DeepEqual(briefs(result), []string{"child@2.0.0 -/prod - - ++"}) {
		t.Errorf("result = %+v, want child listed and parent counted", result)
	}
}

// TestNPMWorkspaceMatchingIsBounded: a pattern of many `**` segments matched against a deep path
// takes time linear in the file and bounded memory, and the file has a finding that names the
// bound rather than the record cap.
func TestNPMWorkspaceMatchingIsBounded(t *testing.T) {
	build := func(size int) string {
		count := size / 5
		return `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + strings.Repeat("**/", count) +
			`z"]}, "` + strings.Repeat("x/", count) + `lib": {"version": "1.0.0"},
			"node_modules/a": {"version": "1.0.0"}}}`
	}
	result := within(t, parseNPM, build)
	if result.WorkspaceLimit != maxWorkspaceMatchWork || result.Truncated || len(result.Entries) != 1 {
		t.Errorf("result = %+v, want a listed and the match bound reported", result)
	}
	if raceEnabled {
		return
	}
	if _, allocated := allocatedBy(parseNPM, []byte(build(1<<20))); allocated > 32<<20 {
		t.Errorf("parsing allocated %d bytes, want at most 32 MiB", allocated)
	}
}

// TestNPMWorkspaceBraces: a `{a,b}` group expands as minimatch expands it for npm, a group with no
// comma is text, and expansions past maxWorkspaceGlobs report that bound.
func TestNPMWorkspaceBraces(t *testing.T) {
	for patterns, members := range map[string]map[string]bool{
		`["packages/{a,b}"]`:     {"packages/a": true, "packages/b": true, "packages/c": false},
		`["packages/{a,{b,c}}"]`: {"packages/a": true, "packages/c": true, "packages/d": false},
		`["{apps,libs}/*"]`:      {"apps/x": true, "libs/y": true, "tools/z": false},
		`["packages/{a}"]`:       {"packages/{a}": true, "packages/a": false},
		`["packages/*", "!packages/{b,c}"]`: {"packages/a": true, "packages/b": false,
			"packages/c": false},
	} {
		var budget recordBudget
		workspaces := npmWorkspacePatterns([]byte(patterns), &budget)
		for target, want := range members {
			if got := workspaces.match(target); got != want {
				t.Errorf("%s: match(%q) = %v, want %v", patterns, target, got, want)
			}
		}
		if workspaces.limit != 0 {
			t.Errorf("%s: limit = %d", patterns, workspaces.limit)
		}
	}
	var budget recordBudget
	// Three groups of four alternatives are 64 expansions, and four groups 256.
	if workspaces := npmWorkspacePatterns([]byte(`["{a,b,c,d}/{a,b,c,d}/{a,b,c,d}"]`), &budget); workspaces.limit != 0 ||
		len(workspaces.exact) != 64 {
		t.Errorf("64 expansions: limit %d, %d kept", workspaces.limit, len(workspaces.exact))
	}
	if workspaces := npmWorkspacePatterns([]byte(`["{a,b,c,d}/{a,b,c,d}/{a,b,c,d}/{a,b,c,d}"]`), &budget); workspaces.limit != maxWorkspaceGlobs ||
		len(workspaces.exact) != 0 {
		t.Errorf("256 expansions: limit %d, %d kept", workspaces.limit, len(workspaces.exact))
	}
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"workspaces": ["packages/{a,b}"]},
	  "node_modules/a": {"resolved": "packages/a", "link": true}, "packages/a": {"name": "a", "version": "1.0.0"},
	  "node_modules/c": {"resolved": "packages/c", "link": true}, "packages/c": {"name": "c", "version": "1.0.0"}}}`
	if got := briefs(parseNPM([]byte(data))); !reflect.DeepEqual(got, []string{"c@1.0.0 indirect/prod local - -"}) {
		t.Errorf("entries = %q, want the member a skipped and c listed", got)
	}
}

// TestNPMWorkspaceGlobCapNamesItsLimit: more wildcard patterns than are read give a finding with
// the pattern cap as its limit, not entries_truncated with the record cap.
func TestNPMWorkspaceGlobCapNamesItsLimit(t *testing.T) {
	patterns := make([]string, maxWorkspaceGlobs+1)
	for index := range patterns {
		patterns[index] = strconv.Quote("group" + strconv.Itoa(index) + "/*")
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": [` + strings.Join(patterns, ",") +
		`]}, "node_modules/a": {"version": "1.0.0"}}}`
	parsed := parseFile(packageLockFile, []byte(data))
	want := []projectscan.Warning{{Code: warnWorkspacesTruncated, Limit: maxWorkspaceGlobs}}
	if !reflect.DeepEqual(parsed.Findings, want) || parsed.Value.Truncated {
		t.Errorf("findings = %+v, truncated %v, want %+v", parsed.Findings, parsed.Value.Truncated, want)
	}
}

// TestNPMWorkspaceLiteralsAfterTheGlobCap: once maxWorkspaceGlobs wildcard patterns are kept, a
// pattern without a wildcard, written plainly or as a brace pattern, is still kept, because it is
// looked up rather than matched. A brace pattern that expands into a wildcard is refused whole.
func TestNPMWorkspaceLiteralsAfterTheGlobCap(t *testing.T) {
	patterns := make([]string, 0, maxWorkspaceGlobs+3)
	for index := range maxWorkspaceGlobs {
		patterns = append(patterns, strconv.Quote("group"+strconv.Itoa(index)+"/*"))
	}
	patterns = append(patterns, `"tools/cli"`, `"apps/{web,docs}"`, `"libs/{a,b*}"`)
	var budget recordBudget
	workspaces := npmWorkspacePatterns([]byte("["+strings.Join(patterns, ",")+"]"), &budget)
	for target, want := range map[string]bool{"tools/cli": true, "apps/web": true, "apps/docs": true,
		"group3/x": true, "libs/a": false, "libs/b1": false} {
		if got := workspaces.match(target); got != want {
			t.Errorf("match(%q) = %v, want %v", target, got, want)
		}
	}
	if len(workspaces.globs) != maxWorkspaceGlobs || workspaces.limit != maxWorkspaceGlobs {
		t.Errorf("%d globs kept, limit %d, want %d and the pattern bound", len(workspaces.globs),
			workspaces.limit, maxWorkspaceGlobs)
	}
}

// TestParsePnpmDeclarationsMergeEachPartApart: the root's dev declaration and a member's prod one
// of the same version give the root's relationship and the broadest type.
func TestParsePnpmDeclarationsMergeEachPartApart(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    devDependencies:\n" +
		"      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n\n" +
		"  packages/lib:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n\n" +
		"packages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"a@1.0.0 direct_root/prod remote - ++"}) {
		t.Errorf("entries = %q", got)
	}
}

// TestParseNPMPeerAlsoDevIsPeer: npm writes only the dev flag for a package the root declares in
// both peerDependencies and devDependencies, and the row is peer. A dev-only declaration stays dev,
// and a package with no dev flag keeps its own type.
func TestParseNPMPeerAlsoDevIsPeer(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"peerDependencies": {"both": "^1", "shipped": "^1"}, "devDependencies": {"both": "^1", "tool": "^1"},
	    "dependencies": {"shipped": "^1"}},
	  "node_modules/both": {"version": "1.0.0", "dev": true},
	  "node_modules/tool": {"version": "1.0.0", "dev": true},
	  "node_modules/shipped": {"version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"both@1.0.0 direct_root/peer - - -", "shipped@1.0.0 direct_root/prod - - -",
		"tool@1.0.0 direct_root/dev - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestByteOrderMarkIsRemoved: npm and pnpm remove a UTF-8 byte order mark before reading a
// lockfile, and so does the table.
func TestByteOrderMarkIsRemoved(t *testing.T) {
	bom := "\xef\xbb\xbf"
	for name, result := range map[string]parseResult{
		"npm": parseNPM([]byte(bom + `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}}`)),
		"pnpm": parsePnpm([]byte(bom + "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n" +
			"    resolution: {integrity: " + integrityA + "}\n")),
	} {
		if result.Malformed || len(result.Entries) != 1 {
			t.Errorf("%s: %+v, want a listed", name, result)
		}
	}
}

// TestALongNameRepeatedCostsNoMemory: a name or key of 256 KiB repeated over many records of a
// small file is never combined with each record, so a parse allocates little more than the file.
// The pnpm file repeats a dependency's `version` key, which makes it malformed, within the same
// bound.
func TestALongNameRepeatedCostsNoMemory(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	long := strings.Repeat("a", 256<<10)
	var pnpm, bun, npm strings.Builder
	pnpm.WriteString("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      " + long + ":\n")
	bun.WriteString(`{"lockfileVersion": 1, "workspaces": {"": {}, "packages/w": {"name": "` + long + `", "dependencies": {`)
	npm.WriteString(`{"lockfileVersion": 3, "packages": {"packages/` + long + `": {"dependencies": {`)
	for index := range 2000 {
		separator := ","
		if index == 0 {
			separator = ""
		}
		pnpm.WriteString("        version: 1.0.0\n")
		bun.WriteString(separator + `"d` + strconv.Itoa(index) + `": "1"`)
		npm.WriteString(separator + `"d` + strconv.Itoa(index) + `": "1"`)
	}
	bun.WriteString(`}}}, "packages": {}}`)
	npm.WriteString(`}}}}`)
	for name, testCase := range map[string]struct {
		parse func([]byte) parseResult
		data  string
	}{
		"pnpm importers": {parsePnpm, pnpm.String()},
		"Bun workspaces": {parseBun, bun.String()},
		"npm members":    {parseNPM, npm.String()},
	} {
		if result, allocated := allocatedBy(testCase.parse, []byte(testCase.data)); result.Malformed !=
			(name == "pnpm importers") || allocated > 16<<20 {
			t.Errorf("%s: malformed %v, allocated %d bytes for %d, want at most 16 MiB", name,
				result.Malformed, allocated, len(testCase.data))
		}
	}
}

// TestYarnBerryChecksummedTarballsAreSeparateEntries: two tarball URLs at one version, each with
// only Yarn's cache checksum, are two entries.
func TestYarnBerryChecksummedTarballsAreSeparateEntries(t *testing.T) {
	data := "__metadata:\n  version: 8\n\n" +
		"\"a@https://one.example.com/a.tgz\":\n  version: 1.0.0\n  resolution: \"a@https://one.example.com/a.tgz\"\n  checksum: 10c0/aaaa\n\n" +
		"\"a@https://one.example.com/a-fork.tgz\":\n  version: 1.0.0\n  resolution: \"a@https://one.example.com/a-fork.tgz\"\n  checksum: 10c0/bbbb\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	if got := briefs(result); len(got) != 2 {
		t.Errorf("entries = %q, want two", got)
	}
}

// TestYarnClassicTarballPathIsLocal: Classic writes a tarball a range names by its path as a
// resolved location with no scheme, which is local and keyed by its path, so two such tarballs at
// one version are two rows, and an https tarball stays remote.
func TestYarnClassicTarballPathIsLocal(t *testing.T) {
	entry := func(spec, resolved string) string {
		return "\"foo@" + spec + "\":\n  version \"1.0.0\"\n  resolved \"" + resolved + "\"\n\n"
	}
	data := "# yarn lockfile v1\n\n\n" + entry("./vendor/foo-1.0.0.tgz", "./vendor/foo-1.0.0.tgz#abc") +
		entry("other/foo-1.0.0.tgz", "other/foo-1.0.0.tgz#def") +
		entry("https://example.com/foo-1.0.0.tgz", "https://example.com/foo-1.0.0.tgz#abc")
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"foo@1.0.0 -/- local - -", "foo@1.0.0 -/- local - -", "foo@1.0.0 -/- remote example.com -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	for location, want := range map[string]bool{`C:\vendor\foo.tgz#a`: true, "/abs/foo.tgz#a": true,
		"https://example.com/foo.tgz": false, "file:foo.tgz": false, "": false} {
		if got := classicLocalPath(location); got != want {
			t.Errorf("classicLocalPath(%q) = %v, want %v", location, got, want)
		}
	}
}

// TestParseNPMLinkIntoAnotherNodeModules: a `file:` link whose target is under a node_modules
// directory outside the linked strategy's store, in the project or outside it, is a local row
// keyed by the target's path, and the target is not listed by its own key.
func TestParseNPMLinkIntoAnotherNodeModules(t *testing.T) {
	link := func(name, target string) string {
		return `"node_modules/` + name + `": {"resolved": "` + target + `", "link": true},
	  "` + target + `": {"name": "linked", "version": "1.2.3"}`
	}
	for name, testCase := range map[string]struct {
		links []string
		want  []string
	}{
		"two outside": {[]string{link("a", "../cache-a/node_modules/linked"), link("b", "../cache-b/node_modules/linked")},
			[]string{"linked@1.2.3 direct_root/prod local - -", "linked@1.2.3 direct_root/prod local - -"}},
		"one outside": {[]string{link("a", "../cache-a/node_modules/linked")},
			[]string{"linked@1.2.3 direct_root/prod local - -"}},
		"one inside": {[]string{link("a", "vendor/node_modules/linked")},
			[]string{"linked@1.2.3 direct_root/prod local - -"}},
	} {
		data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "file:x", "b": "file:y"}},
	  ` + strings.Join(testCase.links, ",\n") + `}}`
		result := parseNPM([]byte(data))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: entries = %q, want %q", name, got, testCase.want)
		}
	}
}

// TestParseNPMLinkedStrategyDeclarations: a declared name that is a link into node_modules/.store,
// as npm's linked install strategy writes, makes the link's target direct.
func TestParseNPMLinkedStrategyDeclarations(t *testing.T) {
	store := "node_modules/.store/a@1.0.0/node_modules/a"
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"dependencies": {"a": "^1"}, "devDependencies": {"b": "^1"}},
	  "node_modules/a": {"resolved": "` + store + `", "link": true},
	  "` + store + `": {"version": "1.0.0", "integrity": "` + integrityA + `"},
	  "node_modules/.store/c@1.0.0/node_modules/c": {"version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 direct_root/prod - - ++", "c@1.0.0 indirect/prod - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseNPMLinkedStrategyStoreLayout: npm 11's linked strategy (saveLinkedHiddenLockfile and
// the isolated reifier in arborist) keys each store package as
// node_modules/.store/<name>@<version>-<hash>/node_modules/<name>, links each declared name and each
// store package's dependency to it, and writes an empty entry for each store directory, a scoped
// name's included. The store directories are skipped without a count, and the declared packages
// are direct.
func TestParseNPMLinkedStrategyStoreLayout(t *testing.T) {
	keyA, keyB, keyC := "a@1.0.0-AbCd1234_-xyzQ", "b@2.0.0-ZyXw9876-_abcQ", "@s/c@3.0.0-Qwer5678abcdEF"
	store := func(key, name string) string { return "node_modules/.store/" + key + "/node_modules/" + name }
	data := `{"name": "app", "lockfileVersion": 3, "requires": true, "packages": {
	  "": {"name": "app", "dependencies": {"a": "^1.0.0"}, "devDependencies": {"@s/c": "^3.0.0"}},
	  "node_modules/a": {"resolved": "` + store(keyA, "a") + `", "link": true},
	  "node_modules/@s/c": {"resolved": "` + store(keyC, "@s/c") + `", "link": true},
	  "node_modules/.store/` + keyA + `": {},
	  "node_modules/.store/` + keyB + `": {},
	  "node_modules/.store/` + keyC + `": {},
	  "` + store(keyA, "a") + `": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "` + integrityA + `", "dependencies": {"b": "^2.0.0"}},
	  "` + store(keyA, "b") + `": {"resolved": "` + store(keyB, "b") + `", "link": true},
	  "` + store(keyB, "b") + `": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/b/-/b-2.0.0.tgz", "integrity": "` + integrityB + `"},
	  "` + store(keyC, "@s/c") + `": {"version": "3.0.0", "resolved": "https://registry.npmjs.org/@s/c/-/c-3.0.0.tgz", "integrity": "` + integrityA + `", "dev": true}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"@s/c@3.0.0 direct_root/dev remote registry.npmjs.org ++",
		"a@1.0.0 direct_root/prod remote registry.npmjs.org ++", "b@2.0.0 indirect/prod remote registry.npmjs.org ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParseYarnBerryManyDependenciesOfAPackage: a package entry with more dependencies than the
// name budget does not stop the entries after it, and a workspace's past the budget is truncated.
func TestParseYarnBerryManyDependenciesOfAPackage(t *testing.T) {
	var data strings.Builder
	data.WriteString("__metadata:\n  version: 8\n\n\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  dependencies:\n")
	for index := range maxRecordsPerFile + 5 {
		data.WriteString("    d" + strconv.Itoa(index) + ": \"npm:1.0.0\"\n")
	}
	data.WriteString("\n\"b@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"b@npm:1.0.0\"\n")
	result := parseYarn([]byte(data.String()))
	if result.Truncated || len(result.Entries) != 2 {
		t.Errorf("truncated %v, entries %q, want a and b", result.Truncated, briefs(result))
	}
	workspace := strings.Replace(data.String(), "resolution: \"a@npm:1.0.0\"", "resolution: \"a@workspace:.\"", 1)
	if result := parseYarn([]byte(workspace)); !result.Truncated {
		t.Errorf("workspace: truncated %v, want true", result.Truncated)
	}
}

// TestParsePnpmTabAfterSpaces: a tab after leading spaces is tab indentation.
func TestParsePnpmTabAfterSpaces(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n  \tresolution: {integrity: " + integrityA + "}\n"
	if result := parsePnpm([]byte(data)); !result.Malformed || result.ErrorLine != 6 {
		t.Errorf("result = %+v, want malformed at line 6", result)
	}
}

// TestNPMWorkspaceNestedBracesAreBounded: a pattern of thousands of nested groups is refused
// within the bound on open braces, in one scan before anything is copied, and the file still lists
// its packages with the workspace finding.
func TestNPMWorkspaceNestedBracesAreBounded(t *testing.T) {
	build := func(size int) string {
		count := size / 4
		return `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + strings.Repeat("{a,", count) +
			"x" + strings.Repeat("}", count) + `"]}, "node_modules/a": {"version": "1.0.0"}}}`
	}
	if result := within(t, parseNPM, build); result.WorkspaceLimit != maxWorkspaceGlobs ||
		len(result.Entries) != 1 {
		t.Errorf("result = %+v, want a listed and the pattern bound reported", result)
	}
	for _, count := range []int{1000, 5000} {
		result, allocated := allocatedBy(parseNPM, []byte(build(4*count)))
		if result.WorkspaceLimit != maxWorkspaceGlobs || len(result.Entries) != 1 {
			t.Errorf("%d groups: result = %+v, want a listed and the pattern bound reported", count, result)
		}
		if !raceEnabled && allocated > 4<<20 {
			t.Errorf("%d groups: allocated %d bytes, want at most 4 MiB", count, allocated)
		}
	}
}

// TestNPMWorkspaceBraceSequences: brace-expansion expands `{1..3}`, `{a..c}` and `{1..10..2}`
// sequences for minimatch, with a leading zero padding each value, and a sequence of more values
// than are kept reports the pattern bound.
func TestNPMWorkspaceBraceSequences(t *testing.T) {
	for patterns, members := range map[string]map[string]bool{
		`["packages/{1..3}"]`:     {"packages/1": true, "packages/3": true, "packages/4": false, "packages/{1..3}": false},
		`["packages/{c..a}"]`:     {"packages/a": true, "packages/b": true, "packages/d": false},
		`["packages/{1..10..2}"]`: {"packages/1": true, "packages/9": true, "packages/10": false},
		`["packages/{08..10}"]`:   {"packages/08": true, "packages/09": true, "packages/10": true, "packages/8": false},
		`["packages/{-1..1}"]`:    {"packages/-1": true, "packages/0": true, "packages/1": true},
		`["packages/{x,{1..2}}"]`: {"packages/x": true, "packages/2": true, "packages/3": false},
		`["packages/{1..}"]`:      {"packages/{1..}": true, "packages/1": false},
	} {
		var budget recordBudget
		workspaces := npmWorkspacePatterns([]byte(patterns), &budget)
		for target, want := range members {
			if got := workspaces.match(target); got != want {
				t.Errorf("%s: match(%q) = %v, want %v", patterns, target, got, want)
			}
		}
		if workspaces.limit != 0 {
			t.Errorf("%s: limit = %d", patterns, workspaces.limit)
		}
	}
	for _, pattern := range []string{"packages/{1..65}", "packages/{1..99999999999}"} {
		var budget recordBudget
		if workspaces := npmWorkspacePatterns([]byte(`["`+pattern+`"]`), &budget); workspaces.limit != maxWorkspaceGlobs ||
			len(workspaces.exact) != 0 {
			t.Errorf("%s: limit %d, %d kept, want the pattern bound", pattern, workspaces.limit, len(workspaces.exact))
		}
	}
}

// TestNPMWorkspaceMembershipIsDecidedOnce: a target matched as a member while the declarations
// are read is still a member when its link is read, after the match bound is spent.
func TestNPMWorkspaceMembershipIsDecidedOnce(t *testing.T) {
	cost := int64(len("packages/*")+1) * int64(len("packages/a")+2)
	workspaces := npmWorkspaces{exact: map[string]bool{}, excludedExact: map[string]bool{},
		globs: []string{"packages/*"}, work: maxWorkspaceMatchWork - cost}
	packages := map[string]npmPackage{
		"":                 {declared: map[string]string{"a": dependencyTypeProd}},
		"packages/a":       {Name: "a", Version: "1.0.0", declared: map[string]string{"b": dependencyTypeProd}},
		"node_modules/a":   {Resolved: "packages/a", Link: true},
		"node_modules/b":   {Version: "2.0.0"},
		"node_modules/zzz": {Version: "3.0.0"},
	}
	gathered := newCollector("3")
	gathered.result.WorkspaceLimit = npmPackages(gathered, packages, workspaces, &recordBudget{})
	result := gathered.finish()
	want := []string{"b@2.0.0 direct_workspace/prod - - -", "zzz@3.0.0 indirect/prod - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestNPMWorkspaceUncheckedExclusionIsNotAMember: a path an including pattern matches is not a
// member when the cost cap leaves an excluding pattern unchecked, and the cap is reported.
func TestNPMWorkspaceUncheckedExclusionIsNotAMember(t *testing.T) {
	cost := int64(len("packages/*")+1) * int64(len("packages/b")+2)
	workspaces := npmWorkspaces{exact: map[string]bool{}, excludedExact: map[string]bool{},
		globs: []string{"packages/*"}, excludedGlobs: []string{"packages/[b]"},
		work: maxWorkspaceMatchWork - cost}
	if workspaces.match("packages/b") || workspaces.limit != maxWorkspaceMatchWork {
		t.Errorf("member with an unchecked exclusion, limit %d", workspaces.limit)
	}
}

// TestGlobMatchNegatedClasses: minimatch negates a class that starts with `!` as one that starts
// with `^`, and reads a `]` first in a class as a character of it.
func TestGlobMatchNegatedClasses(t *testing.T) {
	for _, testCase := range []struct {
		pattern, target string
		want            bool
	}{
		{"packages/[!a]", "packages/b", true}, {"packages/[!a]", "packages/a", false},
		{"packages/[^a]", "packages/b", true}, {"packages/[!]a]", "packages/]", false},
		{"packages/[!]a]", "packages/b", true}, {"packages/[a!]", "packages/!", true},
		{`packages/\[!a]`, "packages/[!a]", true}, {"packages/[!a][!b]", "packages/ba", true},
		{"packages/[!a][!b]", "packages/bb", false}, {"packages/[!]", "packages/b", false},
		{"packages/[]a]", "packages/]", true}, {"packages/[]a]", "packages/b", false},
		{"packages/[^]a]", "packages/b", true},
	} {
		if got := globMatch(testCase.pattern, testCase.target); got != testCase.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", testCase.pattern, testCase.target, got, testCase.want)
		}
	}
}

// TestNPMWorkspacePatternElementsAreCounted: every element of `workspaces` is a declared name
// before it is read, so a file of a million non-string elements is truncated at the name budget
// and allocates little, and a leading `/` or `./` and pairs of `!` are read as
// @npmcli/map-workspaces reads them.
func TestNPMWorkspacePatternElementsAreCounted(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": [0` + strings.Repeat(",0", 1<<20) +
		`]}, "node_modules/a": {"version": "1.0.0"}}}`
	result, allocated := allocatedBy(parseNPM, []byte(data))
	if !result.Truncated || len(result.Entries) != 1 {
		t.Errorf("result = %+v, want a listed and the file truncated", result)
	}
	if !raceEnabled && allocated > 16<<20 {
		t.Errorf("allocated %d bytes, want at most 16 MiB", allocated)
	}
	var budget recordBudget
	workspaces := npmWorkspacePatterns([]byte(`["/packages/*", ".//apps/x", "!!packages/a", "!!!packages/b"]`), &budget)
	for target, want := range map[string]bool{"packages/a": true, "packages/b": false, "packages/c": true,
		"apps/x": true} {
		if got := workspaces.match(target); got != want {
			t.Errorf("match(%q) = %v, want %v", target, got, want)
		}
	}
}

// TestCredentialInAnyLocationIsCounted: a known credential format in a location with no scheme,
// a scheme this table does not know, or an npm link's target, is counted in values_dropped, and
// the package is listed.
func TestCredentialInAnyLocationIsCounted(t *testing.T) {
	token := "ghp_" + strings.Repeat("a", 36)
	for _, location := range []string{"git+file:///tmp/" + token, "custom://" + token, "dir/" + token} {
		if _, ok := resolvedInfo(location); ok {
			t.Errorf("resolvedInfo(%q) is ok, want the credential counted", location)
		}
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "file:../` + token + `"}},
	  "node_modules/a": {"resolved": "../` + token + `", "link": true},
	  "../` + token + `": {"name": "a", "version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	if result.DroppedValues != 1 || !reflect.DeepEqual(briefs(result), []string{"a@1.0.0 direct_root/prod local - -"}) {
		t.Errorf("result = %+v, want a listed and one value counted", result)
	}
}

// TestParseYarnBerryPackagesAfterTheNameBudget: once a header's descriptors spend the declared
// names, later entries are still listed, and the file is truncated. The header is written as
// Berry's stringifySyml writes one over 1,024 characters, `? <header>` with `:` on the next line.
func TestParseYarnBerryPackagesAfterTheNameBudget(t *testing.T) {
	header := `"` + strings.Repeat("a@npm:^1.0.0, ", maxRecordsPerFile) + `a@npm:^1.0.0"`
	data := "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
		"  resolution: \"app@workspace:.\"\n  dependencies:\n    a: \"npm:^1.0.0\"\n    b: \"npm:^2.0.0\"\n\n" +
		"? " + header + "\n:\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n\n" +
		"\"b@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"b@npm:2.0.0\"\n"
	result := parseYarn([]byte(data))
	want := []string{"a@1.0.0 direct_root/- remote - -", "b@2.0.0 indirect/- remote - -"}
	if got := briefs(result); !result.Truncated || !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, truncated %v, want %q and truncated", got, result.Truncated, want)
	}
}

// TestParseYarnBerryBoundDescriptorMatchesItsWorkspace: two workspaces that declare the same
// relative range declare two packages, and each header descriptor bound by `::locator=` matches
// only the declaration of the workspace it names.
func TestParseYarnBerryBoundDescriptorMatchesItsWorkspace(t *testing.T) {
	data := `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    lib: "link:./lib"

"pkg-a@workspace:packages/a":
  version: 0.0.0-use.local
  resolution: "pkg-a@workspace:packages/a"
  dependencies:
    lib: "link:./lib"

"lib@link:./lib::locator=app%40workspace%3A.":
  version: 1.0.0
  resolution: "lib@link:./lib::locator=app%40workspace%3A."

"lib@link:./lib::locator=pkg-a%40workspace%3Apackages%2Fa":
  version: 2.0.0
  resolution: "lib@link:./lib::locator=pkg-a%40workspace%3Apackages%2Fa"
`
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"lib@1.0.0 direct_root/- local - -", "lib@2.0.0 direct_workspace/- local - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParsePnpmAliasAndVersionDeclarationsMerge: a member's alias of a registry version and the
// root's declaration of that version both apply, each part by its rank.
func TestParsePnpmAliasAndVersionDeclarationsMerge(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    devDependencies:\n" +
		"      foo:\n        specifier: ^1.0.0\n        version: 1.0.0\n\n" +
		"  packages/lib:\n    dependencies:\n      bar:\n        specifier: npm:foo@^1.0.0\n        version: foo@1.0.0\n\n" +
		"packages:\n\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"foo@1.0.0 direct_root/prod remote - ++"}) {
		t.Errorf("entries = %q", got)
	}
}

// TestParsePnpmRegistryQualifiedWithPeers: pnpm writes an importer's registry-qualified version
// with its peer suffix and the `packages:` key without it, and the two still match.
func TestParsePnpmRegistryQualifiedWithPeers(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
		"      foo:\n        specifier: work:^1.0.0\n        version: work:1.0.0(react@18.2.0)\n" +
		"      bar:\n        specifier: npm:foo@work:^1.0.0\n        version: foo@other:1.0.0(react@18.2.0)\n\n" +
		"packages:\n\n  foo@work:1.0.0:\n    resolution: {integrity: " + integrityA + "}\n\n" +
		"  foo@other:1.0.0:\n    resolution: {integrity: " + integrityB + "}\n\n" +
		"  foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	// The rows are the work registry's, the default registry's and the other registry's.
	want := []string{"foo@1.0.0 direct_root/prod remote - ++", "foo@1.0.0 indirect/- remote - ++",
		"foo@1.0.0 direct_root/prod remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.Entries[2].Integrity != integrityB {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if got := pnpmWithoutSuffix("https://example.com/a_(b).tgz"); got != "https://example.com/a_(b).tgz" {
		t.Errorf("a URL was changed to %q", got)
	}
}

// TestParsePnpmSourceWithPeers: pnpm writes a directory, tarball or git dependency's importer
// version with its peer or patch suffix and its `packages:` key without it, and the two still match,
// an alias's included. Every balanced group at the end is removed, as dependency-path's
// removeSuffix does, and a `(` earlier in the value is kept.
func TestParsePnpmSourceWithPeers(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
		"      foo:\n        specifier: https://example.com/foo.tgz\n" +
		"        version: https://example.com/foo.tgz(react-dom@18.2.0(react@18.2.0))(react@18.2.0)\n" +
		"      bar:\n        specifier: github:o/bar\n" +
		"        version: https://codeload.github.com/o/bar/tar.gz/abc(@types/react@18.2.0)\n" +
		"      lib:\n        specifier: file:packages/lib\n        version: file:packages/lib(host@5.0.0)\n" +
		"      alias:\n        specifier: file:packages/other\n" +
		"        version: other@file:packages/other(host@5.0.0)\n" +
		"      pat:\n        specifier: https://example.com/pat.tgz\n" +
		"        version: https://example.com/pat.tgz(patch_hash=abc123)(react@18.2.0)\n" +
		"      gitdep:\n        specifier: git+https://github.com/o/g.git\n" +
		"        version: git+https://github.com/o/g.git#abc(react@18.2.0)\n\n" +
		"packages:\n\n  foo@https://example.com/foo.tgz:\n" +
		"    resolution: {tarball: https://example.com/foo.tgz}\n    version: 1.0.0\n\n" +
		"  bar@https://codeload.github.com/o/bar/tar.gz/abc:\n" +
		"    resolution: {tarball: https://codeload.github.com/o/bar/tar.gz/abc}\n    version: 2.0.0\n\n" +
		"  lib@file:packages/lib:\n    resolution: {directory: packages/lib, type: directory}\n" +
		"    version: 1.0.0\n\n" +
		"  other@file:packages/other:\n    resolution: {directory: packages/other, type: directory}\n" +
		"    version: 3.0.0\n\n" +
		"  pat@https://example.com/pat.tgz:\n" +
		"    resolution: {tarball: https://example.com/pat.tgz}\n    version: 4.0.0\n\n" +
		"  gitdep@git+https://github.com/o/g.git#abc:\n" +
		"    resolution: {commit: abc, repo: https://github.com/o/g.git, type: git}\n    version: 5.0.0\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	for _, entry := range result.Entries {
		if entry.Relationship != relationshipDirectRoot || entry.DependencyType != dependencyTypeProd {
			t.Errorf("%s: %s/%s, want direct_root/prod", brief(entry), entry.Relationship, entry.DependencyType)
		}
	}
	if len(result.Entries) != 6 {
		t.Errorf("entries = %q, want six", briefs(result))
	}
	for value, want := range map[string]string{
		"https://example.com/a.tgz(b@1.0.0)":          "https://example.com/a.tgz",
		"https://example.com/a_(b).tgz":               "https://example.com/a_(b).tgz",
		"https://example.com/a(b)(c@1.0.0)":           "https://example.com/a",
		"https://example.com/a.tgz(b@1.0.0":           "https://example.com/a.tgz(b@1.0.0",
		"https://example.com/a.tgz(patch_hash=abc)":   "https://example.com/a.tgz",
		"https://example.com/a.tgz)":                  "https://example.com/a.tgz)",
		"(b@1.0.0)":                                   "(b@1.0.0)",
		"https://example.com/a.tgz(@s/b@1.0.0)(c@2)":  "https://example.com/a.tgz",
		"https://example.com/a.tgz(b@1.0.0(c@1.0.0))": "https://example.com/a.tgz",
		"work:1.0.0(react@18.2.0)":                    "work:1.0.0",
	} {
		if got := pnpmWithoutSuffix(value); got != want {
			t.Errorf("pnpmWithoutSuffix(%q) = %q, want %q", value, got, want)
		}
	}
}

// TestParsePnpmHostPrefixedKeys: before version 9, a key without a leading `/` names a host. A
// GitHub copy with no semantic version is skipped without a count, a GitHub copy of a version the
// root declares is not direct, and a mirror's key is listed and matched by its own key.
func TestParsePnpmHostPrefixedKeys(t *testing.T) {
	data := "lockfileVersion: '6.0'\n\ndependencies:\n  foo:\n    specifier: ^1.0.0\n    version: 1.0.0\n" +
		"  mirrored:\n    specifier: ^2.0.0\n    version: registry.npmmirror.com/mirrored@2.0.0\n\n" +
		"packages:\n\n  /foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n    dev: false\n\n" +
		"  github.com/owner/foo/0123456789abcdef0123456789abcdef01234567:\n" +
		"    resolution: {tarball: https://codeload.github.com/owner/foo/tar.gz/0123456789abcdef0123456789abcdef01234567}\n" +
		"    name: foo\n    version: 1.0.0\n    dev: false\n\n" +
		"  github.com/owner/dev/0123456789abcdef0123456789abcdef01234567:\n" +
		"    resolution: {tarball: https://codeload.github.com/owner/dev/tar.gz/0123456789abcdef0123456789abcdef01234567}\n" +
		"    name: dev\n    version: 1.0.7dev\n    dev: false\n\n" +
		"  registry.npmmirror.com/mirrored@2.0.0:\n" +
		"    resolution: {integrity: " + integrityB + ", tarball: https://registry.npmmirror.com/mirrored/-/mirrored-2.0.0.tgz}\n" +
		"    name: mirrored\n    version: 2.0.0\n    dev: false\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{"foo@1.0.0 direct_root/prod remote - ++", "foo@1.0.0 indirect/prod remote codeload.github.com -",
		"mirrored@2.0.0 direct_root/prod remote registry.npmmirror.com ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestMalformedJSONLineIsTheOffendingByte: a syntax error at a raw newline is reported on the line
// the newline ends, and a file cut short after a newline on its last line.
func TestMalformedJSONLineIsTheOffendingByte(t *testing.T) {
	for data, want := range map[string]int{
		"{\n\"a\": \"x\ny\"}":    2,
		"{\n\"a\": 1\n":          2,
		"{\n\"a\": 1,\n\"b\": }": 3,
	} {
		if result := parseNPM([]byte(data)); !result.Malformed || result.ErrorLine != want {
			t.Errorf("%q: error line %d, want %d", data, result.ErrorLine, want)
		}
	}
}

// TestParseBunPackageArrayIsReadByPlace: a `packages` array with more elements than Bun writes is
// dropped and counted without keeping each element, and a workspace that is not an object makes
// the file malformed.
func TestParseBunPackageArrayIsReadByPlace(t *testing.T) {
	data := `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "1"}}}, "packages": {` +
		`"a": ["a@1.0.0", "", {}, "` + integrityA + `", 0` + strings.Repeat(",0", 1<<20) + `],` +
		`"b": ["b@1.0.0", "", {"hasInstallScript": true}, "` + integrityA + `"]}}`
	result, allocated := allocatedBy(parseBun, []byte(data))
	if result.Dropped != 1 || !reflect.DeepEqual(briefs(result), []string{"b@1.0.0 indirect/- remote - ++"}) ||
		result.Entries[0].InstallScript != installScriptYes {
		t.Errorf("result = %+v, want a dropped and b listed", result)
	}
	if !raceEnabled && allocated > 16<<20 {
		t.Errorf("allocated %d bytes, want at most 16 MiB", allocated)
	}
	if result := parseBun([]byte(`{"lockfileVersion": 1, "workspaces": {"": null}, "packages": {}}`)); !result.Malformed {
		t.Errorf("a null workspace: %+v, want malformed", result)
	}
}

// TestManyMembersAreReadWithoutADecoder: an object of a million members that no budget counts,
// as an entry with keys npm does not write, is scanned without decoding each key.
func TestManyMembersAreReadWithoutADecoder(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"x":0` + strings.Repeat(`,"x":0`, 1<<20) +
		`}, "node_modules/a": {"version": "1.0.0"}}}`
	if result, allocated := allocatedBy(parseNPM, []byte(data)); len(result.Entries) != 1 || allocated > 4<<20 {
		t.Errorf("%d entries, allocated %d bytes, want a listed and at most 4 MiB", len(result.Entries), allocated)
	}
	for raw, want := range map[string]string{`"a"`: "a", `"ab"`: "ab", `"é"`: "é", "\"\xff\"": "�"} {
		if got, ok := jsonKey([]byte(raw)); !ok || got != want {
			t.Errorf("jsonKey(%q) = %q, %v, want %q", raw, got, ok, want)
		}
	}
}

// TestValidHostLabelsAndPorts: a host's labels are 1 to 63 characters with a letter or digit at
// both ends, and a port is 1 to 65535. An IPv4 address passes.
func TestValidHostLabelsAndPorts(t *testing.T) {
	for host, want := range map[string]bool{
		"registry.npmjs.org": true, "example.com:8080": true, "example.com:1": true,
		"example.com:65535": true, "10.0.0.1": true, "10.0.0.1:4873": true, "a-b.example.com": true,
		strings.Repeat("a", 63) + ".com": true,
		"example.com:0":                  false, "example.com:99999": false, "example.com:65536": false,
		"example-.com": false, "a-.b": false, "a.-b": false, "a..b": false,
		strings.Repeat("a", 64) + ".com": false,
	} {
		if got := validHost(host); got != want {
			t.Errorf("validHost(%q) = %v, want %v", host, got, want)
		}
	}
	gathered := newCollector("3")
	gathered.add(candidate{name: "a", version: "1.0.0", resolved: "https://example.com:99999/a.tgz"})
	if result := gathered.finish(); result.DroppedValues != 1 || len(result.Entries) != 1 ||
		result.Entries[0].Host != "" {
		t.Errorf("result = %+v, want a listed with no host and one dropped value", result)
	}
}

// TestNPMWorkspaceSiblingGroupsAdd: the leftmost outermost group expands first, as brace-expansion
// does, so groups inside its alternatives add up rather than multiply, and these patterns stay
// under the pattern bound with their members not listed.
func TestNPMWorkspaceSiblingGroupsAdd(t *testing.T) {
	for pattern, count := range map[string]int{
		"packages/{a/{1,2},b/{1,2},c/{1,2},d/{1,2},e/{1,2}}": 10,
		"packages/{a,b,c,d,e,f,g,h,{1..8}}":                  16,
	} {
		var budget recordBudget
		workspaces := npmWorkspacePatterns([]byte(`["`+pattern+`"]`), &budget)
		if workspaces.limit != 0 || len(workspaces.exact) != count {
			t.Errorf("%s: limit %d, %d kept, want %d", pattern, workspaces.limit, len(workspaces.exact), count)
		}
	}
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"workspaces": ["packages/{a/{1,2},b/{1,2},c/{1,2},d/{1,2},e/{1,2}}"]},
	  "node_modules/m": {"resolved": "packages/e/2", "link": true}, "packages/e/2": {"name": "m", "version": "1.0.0"}}}`
	if result := parseNPM([]byte(data)); len(result.Entries) != 0 || result.WorkspaceLimit != 0 {
		t.Errorf("result = %+v, want the member not listed and no finding", result)
	}
	for pattern, want := range map[string][]string{
		"{x{a,b}}":     {"{xa}", "{xb}"},
		"a{b":          {"a{b"},
		"a}{b,c}":      {"a}b", "a}c"},
		"{a,{b,c}}{d}": {"a{d}", "b{d}", "c{d}"},
	} {
		var budget recordBudget
		workspaces := npmWorkspacePatterns([]byte(`[`+strconv.Quote(pattern)+`]`), &budget)
		var got []string
		for each := range workspaces.exact {
			got = append(got, each)
		}
		slices.Sort(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: expanded %q, want %q", pattern, got, want)
		}
	}
}

// TestNPMWorkspaceBraceScansAreBounded: 1 MiB of commas in one group, and 1 MiB of unclosed `{`,
// are refused in one scan without a slice of each comma or brace.
func TestNPMWorkspaceBraceScansAreBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	for name, pattern := range map[string]string{
		"commas":         "packages/{a" + strings.Repeat(",", 1<<20) + "}",
		"unclosed brace": "packages/" + strings.Repeat("{", 1<<20),
	} {
		data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + pattern +
			`"]}, "node_modules/a": {"version": "1.0.0"}}}`
		result, allocated := allocatedBy(parseNPM, []byte(data))
		if result.WorkspaceLimit != maxWorkspaceGlobs || len(result.Entries) != 1 {
			t.Errorf("%s: result = %+v, want a listed and the pattern bound reported", name, result)
		}
		if allocated > 8<<20 {
			t.Errorf("%s: allocated %d bytes, want at most 8 MiB", name, allocated)
		}
	}
}

// TestNPMWorkspaceWideBraceGroupIsBounded: one group of many alternatives is refused once it has
// more than are left under maxWorkspaceGlobs, before a slice of every alternative is built.
func TestNPMWorkspaceWideBraceGroupIsBounded(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["packages/{a` +
		strings.Repeat(",a", 1<<19) + `}"]}, "node_modules/a": {"version": "1.0.0"}}}`
	result, allocated := allocatedBy(parseNPM, []byte(data))
	if result.WorkspaceLimit != maxWorkspaceGlobs || len(result.Entries) != 1 {
		t.Errorf("result = %+v, want a listed and the pattern bound reported", result)
	}
	if allocated > 8<<20 {
		t.Errorf("allocated %d bytes, want at most 8 MiB", allocated)
	}
}

// TestParsePnpmEntryTypeMergesWithDeclarations: before version 9, pnpm writes no dev key on a
// package both production and dev dependencies need, so a root dev dependency that a production
// dependency also needs is prod. `dev: true` keeps a dev declaration dev, and `optional: true`
// makes an undeclared package optional.
func TestParsePnpmEntryTypeMergesWithDeclarations(t *testing.T) {
	for _, version := range []string{"5.4", "6.0"} {
		key := func(name, at string) string {
			if version == "5.4" {
				return "/" + name + "/" + at
			}
			return "/" + name + "@" + at
		}
		data := "lockfileVersion: '" + version + "'\n\nimporters:\n\n  .:\n    dependencies:\n" +
			"      app-lib:\n        specifier: ^1.0.0\n        version: 1.0.0\n    devDependencies:\n" +
			"      debug:\n        specifier: ^4.3.4\n        version: 4.3.4\n" +
			"      tooling:\n        specifier: ^1.0.0\n        version: 1.0.0\n\npackages:\n\n" +
			"  " + key("app-lib", "1.0.0") + ":\n    dev: false\n    dependencies:\n      debug: 4.3.4\n\n" +
			"  " + key("debug", "4.3.4") + ":\n    resolution: {integrity: " + integrityA + "}\n\n" +
			"  " + key("tooling", "1.0.0") + ":\n    dev: true\n\n" +
			"  " + key("fsevents", "2.3.3") + ":\n    dev: false\n    optional: true\n"
		if version == "5.4" {
			data = strings.Replace(data, "importers:\n\n  .:\n    dependencies:\n      app-lib:\n        specifier: ^1.0.0\n        version: 1.0.0\n    devDependencies:\n      debug:\n        specifier: ^4.3.4\n        version: 4.3.4\n      tooling:\n        specifier: ^1.0.0\n        version: 1.0.0\n",
				"dependencies:\n  app-lib: 1.0.0\n\ndevDependencies:\n  debug: 4.3.4\n  tooling: 1.0.0\n", 1)
		}
		result := parsePnpm([]byte(data))
		clean(t, result)
		want := []string{"app-lib@1.0.0 direct_root/prod remote - -", "debug@4.3.4 direct_root/prod remote - ++",
			"fsevents@2.3.3 indirect/optional remote - -", "tooling@1.0.0 direct_root/dev remote - -"}
		if got := briefs(result); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: entries = %q, want %q", version, got, want)
		}
	}
}

// TestParseYarnClassicHeadersUseNoNameBudget: Classic records no declarations, so a monorepo's
// headers of many ranges, 500 packages of 81 ranges each, are read in full and not truncated.
func TestParseYarnClassicHeadersUseNoNameBudget(t *testing.T) {
	var data strings.Builder
	data.WriteString("# yarn lockfile v1\n\n")
	for index := range 500 {
		name := "p" + strconv.Itoa(index)
		ranges := make([]string, 81)
		for each := range ranges {
			ranges[each] = strconv.Quote(name + "@^1.0." + strconv.Itoa(each))
		}
		data.WriteString(strings.Join(ranges, ", ") + ":\n  version \"1.0.80\"\n\n")
	}
	result := parseYarn([]byte(data.String()))
	clean(t, result)
	if len(result.Entries) != 500 {
		t.Errorf("%d entries, want 500", len(result.Entries))
	}
}

// TestNPMWorkspaceExtglobsAreNotRead: a workspace pattern with a minimatch extglob is not read, and
// the pattern bound is reported, while a leading `!(` excludes text, as map-workspaces reads it.
// minimatch expands braces first, so a brace pattern that expands to an extglob is not read
// either.
func TestNPMWorkspaceExtglobsAreNotRead(t *testing.T) {
	for pattern, limit := range map[string]int64{"@(app|lib)": maxWorkspaceGlobs,
		"packages/@{(a|b),(c|d)}": maxWorkspaceGlobs, "packages/{+,x}(a)": maxWorkspaceGlobs,
		"packages/+(a|b)": maxWorkspaceGlobs, "packages/*(a|b)": maxWorkspaceGlobs,
		"packages/?(a)": maxWorkspaceGlobs, "packages/!(x)": maxWorkspaceGlobs,
		"!@(app|lib)": maxWorkspaceGlobs, "{@(a),b}": maxWorkspaceGlobs, "!(x)": 0, "packages/(x)": 0} {
		data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + pattern +
			`"]}, "node_modules/a": {"version": "1.0.0"}}}`
		if result := parseNPM([]byte(data)); result.WorkspaceLimit != limit || len(result.Entries) != 1 {
			t.Errorf("%s: limit %d, %d entries, want limit %d and a listed", pattern,
				result.WorkspaceLimit, len(result.Entries), limit)
		}
	}
}

// TestParsePnpmAliasOfAVersionLikeName: an alias of a package whose name starts with a version
// names that package, and versions with either peer suffix stay versions.
func TestParsePnpmAliasOfAVersionLikeName(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
		"      tools:\n        specifier: npm:1.2.3-tools@^2.0.0\n        version: 1.2.3-tools@2.0.0\n\n" +
		"packages:\n\n  1.2.3-tools@2.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"1.2.3-tools@2.0.0 direct_root/prod remote - ++"}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	for value, want := range map[string]bool{"1.2.3-tools@2.0.0": false, "1.2.3(peer@2.0.0)": true,
		"1.2.3_react@18.0.0": true, "1.2.3-rc.1(a@1.0.0)(b@2.0.0)": true, "1.2.3@2.0.0": false} {
		if got := pnpmVersionValue(value, true); got != want {
			t.Errorf("pnpmVersionValue(%q) = %v, want %v", value, got, want)
		}
	}
}

// TestParseYarnHeaderQuoting: a header whose quote does not close where its item ends is
// malformed at its line, and the quoting Berry and Classic write is read, as is an unquoted item
// that ends with a quote, which Classic's tokenizer and js-yaml both read.
func TestParseYarnHeaderQuoting(t *testing.T) {
	berry := func(header string) string {
		return "__metadata:\n  version: 8\n\n" + header + ":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	}
	classic := func(header string) string {
		return "# yarn lockfile v1\n\n\n" + header + ":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n"
	}
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"berry, unclosed list":          {berry(`"a@npm:^1.0.0, a@npm:^1.1.0`), 4},
		"berry, a closing quote only":   {berry(`a@npm:^1.0.0"`), 0},
		"classic, a closing quote only": {classic(`a@^1.0.0'`), 0},
		"berry, text after the quote":   {berry(`"a@npm:^1.0.0"x`), 4},
		"berry, explicit key unclosed":  {"__metadata:\n  version: 8\n\n? \"a@npm:^1.0.0\n:\n  version: 1.0.0\n", 4},
		"classic, unclosed descriptor":  {classic(`"a@^1.0.0, a@^1.1.0`), 4},
		"classic, second item unclosed": {classic(`"a@^1.0.0", "a@^1.1.0`), 4},
		"berry, quoted list":            {berry(`"a@npm:^1.0.0, a@npm:^1.1.0"`), 0},
		"berry, unquoted":               {berry(`a@npm:^1.0.0`), 0},
		"classic, per descriptor":       {classic(`"a@^1.0.0", "a@^1.1.0"`), 0},
		"classic, unquoted":             {classic(`a@^1.0.0`), 0},
		"classic, a comma inside":       {classic(`"a@file:../x, y.tgz", a@^1.0.0`), 0},
	} {
		result := parseYarn([]byte(testCase.data))
		if testCase.line == 0 && (result.Malformed || len(result.Entries) != 1) {
			t.Errorf("%s: %+v, want one entry", name, result)
		}
		if testCase.line != 0 && (!result.Malformed || result.ErrorLine != testCase.line) {
			t.Errorf("%s: malformed %v at line %d, want line %d", name, result.Malformed, result.ErrorLine, testCase.line)
		}
	}
}

// TestParseYarnBerryVersions: the `__metadata` versions Yarn Berry writes are read, the real
// fixtures' 8 and 10 among them, and any other is unsupported.
func TestParseYarnBerryVersions(t *testing.T) {
	// Each expectation is written out, so a version added to yarnBerryVersions fails this test
	// until a fixture or Yarn's source shows Yarn writes it.
	for version, want := range map[string]bool{"3": true, "4": true, "5": true, "6": true,
		"7": true, "8": true, "9": true, "10": true, "2": false, "11": false, "999": false,
		"8.0": false} {
		data := "__metadata:\n  version: " + version + "\n  cacheKey: 10c0\n\n" +
			"\"a@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
		result := parseYarn([]byte(data))
		if result.Unsupported == want || result.Malformed ||
			(want && len(result.Entries) != 1) || (!want && len(result.Entries) != 0) {
			t.Errorf("version %s: %+v, want read %v", version, result, want)
		}
	}
	for dir, version := range map[string]string{"yarn-berry-v8/aztec-wsdb-portal": "8",
		"yarn-berry-v10/reveal-examples-portal": "10"} {
		data, err := os.ReadFile(filepath.Join("testdata", "real", filepath.FromSlash(dir), "yarn.lock"))
		if err != nil {
			t.Fatal(err)
		}
		result := parseYarn(data)
		if result.Unsupported || result.Malformed || len(result.Entries) == 0 ||
			result.Entries[0].LockfileVersion != version {
			t.Errorf("%s: unsupported %v, malformed %v, %d entries, want version %s read", dir,
				result.Unsupported, result.Malformed, len(result.Entries), version)
		}
	}
}

// TestOverlengthTarballURLsKeyApart: two tarball URLs longer than the table reads, at one version
// with no integrity record, are two rows, each counted, and one URL at two places is one row.
func TestOverlengthTarballURLsKeyApart(t *testing.T) {
	long := func(fill string) string { return "https://e.example.com/" + strings.Repeat(fill, maxResolvedLen) }
	build := func(first, second string) string {
		return `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0", "resolved": "` +
			first + `"}, "node_modules/b/node_modules/a": {"version": "1.0.0", "resolved": "` + second +
			`"}, "node_modules/b": {"version": "1.0.0"}}}`
	}
	if result := parseNPM([]byte(build(long("x"), long("y")))); len(result.Entries) != 3 || result.DroppedValues != 2 {
		t.Errorf("two URLs: %q, %d dropped values, want three rows and two dropped values", briefs(result), result.DroppedValues)
	}
	if result := parseNPM([]byte(build(long("x"), long("x")))); len(result.Entries) != 2 || result.DroppedValues != 1 {
		t.Errorf("one URL: %q, %d dropped values, want two rows and one dropped value", briefs(result), result.DroppedValues)
	}
}

// TestParsePnpmPackageLineWithoutAKey: a line at two spaces in `packages:` with no colon is
// malformed, so the fields after it are not read into the entry before it, and a key with an
// inline value ends that entry.
func TestParsePnpmPackageLineWithoutAKey(t *testing.T) {
	head := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	if result := parsePnpm([]byte(head + "  b@2.0.0\n    resolution: {tarball: https://e.example.com/b.tgz}\n")); !result.Malformed || result.ErrorLine != 7 {
		t.Errorf("no colon: malformed %v at line %d, want line 7", result.Malformed, result.ErrorLine)
	}
	result := parsePnpm([]byte(head + "  c@1.0.0: {}\n  '? d': {}\n"))
	clean(t, result)
	if got, want := briefs(result), []string{"a@1.0.0 -/- remote - ++"}; !reflect.DeepEqual(got, want) {
		t.Errorf("inline values: %q, want %q", got, want)
	}
}

// TestLocalAndGitFileLocationChecks: a local or `git+file:` location written as a URL is checked
// for a query, a password and a user name other than git, a path for a query, and each keeps its
// kind with no host.
func TestLocalAndGitFileLocationChecks(t *testing.T) {
	for raw, want := range map[string]bool{
		"file://alice:secret@localhost/tmp/foo?token=opaque": false, "file://bob@localhost/tmp/foo": false,
		"file:///tmp/foo?x=1": false, "file:../x?y": false, "link:./bar?q": false,
		"file:///tmp/foo": true, "file:../foo": true, "link:./bar": true, "portal:../../x": true,
		"file:C:\\work\\foo": true, "file:///C:/work/foo": true, "file:../foo.tgz#abc": true,
		"portal:../foo::locator=app%40workspace%3A.": true,
	} {
		if resolved, ok := resolvedInfo(raw); resolved.Kind != kindLocal || resolved.Host != "" || ok != want {
			t.Errorf("%s: %+v, %v, want local with no host and ok %v", raw, resolved, ok, want)
		}
	}
	for raw, want := range map[string]bool{
		"git+file://user:hunter2@localhost/tmp/repo.git#abcdef": false, "git+file://bob@localhost/tmp/repo.git#a": false,
		"git+file://git@localhost/tmp/repo.git#a": true, "git+file:///tmp/x?q=1#abc": false, "git+file:///tmp/x#abc": true,
	} {
		if resolved, ok := resolvedInfo(raw); resolved.Kind != kindGit || resolved.Host != "" || ok != want {
			t.Errorf("%s: %+v, %v, want git with no host and ok %v", raw, resolved, ok, want)
		}
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"g": "git+file:///tmp/g"}},
	  "node_modules/g": {"version": "1.0.0", "resolved": "git+file://user:hunter2@localhost/tmp/g.git#abcdef"}}}`
	if result := parseNPM([]byte(data)); result.DroppedValues != 1 ||
		!reflect.DeepEqual(briefs(result), []string{"g@1.0.0 direct_root/prod git - -"}) {
		t.Errorf("git+file with a password: %q, %d dropped values, want one git row and one dropped value",
			briefs(result), result.DroppedValues)
	}
}

// TestResolvedHostAsWritten: a host is checked with its port as the location writes it, so an
// empty port fails the check and is counted rather than being dropped from the host reported.
func TestResolvedHostAsWritten(t *testing.T) {
	for raw, want := range map[string]resolution{
		"https://registry.npmjs.org:/lodash/-/lodash-4.17.21.tgz":      {Kind: kindRemote},
		"https://registry.example.com:8443/a/-/a-1.0.0.tgz":            {Kind: kindRemote, Host: "registry.example.com:8443"},
		"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz":       {Kind: kindRemote, Host: "registry.npmjs.org"},
		"https://[::1]:8080/a.tgz":                                     {Kind: kindRemote},
		"git+ssh://git@github.com:/o/r.git#0123456789abcdef0123456789": {Kind: kindGit},
	} {
		resolved, ok := resolvedInfo(raw)
		if resolved != want || ok != (want.Host != "") {
			t.Errorf("%s: %+v, %v, want %+v and ok %v", raw, resolved, ok, want, want.Host != "")
		}
	}
	data := `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.21",
	  "resolved": "https://registry.npmjs.org:/lodash/-/lodash-4.17.21.tgz", "integrity": "` + integrityA + `"}}}`
	if result := parseNPM([]byte(data)); result.DroppedValues != 1 || len(result.Entries) != 1 || result.Entries[0].Host != "" {
		t.Errorf("an empty port: %q, %d dropped values, want no host and one dropped value", briefs(result), result.DroppedValues)
	}
}

// TestNPMChecksOnlyTheMapItsVersionReads: npm reads `packages` in a version 2 or 3 file and
// `dependencies` in a version 1 file, so a `dependencies` value that is not an object is malformed
// only in version 1.
func TestNPMChecksOnlyTheMapItsVersionReads(t *testing.T) {
	for _, version := range []string{"2", "3"} {
		data := `{"lockfileVersion": ` + version + `, "dependencies": [], "packages": {"": {"dependencies": {"a": "^1.0.0"}},
		  "node_modules/a": {"version": "1.0.0"}}}`
		result := parseNPM([]byte(data))
		clean(t, result)
		if got := briefs(result); len(got) != 1 || got[0] != "a@1.0.0 direct_root/prod - - -" {
			t.Errorf("version %s: entries = %q", version, got)
		}
	}
	if result := parseNPM([]byte(`{"lockfileVersion": 1, "dependencies": []}`)); !result.Malformed {
		t.Errorf("version 1: %+v, want malformed", result)
	}
}

// TestBunDependencyRangeMustBeAString: Bun's reader refuses a workspace dependency whose range is
// not a string, so the file is malformed rather than the package read as direct.
func TestBunDependencyRangeMustBeAString(t *testing.T) {
	for _, value := range []string{`1`, `null`, `{}`, `["^1.0.0"]`} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "dependencies": {"a": ` + value + `}}},
		  "packages": {"a": ["a@1.0.0", "", {}, "` + sri("sha512", "a") + `"]}}`
		if result := parseBun([]byte(data)); !result.Malformed {
			t.Errorf("range %s: %+v, want malformed", value, result)
		}
	}
	data := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "dependencies": {"a": "^1.0.0"}}},
	  "packages": {"a": ["a@1.0.0", "", {}, "` + sri("sha512", "a") + `"]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	if got := briefs(result); len(got) != 1 || !strings.HasPrefix(got[0], "a@1.0.0 direct_root/prod") {
		t.Errorf("entries = %q", got)
	}
}

// TestParsePnpmExplicitKeyPairing: a `:` line in pnpm's `packages:` belongs to the `? key` on the
// line before it. A `:` line after a normal entry, which js-yaml refuses, is malformed rather than
// read into that entry, and a `? key` followed by anything else, or by nothing, is malformed at
// the key's line.
func TestParsePnpmExplicitKeyPairing(t *testing.T) {
	head := "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"stray field line":       {head + "  : resolution: {tarball: https://evil.example.com/a.tgz}\n", 7},
		"stray bare colon":       {head + "  :\n", 7},
		"key then a field":       {head + "  ? b@1.0.0\n    resolution: {integrity: " + integrityA + "}\n", 7},
		"key then another key":   {head + "  ? b@1.0.0\n  c@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n", 7},
		"key then a new section": {head + "  ? b@1.0.0\nsnapshots:\n", 7},
		"key at the end":         {head + "  ? b@1.0.0\n", 7},
		"key and its colon":      {head + "  ? b@1.0.0\n  : resolution: {integrity: " + integrityA + "}\n", 0},
		"key and a bare colon":   {head + "  ? b@1.0.0\n  :\n    resolution: {integrity: " + integrityA + "}\n", 0},
	} {
		result := parsePnpm([]byte(testCase.data))
		if testCase.line == 0 && (result.Malformed || len(result.Entries) != 2) {
			t.Errorf("%s: %+v, want two entries", name, result)
		}
		if testCase.line != 0 && (!result.Malformed || result.ErrorLine != testCase.line) {
			t.Errorf("%s: malformed %v at line %d, want line %d", name, result.Malformed, result.ErrorLine, testCase.line)
		}
	}
}

// TestNPMNestedMemberResolvesThroughItsParents: a member's declaration resolves as arborist's
// Node.resolve does, to the nearest node_modules that has the package, so a member nested in
// another member takes the enclosing member's copy before the one at the top.
func TestNPMNestedMemberResolvesThroughItsParents(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["packages/a", "packages/a/sub/b"]},
	  "packages/a": {"name": "a", "version": "1.0.0"},
	  "packages/a/sub/b": {"name": "b", "version": "1.0.0", "dependencies": {"x": "^2.0.0", "y": "^1.0.0"}},
	  "node_modules/a": {"resolved": "packages/a", "link": true},
	  "node_modules/b": {"resolved": "packages/a/sub/b", "link": true},
	  "packages/a/node_modules/x": {"version": "2.0.0"},
	  "node_modules/x": {"version": "1.0.0"},
	  "node_modules/y": {"version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"x@1.0.0 indirect/prod - - -", "x@2.0.0 direct_workspace/prod - - -",
		"y@1.0.0 direct_workspace/prod - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestNPMParentLookupsAreCharged: each directory above a member, and each lookup of a declared
// name in one, is charged as a declared name, so a member under a thousand recorded directories
// that declares thousands of names stops at the cap with the file truncated.
func TestNPMParentLookupsAreCharged(t *testing.T) {
	var data strings.Builder
	deep := strings.TrimSuffix(strings.Repeat("d/", 1000), "/")
	data.WriteString(`{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + deep + `"]}`)
	for parent := deep; strings.Contains(parent, "/"); {
		parent = parent[:strings.LastIndexByte(parent, '/')]
		data.WriteString(`, "` + parent + `": {"version": "1.0.0"}`)
	}
	data.WriteString(`, "` + deep + `": {"name": "deep", "version": "1.0.0", "dependencies": {`)
	for index := range 5000 {
		if index > 0 {
			data.WriteString(", ")
		}
		data.WriteString(`"p` + strconv.Itoa(index) + `": "^1.0.0"`)
	}
	data.WriteString(`}}, "node_modules/p0": {"version": "1.0.0"}}}`)
	start := time.Now()
	result := parseNPM([]byte(data.String()))
	if !result.Truncated || !result.RecordCapReached {
		t.Errorf("truncated %v, record cap %v, want the declared names spent", result.Truncated, result.RecordCapReached)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("parse took %v", elapsed)
	}
}

// TestNPMRefusedParentLookupIsNotTheTopCopy: a member's names are looked up in sorted order, and a
// name whose lookup the budget refuses is not declared, so the copy at the top is not taken for
// it, while a name looked up in every directory above the member still resolves to the top copy.
func TestNPMRefusedParentLookupIsNotTheTopCopy(t *testing.T) {
	var data strings.Builder
	deep := strings.TrimSuffix(strings.Repeat("d/", 1000), "/")
	data.WriteString(`{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + deep + `"]}`)
	for parent := deep; strings.Contains(parent, "/"); {
		parent = parent[:strings.LastIndexByte(parent, '/')]
		data.WriteString(`, "` + parent + `": {"version": "1.0.0"}`)
	}
	data.WriteString(`, "` + deep + `": {"name": "deep", "version": "1.0.0", "dependencies": {"z": "^1.0.0", "a": "^1.0.0"`)
	for index := range 100 {
		data.WriteString(`, "m` + strconv.Itoa(100+index) + `": "^1.0.0"`)
	}
	data.WriteString(`}}, "node_modules/a": {"version": "1.0.0"}, "node_modules/z": {"version": "1.0.0"}}}`)
	result := parseNPM([]byte(data.String()))
	if !result.Truncated || !result.RecordCapReached {
		t.Errorf("truncated %v, record cap %v, want the declared names spent", result.Truncated, result.RecordCapReached)
	}
	relationships := map[string]string{}
	for _, entry := range result.Entries {
		relationships[entry.Name] = entry.Relationship
	}
	if relationships["a"] != relationshipDirectWorkspace || relationships["z"] != relationshipIndirect {
		t.Errorf("a is %q and z is %q, want direct_workspace and indirect", relationships["a"], relationships["z"])
	}
}

// TestNPMLongMemberKeyDeclaresNothing: a member key longer than a resolved location is not
// combined with its declared names, so where they resolve is not established. None is declared,
// the copy at the top is not taken for one, and the file is truncated.
func TestNPMLongMemberKeyDeclaresNothing(t *testing.T) {
	member := strings.Repeat("d/", 1030) + "app"
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + member + `"]},
	  "` + member + `": {"name": "app", "version": "1.0.0", "dependencies": {"foo": "^1.0.0"}},
	  "` + member + `/node_modules/foo": {"version": "1.0.0"},
	  "node_modules/foo": {"version": "2.0.0"}}}`
	result := parseNPM([]byte(data))
	if !result.Truncated {
		t.Errorf("truncated = false, want the file truncated")
	}
	for _, entry := range result.Entries {
		if entry.Relationship == relationshipDirectWorkspace {
			t.Errorf("%s is direct_workspace from a lookup that was not made", brief(entry))
		}
	}
}

// TestNPMLookupsPastTheNameCapAreStable: with the declared names nearly spent, a nested member's
// lookups give the same rows on every parse, the names looked up resolve to the enclosing
// member's copies, and the rest make no package direct rather than taking the copy at the top.
func TestNPMLookupsPastTheNameCapAreStable(t *testing.T) {
	var data strings.Builder
	data.WriteString(`{"lockfileVersion": 3, "packages": {"": {"workspaces": ["a/b/c", "a"], "dependencies": {`)
	for index := range 39981 {
		if index > 0 {
			data.WriteString(", ")
		}
		data.WriteString(`"f` + strconv.Itoa(index) + `": "1"`)
	}
	data.WriteString(`}}, "a": {"name": "a", "version": "1.0.0"}, "a/b/c": {"name": "c", "version": "1.0.0", "dependencies": {`)
	for index := range 10 {
		if index > 0 {
			data.WriteString(", ")
		}
		data.WriteString(`"p` + strconv.Itoa(index) + `": "*"`)
	}
	data.WriteString("}}")
	for index := range 10 {
		name := "p" + strconv.Itoa(index)
		data.WriteString(`, "a/node_modules/` + name + `": {"version": "1.0.0"}, "node_modules/` + name + `": {"version": "2.0.0"}`)
	}
	data.WriteString("}}")
	first := briefs(parseNPM([]byte(data.String())))
	for range 19 {
		if got := briefs(parseNPM([]byte(data.String()))); !reflect.DeepEqual(got, first) {
			t.Fatalf("rows differ between parses: %q and %q", first, got)
		}
	}
	result := parseNPM([]byte(data.String()))
	if !result.Truncated {
		t.Errorf("truncated = false, want the declared names spent")
	}
	direct := 0
	for _, entry := range result.Entries {
		switch {
		case entry.Version == "2.0.0" && entry.Relationship != relationshipIndirect:
			t.Errorf("%s: a top copy is direct", brief(entry))
		case entry.Version == "1.0.0" && entry.Relationship == relationshipDirectWorkspace:
			direct++
		}
	}
	if direct == 0 || direct == 10 {
		t.Errorf("%d enclosing copies are direct, want some lookups made and some refused", direct)
	}
}

// TestParsePnpmFileTarballWithoutTarballField: pnpm 11.0.0 to 11.0.2 wrote a `file:` tarball with
// no `tarball` in its resolution, and pnpm rebuilds it from the key (PR #11410), so the key's path
// is the location: the entry is local, two such tarballs at one version with no integrity are two
// rows, and the path is checked for a credential format. One with a `tarball` field is unchanged.
func TestParsePnpmFileTarballWithoutTarballField(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	data := "lockfileVersion: '9.0'\n\npackages:\n\n" +
		"  tar-gz-pkg@file:../tar-gz-pkg-1.0.0.tar.gz:\n    resolution: {integrity: " + integrityA + "}\n    version: 1.0.0\n\n" +
		"  two@file:../a/two.tgz:\n    resolution: {}\n    version: 2.0.0\n\n" +
		"  two@file:../b/two.tgz:\n    resolution: {}\n    version: 2.0.0\n\n" +
		"  three@file:../three-" + token + ".tgz:\n    resolution: {}\n    version: 3.0.0\n\n" +
		"  four@file:../four.tgz:\n    resolution: {tarball: file:../four.tgz}\n    version: 4.0.0\n"
	result := parsePnpm([]byte(data))
	want := []string{"four@4.0.0 -/- local - -", "tar-gz-pkg@1.0.0 -/- local - ++", "three@3.0.0 -/- local - -",
		"two@2.0.0 -/- local - -", "two@2.0.0 -/- local - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) || result.DroppedValues != 1 {
		t.Errorf("entries = %q, dropped values %d, want %q and one dropped value", got, result.DroppedValues, want)
	}
}

// TestNPMWorkspacePatternBackslashIsASeparator: @npmcli/map-workspaces turns each backslash of an
// including pattern into `/` and matches with windowsPathsNoEscape, so `packages\*` makes
// packages/member a member and its link is not listed. An excluding pattern keeps `\` as an
// escape, as glob's ignore list does, so `!packages\member` excludes `packagesmember`, not the
// member.
func TestNPMWorkspacePatternBackslashIsASeparator(t *testing.T) {
	data := `{"lockfileVersion":3,"packages":{"":{"workspaces":["packages\\*"]},` +
		`"node_modules/review-member":{"resolved":"packages/member","link":true},` +
		`"packages/member":{"name":"review-member","version":"2.3.4"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	if got := briefs(result); len(got) != 0 {
		t.Errorf("entries = %q, want none", got)
	}
	excluded := `{"lockfileVersion":3,"packages":{"":{"workspaces":["packages/*", "!packages\\member"]},` +
		`"node_modules/review-member":{"resolved":"packages/member","link":true},` +
		`"packages/member":{"name":"review-member","version":"2.3.4"}}}`
	if got := briefs(parseNPM([]byte(excluded))); len(got) != 0 {
		t.Errorf("an escaped exclusion: entries = %q, want none", got)
	}
}

// TestParseYarnEmptyFileIsAnEmptyLockfile: Yarn Classic's parse.js reads a file with no entries as
// an empty lockfile, marker or not, and Berry's Project.ts reads one with no `__metadata` as one
// with no packages, so an empty or comment-only yarn.lock lists nothing and is not malformed. A
// file with an entry and neither marker is still malformed.
func TestParseYarnEmptyFileIsAnEmptyLockfile(t *testing.T) {
	for _, data := range []string{"", "\n", "# a comment\n", yarnClassicMarker + "\n"} {
		if result := parseYarn([]byte(data)); result.Malformed || result.Unsupported || len(result.Entries) != 0 {
			t.Errorf("%q: %+v, want an empty inventory", data, result)
		}
	}
	if result := parseYarn([]byte("a@^1.0.0:\n  version \"1.0.0\"\n")); !result.Malformed {
		t.Errorf("an entry with no marker: %+v, want malformed", result)
	}
}

// TestParseYarnBerryGitFragmentAsQuery: Yarn writes a git locator's fragment with
// querystring.stringify of the extra parameters followed by `commit`, so a `workspace=` before
// `commit=` still makes the entry git, two commits are two rows, and a URL with no commit stays
// remote.
func TestParseYarnBerryGitFragmentAsQuery(t *testing.T) {
	data := `__metadata:
  version: 8

"my-pkg@https://github.com/org/repo.git#workspace=packages/my-pkg":
  version: 1.0.0
  resolution: "my-pkg@https://github.com/org/repo.git#workspace=packages%2Fmy-pkg&commit=0123456789abcdef0123456789abcdef01234567"

"my-pkg@https://github.com/org/repo.git#workspace=packages/my-pkg&head=next":
  version: 1.0.0
  resolution: "my-pkg@https://github.com/org/repo.git#workspace=packages%2Fmy-pkg&commit=fedcba9876543210fedcba9876543210fedcba98"

"tar@https://example.com/tar-1.0.0.tgz":
  version: 1.0.0
  resolution: "tar@https://example.com/tar-1.0.0.tgz#workspace=x"
`
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"my-pkg@1.0.0 -/- git github.com -", "my-pkg@1.0.0 -/- git github.com -",
		"tar@1.0.0 -/- remote example.com -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParsePnpmRefusesARepeatedKey: js-yaml and pnpm's Rust reader refuse a file that repeats a
// key in a mapping, so a repeated key in a mapping the scanner reads makes the file malformed at
// that line and lists nothing, rather than listing both copies.
func TestParsePnpmRefusesARepeatedKey(t *testing.T) {
	entry := "  foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	importer := "importers:\n  .:\n    dependencies:\n      foo:\n        specifier: ^1.0.0\n" +
		"        version: 1.0.0\n"
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"a package key": {"lockfileVersion: '9.0'\npackages:\n" + entry +
			"  foo@1.0.0:\n    resolution: {tarball: https://evil.example/foo.tgz}\n" +
			"    version: 9.9.9\n", 5},
		"a quoted package key": {"lockfileVersion: '9.0'\npackages:\n" + entry +
			"  'foo@1.0.0':\n    resolution: {integrity: " + integrityA + "}\n", 5},
		"a key with its value on the line": {"lockfileVersion: '9.0'\npackages:\n" +
			"  foo@1.0.0: {}\n" + entry, 4},
		"lockfileVersion": {"lockfileVersion: '9.0'\npackages:\n" + entry +
			"lockfileVersion: '5.4'\n", 5},
		"a section":        {"lockfileVersion: '9.0'\npackages:\n" + entry + "packages:\n", 5},
		"an importer":      {"lockfileVersion: '9.0'\n" + importer + "  .:\n", 8},
		"a dependency map": {"lockfileVersion: '9.0'\n" + importer + "    dependencies:\n", 8},
		"a dependency":     {"lockfileVersion: '9.0'\n" + importer + "      foo:\n", 8},
		"a dependency's version": {"lockfileVersion: '9.0'\n" + importer +
			"        version: 2.0.0\n", 8},
		"a version 5 top-level dependency": {"lockfileVersion: 5.4\ndependencies:\n" +
			"  foo: 1.0.0\n  foo: 2.0.0\n", 4},
		"an entry's field": {"lockfileVersion: '9.0'\npackages:\n" + entry +
			"    resolution: {tarball: https://evil.example/foo.tgz}\n", 5},
		"a resolution field": {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" +
			"    resolution:\n      integrity: " + integrityA + "\n      integrity: " + integrityA +
			"\n", 6},
		"an inline resolution field": {"lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" +
			"    resolution: {tarball: https://a.example/f.tgz, tarball: https://b.example/f.tgz}\n", 4},
		"a document marker after a key": {"lockfileVersion: '9.0'\n---\nlockfileVersion: '9.0'\n", 2},
		"a third document": {"---\nlockfileVersion: '9.0'\n---\nlockfileVersion: '9.0'\n" +
			"---\n", 5},
		"a second document after a marker that is not the first line": {"# lockfile\n---\n" +
			"lockfileVersion: '9.0'\n---\n", 4},
	} {
		t.Run(name, func(t *testing.T) {
			result := parsePnpm([]byte(testCase.data))
			if !result.Malformed || result.ErrorLine != testCase.line || len(result.Entries) != 0 {
				t.Errorf("result = %+v, want malformed at line %d", result, testCase.line)
			}
		})
	}
}

// TestParsePnpmReadsEachDocument: pnpm 11 writes a document for its setup before the lockfile,
// each starting with a `---` line, so the same keys in both documents are not repeated keys, and
// both documents' packages are listed. The setup document's importer declares the
// configDependencies, which are direct_root and config, and the pnpm version the project pins,
// direct_root and package_manager, and a package they depend on through the setup document's
// snapshots is indirect with their dependency type, config first. A package both documents have is
// one row whose project dependency type outranks the setup one, and one the lockfile has only as
// an indirect package keeps the setup type.
func TestParsePnpmReadsEachDocument(t *testing.T) {
	resolution := "    resolution: {integrity: " + integrityA + "}\n"
	data := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n" +
		"      cfg:\n        specifier: 1.0.0\n        version: 1.0.0\n" +
		"    packageManagerDependencies:\n      '@pnpm/exe':\n        specifier: 11.0.0\n" +
		"        version: 11.0.0\n      pnpm:\n        specifier: 11.0.0\n        version: 11.0.0\n" +
		"packages:\n  '@pnpm/exe@11.0.0':\n" + resolution + "  '@pnpm/linux-x64@11.0.0':\n" + resolution +
		"  cfg@1.0.0:\n" + resolution + "  cfg-bin@1.0.0:\n" + resolution + "  pnpm@11.0.0:\n" + resolution +
		"  shared@1.0.0:\n" + resolution + "  stray@1.0.0:\n" + resolution +
		"snapshots:\n  '@pnpm/exe@11.0.0':\n    optionalDependencies:\n      '@pnpm/linux-x64': 11.0.0\n" +
		"  '@pnpm/linux-x64@11.0.0': {}\n  cfg@1.0.0:\n    dependencies:\n      shared: 1.0.0\n" +
		"    optionalDependencies:\n      cfg-bin: 1.0.0\n  cfg-bin@1.0.0:\n    dependencies:\n" +
		"      '@pnpm/linux-x64': 11.0.0\n  pnpm@11.0.0: {}\n  shared@1.0.0: {}\n  stray@1.0.0: {}\n" +
		"---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n" +
		"        specifier: ^1.0.0\n        version: 1.0.0\n    devDependencies:\n      shared:\n" +
		"        specifier: ^1.0.0\n        version: 1.0.0\npackages:\n  foo@1.0.0:\n" + resolution +
		"  pnpm@11.0.0:\n" + resolution + "  shared@1.0.0:\n" + resolution +
		"snapshots:\n  foo@1.0.0:\n    dependencies:\n      pnpm: 11.0.0\n  pnpm@11.0.0: {}\n  shared@1.0.0: {}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{"@pnpm/exe@11.0.0 direct_root/package_manager remote - ++",
		"@pnpm/linux-x64@11.0.0 indirect/config remote - ++", "cfg@1.0.0 direct_root/config remote - ++",
		"cfg-bin@1.0.0 indirect/config remote - ++", "foo@1.0.0 direct_root/prod remote - ++",
		"pnpm@11.0.0 direct_root/package_manager remote - ++", "shared@1.0.0 direct_root/dev remote - ++",
		"stray@1.0.0 indirect/- remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	single := "# lockfile\n---\nlockfileVersion: '9.0'\nimporters:\n  .:\n" +
		"    configDependencies:\n      foo:\n        specifier: 1.0.0\n        version: 1.0.0\n" +
		"packages:\n  foo@1.0.0:\n" + resolution
	if got := briefs(parsePnpm([]byte(single))); !reflect.DeepEqual(got,
		[]string{"foo@1.0.0 -/- remote - ++"}) {
		t.Errorf("a single document after a marker = %q, want foo with no setup type", got)
	}
}

// TestAListedEntryKeepsNoLongLine: a value read from a long line, such as a pnpm key followed by
// 4 MiB of spaces, is copied when its entry is listed, so the entry does not keep the line in
// memory after the parse.
func TestAListedEntryKeepsNoLongLine(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector inflates allocation")
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	data := []byte("lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:" + strings.Repeat(" ", 4<<20) +
		"\n    resolution: {integrity: sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=}\n")
	result := parsePnpm(data)
	data = nil
	runtime.GC()
	runtime.ReadMemStats(&after)
	if len(result.Entries) != 1 {
		t.Fatalf("result = %+v, want one entry", result)
	}
	if retained := int64(after.HeapAlloc) - int64(before.HeapAlloc); retained > 1<<20 {
		t.Errorf("the listed entry keeps %d bytes, want at most 1 MiB", retained)
	}
	runtime.KeepAlive(result)
	runtime.KeepAlive(data)
}

// TestNPMWorkspaceExclusionEscapes: minimatch reads an excluding pattern's backslash as making the
// character after it literal, so `!packages/a\ b` excludes the member at `packages/a b`, whose link
// is then listed, `!packages/\*` excludes only a directory named `*`, and `!packages/\{a,b}` is not
// a brace group and excludes only `packages/{a,b}`. A later including pattern of the same path
// cancels the exclusion.
func TestNPMWorkspaceExclusionEscapes(t *testing.T) {
	lockfile := func(member, patterns string) string {
		return `{"lockfileVersion":3,"packages":{"":{"workspaces":[` + patterns + `]},` +
			`"node_modules/m":{"resolved":"` + member + `","link":true},` +
			`"` + member + `":{"name":"m","version":"1.0.0"}}}`
	}
	for name, testCase := range map[string]struct {
		member, patterns string
		listed           bool
	}{
		"an escaped space":            {"packages/a b", `"packages/*", "!packages/a\\ b"`, true},
		"an escaped space, cancelled": {"packages/a b", `"packages/*", "!packages/a\\ b", "packages/a b"`, false},
		"an escaped star":             {"packages/*", `"packages/*", "!packages/\\*"`, true},
		"an escaped star, another":    {"packages/a", `"packages/*", "!packages/\\*"`, true},
		"an escaped brace":            {"packages/{a,b}", `"packages/*", "!packages/\\{a,b}"`, true},
		"an escaped brace, another":   {"packages/a", `"packages/*", "!packages/\\{a,b}"`, false},
		"an escape in a glob":         {"packages/a b", `"packages/*", "!packages/a\\ *"`, true},
	} {
		t.Run(name, func(t *testing.T) {
			result := parseNPM([]byte(lockfile(testCase.member, testCase.patterns)))
			clean(t, result)
			if got := briefs(result); (len(got) == 1) != testCase.listed || len(got) > 1 {
				t.Errorf("entries = %q, want the link listed: %v", got, testCase.listed)
			}
		})
	}
}

// TestParseYarnBerryCommitFragmentOnlyOverHTTP: Berry writes a git dependency fetched over http or
// https with a `commit` fragment parameter, and one over ssh, git or a `git+` scheme is git by its
// scheme (normalizeRepoUrl in plugin-git), so a `file:` locator with a `commit` parameter in its
// fragment stays local.
func TestParseYarnBerryCommitFragmentOnlyOverHTTP(t *testing.T) {
	commit := "0123456789abcdef0123456789abcdef01234567"
	entry := func(name, locator string) string {
		return "\"" + name + "@" + locator + "\":\n  version: 1.0.0\n  resolution: \"" + name + "@" +
			locator + "\"\n\n"
	}
	data := "__metadata:\n  version: 8\n\n" + entry("dir", "file:../dir#commit="+commit) +
		entry("plain", "http://example.com/r.git#commit="+commit) +
		entry("secure", "ssh://git@example.com/r.git#commit="+commit) +
		entry("plus", "git+ssh://git@example.com/r.git#commit="+commit)
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"dir@1.0.0 -/- local - -", "plain@1.0.0 -/- git example.com -",
		"plus@1.0.0 -/- git example.com -", "secure@1.0.0 -/- git example.com -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestParsePnpmDocumentsResolveTheirOwnDeclarations: pnpm 11 keeps its setup graph apart from the
// project's, so a declaration in the setup document makes only that document's package direct,
// and a project declaration only the lockfile document's. A package both documents list as one
// artifact is one row, merged after each document resolves it.
func TestParsePnpmDocumentsResolveTheirOwnDeclarations(t *testing.T) {
	resolution := func(integrity string) string { return "    resolution: {integrity: " + integrity + "}\n" }
	data := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n" +
		"      cfg:\n        specifier: 1.0.0\n        version: 1.0.0\n" +
		"packages:\n  cfg@1.0.0:\n" + resolution(integrityA) + "  foo@1.0.0:\n" + resolution(integrityC) +
		"  shared@1.0.0:\n" + resolution(integrityA) +
		"snapshots:\n  cfg@1.0.0:\n    dependencies:\n      foo: 1.0.0\n      shared: 1.0.0\n" +
		"  foo@1.0.0: {}\n  shared@1.0.0: {}\n" +
		"---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n" +
		"        specifier: ^1.0.0\n        version: 1.0.0\n    devDependencies:\n      shared:\n" +
		"        specifier: ^1.0.0\n        version: 1.0.0\npackages:\n  cfg@1.0.0:\n" + resolution(integrityB) +
		"  foo@1.0.0:\n" + resolution(integrityB) + "  shared@1.0.0:\n" + resolution(integrityA)
	result := parsePnpm([]byte(data))
	clean(t, result)
	byIntegrity := map[string]string{}
	for _, entry := range result.Entries {
		byIntegrity[entry.Name+" "+entry.Integrity] = entry.Relationship + "/" + entry.DependencyType
	}
	want := map[string]string{"cfg " + integrityA: "direct_root/config", "cfg " + integrityB: "indirect/",
		"foo " + integrityC: "indirect/config", "foo " + integrityB: "direct_root/prod",
		"shared " + integrityA: "direct_root/dev"}
	if !reflect.DeepEqual(byIntegrity, want) || len(result.Entries) != len(want) {
		t.Errorf("entries = %v (%d rows), want %v", byIntegrity, len(result.Entries), want)
	}
}

// TestPnpmInlineResolutionMustBeAMapping: an inline resolution that is not one flow mapping, such
// as an unclosed `[` or a plain scalar, is malformed at its line, and `{}` is an empty one.
func TestPnpmInlineResolutionMustBeAMapping(t *testing.T) {
	lock := func(resolution string) string {
		return "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + resolution + "\n"
	}
	for _, value := range []string{"[", "[]", "foo", "{integrity: " + integrityA, "integrity: " + integrityA + "}"} {
		if result := parsePnpm([]byte(lock(value))); !result.Malformed || result.ErrorLine != 6 {
			t.Errorf("%q: %+v, want malformed at line 6", value, result)
		}
	}
	if result := parsePnpm([]byte(lock("{}"))); result.Malformed || len(result.Entries) != 1 {
		t.Errorf("{}: %+v, want one entry", result)
	}
}

// TestBunNullDependencyGroupIsMalformed: Bun's reader refuses a dependency group that is not an
// object, null included, and skips a key that is not a dependency group.
func TestBunNullDependencyGroupIsMalformed(t *testing.T) {
	for _, group := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "` + group + `": null}}, "packages": {}}`
		if result := parseBun([]byte(data)); !result.Malformed {
			t.Errorf("%s: null: %+v, want malformed", group, result)
		}
	}
	data := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "other": null, "dependencies": {"a": "^1.0.0"}}},
	  "packages": {"a": ["a@1.0.0", "", {}, "` + integrityA + `"]}}`
	result := parseBun([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"a@1.0.0 direct_root/prod remote - ++"}) {
		t.Errorf("entries = %q", got)
	}
}

// TestBunUnlinkedWorkspaceCopies: Bun 1.4.4 and later key the copies of a workspace whose name a
// root dependency took under `./<workspace name>/`, and its reader looks there and then at the
// top level, so `lib/foo`, the root dependency's own copy, is not the workspace's. A linked
// workspace's copies stay under `<workspace name>/`.
func TestBunUnlinkedWorkspaceCopies(t *testing.T) {
	lockfile := func(libEntry, extra string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {"name": "app", "dependencies": {"lib": "^2.0.0"}},
		  "packages/lib": {"name": "lib", "dependencies": {"foo": "^1.0.0"}}},
		  "packages": {"lib": ` + libEntry + `, "lib/foo": ["foo@3.0.0", "", {}, "` + integrityB + `"],
		  "foo": ["foo@2.0.0", "", {}, "` + integrityA + `"]` + extra + `}}`
	}
	unlinked := parseBun([]byte(lockfile(`["lib@2.0.0", "", {}, "`+integrityA+`"]`,
		`, "./lib": ["lib@workspace:packages/lib"], "./lib/foo": ["foo@1.0.0", "", {}, "`+integrityC+`"]`)))
	clean(t, unlinked)
	want := []string{"foo@1.0.0 direct_workspace/prod remote - ++", "foo@2.0.0 indirect/- remote - ++",
		"foo@3.0.0 indirect/- remote - ++", "lib@2.0.0 direct_root/prod remote - ++"}
	if got := briefs(unlinked); !reflect.DeepEqual(got, want) {
		t.Errorf("unlinked: entries = %q, want %q", got, want)
	}
	linked := parseBun([]byte(lockfile(`["lib@workspace:packages/lib"]`, "")))
	clean(t, linked)
	want = []string{"foo@2.0.0 indirect/- remote - ++", "foo@3.0.0 direct_workspace/prod remote - ++"}
	if got := briefs(linked); !reflect.DeepEqual(got, want) {
		t.Errorf("linked: entries = %q, want %q", got, want)
	}
}

// TestNPMWorkspaceCancellationUsesTheRawPattern: map-workspaces matches an including pattern, as
// written, against each earlier exclusion, so an exclusion it matches is cancelled whole, every
// alternative of its brace group included, and an including brace pattern does not cancel an
// exclusion of one of its alternatives.
func TestNPMWorkspaceCancellationUsesTheRawPattern(t *testing.T) {
	for patterns, members := range map[string]map[string]bool{
		`["packages/*", "!packages/{a,b}", "packages/a"]`:                {"packages/a": true, "packages/b": true, "packages/c": true},
		`["packages/*", "!packages/a", "packages/{a,c}"]`:                {"packages/a": false, "packages/c": true},
		`["packages/*", "!packages/a", "!packages/{a,b}", "packages/a"]`: {"packages/a": true, "packages/b": true},
		`["packages/*", "!packages/[ab]", "packages/a"]`:                 {"packages/a": true, "packages/b": true},
		`["packages/*", "!packages/{a,b*}", "packages/c"]`:               {"packages/a": false, "packages/bb": false},
	} {
		var budget recordBudget
		workspaces := npmWorkspacePatterns([]byte(patterns), &budget)
		for target, want := range members {
			if got := workspaces.match(target); got != want {
				t.Errorf("%s: match(%q) = %v, want %v", patterns, target, got, want)
			}
		}
	}
}

// TestYarnUnclosedQuotedFieldIsMalformed: Classic's tokenizer and Berry's js-yaml both refuse a
// quoted value that does not close, so a field read with one is malformed at its line.
func TestYarnUnclosedQuotedFieldIsMalformed(t *testing.T) {
	berry := func(version string) string {
		return "__metadata:\n  version: 8\n\n\"foo@npm:^1.0.0\":\n  version: " + version +
			"\n  resolution: \"foo@npm:1.0.0\"\n"
	}
	classic := func(resolved string) string {
		return "# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  resolved " + resolved + "\n"
	}
	for name, data := range map[string]string{
		"Berry, double": berry(`"1.0.0`), "Berry, single": berry(`'1.0.0`),
		"Classic": classic(`"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz`),
	} {
		if result := parseYarn([]byte(data)); !result.Malformed || result.ErrorLine != 5 {
			t.Errorf("%s: %+v, want malformed at line 5", name, result)
		}
	}
	for name, data := range map[string]string{
		"Berry, quoted": berry(`"1.0.0"`), "Berry, plain": berry("1.0.0"),
		"Classic, quoted": classic(`"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz"`),
	} {
		if result := parseYarn([]byte(data)); result.Malformed || len(result.Entries) != 1 {
			t.Errorf("%s: %+v, want one entry", name, result)
		}
	}
}

// TestYarnRepeatedHeaderKeepsTheLastEntry: Berry's parseSyml keeps a repeated key's last value and
// Classic's parse.js assigns each descriptor in order, so of two entries under one key only the
// later is listed. A Classic entry keeps any descriptor no later entry has, and a repeated Berry
// workspace entry declares only what the later one declares.
func TestYarnRepeatedHeaderKeepsTheLastEntry(t *testing.T) {
	berryEntry := func(header, version string) string {
		return header + ":\n  version: " + version + "\n  resolution: \"foo@npm:" + version + "\"\n\n"
	}
	berry := "__metadata:\n  version: 8\n\n" + berryEntry(`"foo@npm:^1.0.0"`, "1.0.0") +
		berryEntry(`foo@npm:^1.0.0`, "1.1.0")
	classicEntry := func(header, version string) string {
		return header + ":\n  version \"" + version + "\"\n  resolved \"https://registry.yarnpkg.com/foo/-/foo-" +
			version + ".tgz\"\n\n"
	}
	for name, testCase := range map[string]struct {
		data string
		want []string
	}{
		"Berry": {berry, []string{"foo@1.1.0 -/- remote - -"}},
		"Classic": {"# yarn lockfile v1\n\n" + classicEntry("foo@^1.0.0", "1.0.0") +
			classicEntry(`"foo@^1.0.0"`, "1.1.0"), []string{"foo@1.1.0 -/- remote registry.yarnpkg.com -"}},
		"Classic, a descriptor left": {"# yarn lockfile v1\n\n" + classicEntry("foo@^1.0.0, foo@~1.0.0", "1.0.0") +
			classicEntry("foo@^1.0.0", "1.1.0"), []string{"foo@1.0.0 -/- remote registry.yarnpkg.com -",
			"foo@1.1.0 -/- remote registry.yarnpkg.com -"}},
	} {
		result := parseYarn([]byte(testCase.data))
		if got := briefs(result); result.Malformed || result.Truncated || !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: entries = %q (%+v), want %q", name, got, result, testCase.want)
		}
	}
	workspace := func(dependencies string) string {
		return "\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
			dependencies + "\n"
	}
	data := "__metadata:\n  version: 8\n\n" + workspace("  dependencies:\n    foo: \"npm:^1.0.0\"\n") +
		berryEntry(`"foo@npm:^1.0.0"`, "1.0.0") + workspace("")
	if got := briefs(parseYarn([]byte(data))); !reflect.DeepEqual(got, []string{"foo@1.0.0 -/- remote - -"}) {
		t.Errorf("a repeated workspace: entries = %q, want foo with no declaration", got)
	}
}

// TestPnpmSetupTypeReachesThroughKeys: a setup dependency from a named registry is a root by its
// key, and a snapshot dependency whose value is not a version is an edge by its key, so both pass
// config to what they reach.
func TestPnpmSetupTypeReachesThroughKeys(t *testing.T) {
	resolution := "    resolution: {integrity: " + integrityA + "}\n"
	data := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n" +
		"      my-hook:\n        specifier: work:1.0.0\n        version: work:1.0.0\n" +
		"packages:\n  my-hook@work:1.0.0:\n" + resolution + "  helper@2.0.0:\n" + resolution +
		"  other@work:2.0.0:\n" + resolution +
		"snapshots:\n  my-hook@work:1.0.0:\n    dependencies:\n      helper: 2.0.0\n      other: work:2.0.0\n" +
		"  helper@2.0.0: {}\n  other@work:2.0.0: {}\n" +
		"---\nlockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: {}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{"helper@2.0.0 indirect/config remote - ++", "my-hook@1.0.0 direct_root/config remote - ++",
		"other@2.0.0 indirect/config remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestPnpmEachDocumentDeclaresItsVersion: pnpm writes a lockfileVersion in the setup document and
// in the lockfile, so each is checked: a setup document's version this table does not read is
// unsupported, and a document with none is malformed.
func TestPnpmEachDocumentDeclaresItsVersion(t *testing.T) {
	setup := func(version string) string {
		return "---\n" + version + "importers:\n  .:\n    configDependencies: {}\npackages:\n" +
			"  pnpm@11.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	}
	lockfile := func(version string) string {
		return "---\n" + version + "packages:\n  lodash@4.17.21:\n    resolution: {integrity: " + integrityB + "}\n"
	}
	if result := parsePnpm([]byte(setup("lockfileVersion: '99.0'\n") + lockfile("lockfileVersion: '9.0'\n"))); !result.Unsupported {
		t.Errorf("an unsupported setup version: %+v, want unsupported", result)
	}
	if result := parsePnpm([]byte(setup("") + lockfile("lockfileVersion: '9.0'\n"))); !result.Malformed || result.ErrorLine != 8 {
		t.Errorf("a setup document with no version: %+v, want malformed at line 8", result)
	}
	if result := parsePnpm([]byte(setup("lockfileVersion: '9.0'\n") + lockfile(""))); !result.Malformed {
		t.Errorf("a lockfile document with no version: %+v, want malformed", result)
	}
	result := parsePnpm([]byte(setup("lockfileVersion: '9.0'\n") + lockfile("lockfileVersion: '9.0'\n")))
	clean(t, result)
	if len(result.Entries) != 2 {
		t.Errorf("both versions read: %+v, want two entries", result)
	}
}

// TestPnpmSetupSnapshotsNeedASetupRoot: a document after a leading `---` with no setup dependency
// has its snapshots skipped, so its dependency lines use no name budget.
func TestPnpmSetupSnapshotsNeedASetupRoot(t *testing.T) {
	var data strings.Builder
	data.WriteString("---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  a@1.0.0:\n    resolution: {integrity: " +
		integrityA + "}\nsnapshots:\n  a@1.0.0:\n    dependencies:\n")
	for index := range maxRecordsPerFile + 1 {
		data.WriteString("      d" + strconv.Itoa(index) + ": 1.0.0\n")
	}
	result := parsePnpm([]byte(data.String()))
	clean(t, result)
}

// TestPnpmQuotedAndInlineKeys: a quoted key is decoded, so a quoted dependency map is read as one
// and a repeated quoted key is a repeat, and an importer's key is checked for a repeat whatever
// its value.
func TestPnpmQuotedAndInlineKeys(t *testing.T) {
	importer := func(groups string) string {
		return "lockfileVersion: '9.0'\nimporters:\n  .:\n" + groups +
			"packages:\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	}
	quoted := parsePnpm([]byte(importer("    'dependencies':\n      \"foo\":\n        specifier: 1.0.0\n        version: 1.0.0\n")))
	clean(t, quoted)
	if got := briefs(quoted); !reflect.DeepEqual(got, []string{"foo@1.0.0 direct_root/prod remote - ++"}) {
		t.Errorf("a quoted group: entries = %q", got)
	}
	for name, data := range map[string]string{
		"an inline group then a block one": importer("    dependencies: {}\n    dependencies:\n      foo:\n" +
			"        specifier: 1.0.0\n        version: 1.0.0\n"),
		"a quoted group repeated": importer("    dependencies: {}\n    'dependencies': {}\n"),
		"a key with an escaped quote repeated": "lockfileVersion: '9.0'\npackages:\n" +
			"  'foo@file:../it''s/foo.tgz':\n    resolution: {tarball: file:../a.tgz}\n    version: 1.0.0\n" +
			"  'foo@file:../it''s/foo.tgz':\n    resolution: {tarball: file:../b.tgz}\n    version: 1.0.0\n",
		"a double-quoted dependency repeated": importer("    dependencies:\n      \"f\\\"o\":\n        specifier: 1.0.0\n" +
			"        version: 1.0.0\n      'f\"o':\n        specifier: 1.0.0\n        version: 1.0.0\n"),
	} {
		if result := parsePnpm([]byte(data)); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
}

// TestPnpmLongDependencyNameRepeated: a dependency name longer than a package name can be is
// still checked for a repeat, so one repeated under an importer is malformed as a short one is,
// and the set keeps a digest of it rather than the name.
func TestPnpmLongDependencyNameRepeated(t *testing.T) {
	importer := func(names ...string) string {
		var built strings.Builder
		built.WriteString("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n")
		for _, name := range names {
			built.WriteString("      " + name + ":\n        specifier: 1.0.0\n        version: 1.0.0\n")
		}
		return built.String() + "packages:\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	}
	for _, length := range []int{maxNameLen, maxNameLen + 1, 4096} {
		name := strings.Repeat("a", length)
		if result := parsePnpm([]byte(importer(name, name))); !result.Malformed || result.ErrorLine != 8 {
			t.Errorf("a %d-byte name repeated: %+v, want malformed at line 8", length, result)
		}
	}
	keys := pnpmMappingKeys{}
	var budget recordBudget
	long := strings.Repeat("b", 1<<20)
	if keys.repeated(long, &budget) || !keys.repeated(long, &budget) {
		t.Error("a long key is not found again")
	}
	for key := range keys {
		if len(key) > maxNameLen {
			t.Errorf("a %d-byte key is kept", len(key))
		}
	}
}

// TestYarnClassicKeyCapReportsItsLimit: past the cap on Classic descriptors kept as keys, the
// file reports that cap, not the record cap, and lists every entry.
func TestYarnClassicKeyCapReportsItsLimit(t *testing.T) {
	var data strings.Builder
	data.WriteString("# yarn lockfile v1\n\n")
	entries := maxYarnClassicKeys/81 + 1
	for index := range entries {
		name := "p" + strconv.Itoa(index)
		ranges := make([]string, 81)
		for each := range ranges {
			ranges[each] = name + "@^1.0." + strconv.Itoa(each)
		}
		data.WriteString(strings.Join(ranges, ", ") + ":\n  version \"1.0.80\"\n\n")
	}
	parsed := parseFile(yarnLockFile, []byte(data.String()))
	if parsed.Value.KeyLimit != maxYarnClassicKeys || parsed.Value.Truncated || len(parsed.Value.Entries) != entries {
		t.Fatalf("key limit %d, truncated %v, %d entries, want the key cap and %d entries",
			parsed.Value.KeyLimit, parsed.Value.Truncated, len(parsed.Value.Entries), entries)
	}
	want := []projectscan.Warning{{Code: warnEntriesTruncated, Limit: maxYarnClassicKeys}}
	if !reflect.DeepEqual(parsed.Findings, want) {
		t.Errorf("findings = %+v, want %+v", parsed.Findings, want)
	}
}

// TestPnpmInlineResolutionQuoteMustClose: a quoted scalar in an inline resolution that does not
// close before the `}` is malformed, as js-yaml refuses it, and a comma inside a closed quoted
// value and an apostrophe in a plain value are still read.
func TestPnpmInlineResolutionQuoteMustClose(t *testing.T) {
	lock := func(resolution string) string {
		return "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + resolution + "\n"
	}
	for _, value := range []string{"{tarball: 'file:foo.tgz}", `{tarball: "file:foo.tgz}`,
		"{integrity: " + integrityA + ", tarball: 'file:a, b.tgz}"} {
		if result := parsePnpm([]byte(lock(value))); !result.Malformed || result.ErrorLine != 6 {
			t.Errorf("%q: %+v, want malformed at line 6", value, result)
		}
	}
	for _, value := range []string{"{integrity: " + integrityA + ", tarball: 'file:a, b.tgz'}",
		"{integrity: " + integrityA + ", tarball: file:it's.tgz}"} {
		if result := parsePnpm([]byte(lock(value))); result.Malformed || len(result.Entries) != 1 ||
			result.Entries[0].Kind != kindLocal {
			t.Errorf("%q: %+v, want one local entry", value, result)
		}
	}
}

// TestPnpmSetupTypesMergeByRank: a pinned pnpm package that a configuration dependency also
// depends on is config, as a package both reach through the snapshots is, and a project
// declaration of it keeps its own dependency type.
func TestPnpmSetupTypesMergeByRank(t *testing.T) {
	resolution := "    resolution: {integrity: " + integrityA + "}\n"
	setup := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n" +
		"      cfg:\n        specifier: 1.0.0\n        version: 1.0.0\n" +
		"    packageManagerDependencies:\n      pnpm:\n        specifier: 11.0.0\n        version: 11.0.0\n" +
		"packages:\n  cfg@1.0.0:\n" + resolution + "  pnpm@11.0.0:\n" + resolution +
		"snapshots:\n  cfg@1.0.0:\n    optionalDependencies:\n      pnpm: 11.0.0\n  pnpm@11.0.0: {}\n"
	for name, testCase := range map[string]struct {
		lockfile string
		want     []string
	}{
		"setup only": {"---\nlockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: {}\n",
			[]string{"cfg@1.0.0 direct_root/config remote - ++", "pnpm@11.0.0 direct_root/config remote - ++"}},
		"declared by the project": {"---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    devDependencies:\n" +
			"      pnpm:\n        specifier: 11.0.0\n        version: 11.0.0\npackages:\n  pnpm@11.0.0:\n" + resolution,
			[]string{"cfg@1.0.0 direct_root/config remote - ++", "pnpm@11.0.0 direct_root/dev remote - ++"}},
	} {
		result := parsePnpm([]byte(setup + testCase.lockfile))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: entries = %q, want %q", name, got, testCase.want)
		}
	}
}

// TestPnpmReadsOnlyTheVersionsPnpmWrites: a lockfileVersion is read only when a pnpm release
// writes it, so a minor version pnpm never wrote is unsupported, in either document.
func TestPnpmReadsOnlyTheVersionsPnpmWrites(t *testing.T) {
	lock := func(version string) string {
		return "lockfileVersion: " + version + "\n\npackages:\n\n  /foo@1.0.0:\n    resolution: {integrity: " +
			integrityA + "}\n"
	}
	for _, version := range []string{"5", "5.1", "5.2", "5.3", "5.4", "'6.0'", "'9.0'"} {
		if result := parsePnpm([]byte(lock(version))); result.Unsupported || result.Malformed {
			t.Errorf("%s: %+v, want read", version, result)
		}
	}
	for _, version := range []string{"5.5", "5.0", "'6.1'", "'7.0'", "'9.1'", "'13.0'"} {
		if result := parsePnpm([]byte(lock(version))); !result.Unsupported || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unsupported with no entries", version, result)
		}
	}
	setup := "---\nlockfileVersion: '9.1'\nimporters:\n  .:\n    configDependencies: {}\npackages: {}\n" +
		"---\nlockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: " + integrityB + "}\n"
	if result := parsePnpm([]byte(setup)); !result.Unsupported || len(result.Entries) != 0 {
		t.Errorf("a 9.1 setup document: %+v, want unsupported with no entries", result)
	}
}

// TestPnpmUnsupportedVersionIsNotJudgedByAReadLayout: a lockfileVersion this table does not
// read, such as pnpm 12's 13.0, makes the file unsupported even when a line after it breaks the
// layout of a version that is read, in either document, and a break before it is still malformed.
func TestPnpmUnsupportedVersionIsNotJudgedByAReadLayout(t *testing.T) {
	packages := "packages:\n  foo@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	for name, lock := range map[string]string{
		"a tab":               "lockfileVersion: '13.0'\n" + packages + "\tfoo: bar\n",
		"a repeated key":      "lockfileVersion: '13.0'\n" + packages + packages,
		"a key with no colon": "lockfileVersion: '13.0'\n" + packages + "  bar@2.0.0\n",
		"the setup document": "---\nlockfileVersion: '13.0'\n" + packages + packages + "---\nlockfileVersion: '9.0'\n" +
			packages,
	} {
		if result := parsePnpm([]byte(lock)); !result.Unsupported || result.Malformed || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want unsupported with no entries", name, result)
		}
	}
	before := "\tfoo: bar\nlockfileVersion: '13.0'\n" + packages
	if result := parsePnpm([]byte(before)); !result.Malformed {
		t.Errorf("a tab before the version: %+v, want malformed", result)
	}
}

// TestYarnBerryDescriptorBelongsToTheLaterHeader: Berry maps each descriptor to the resolution of
// the last header that lists it, in the order the headers first appear, so the earlier entry is not
// direct through that descriptor, and keeps the descriptors no later header lists.
func TestYarnBerryDescriptorBelongsToTheLaterHeader(t *testing.T) {
	entry := func(header, version string) string {
		return header + ":\n  version: " + version + "\n  resolution: \"foo@npm:" + version + "\"\n\n"
	}
	root := func(rangeDeclared string) string {
		return "\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
			"  dependencies:\n    foo: \"npm:" + rangeDeclared + "\"\n\n"
	}
	both, caret := `"foo@npm:^1.0.0, foo@npm:~1.0.0"`, `"foo@npm:^1.0.0"`
	for name, testCase := range map[string]struct {
		declared, entries string
		want              []string
	}{
		"the later header owns ^1.0.0": {"^1.0.0", entry(both, "1.0.0") + entry(caret, "1.1.0"),
			[]string{"foo@1.0.0 indirect/- remote - -", "foo@1.1.0 direct_root/- remote - -"}},
		"the earlier header keeps ~1.0.0": {"~1.0.0", entry(both, "1.0.0") + entry(caret, "1.1.0"),
			[]string{"foo@1.0.0 direct_root/- remote - -", "foo@1.1.0 indirect/- remote - -"}},
		"a later wider header owns ^1.0.0": {"^1.0.0", entry(caret, "1.1.0") + entry(both, "1.0.0"),
			[]string{"foo@1.0.0 direct_root/- remote - -", "foo@1.1.0 indirect/- remote - -"}},
		"a repeated header keeps its first place": {"^1.0.0",
			entry(both, "1.0.0") + entry(caret, "1.1.0") + entry(both, "1.2.0"),
			[]string{"foo@1.1.0 direct_root/- remote - -", "foo@1.2.0 indirect/- remote - -"}},
	} {
		result := parseYarn([]byte("__metadata:\n  version: 8\n\n" + root(testCase.declared) + testCase.entries))
		if got := briefs(result); result.Malformed || result.Truncated || !reflect.DeepEqual(got, testCase.want) {
			t.Errorf("%s: entries = %q (%+v), want %q", name, got, result, testCase.want)
		}
	}
}

// TestNPMWorkspaceClassesReadAsMinimatchDoes: minimatch reads a `[` that does not close in its
// segment as a character, so it matches a directory of that name, and a POSIX class such as
// `[[:alpha:]]`, which path.Match does not have, makes the pattern unread with its warning.
func TestNPMWorkspaceClassesReadAsMinimatchDoes(t *testing.T) {
	workspaceLock := func(pattern, member string) string {
		return `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["` + pattern + `"]},` +
			`"` + member + `": {"name": "ws", "version": "1.0.0"},` +
			`"node_modules/ws": {"resolved": "` + member + `", "link": true}}}`
	}
	for _, pattern := range []string{"packages/[a", "packages/[a/b]"} {
		result := parseNPM([]byte(workspaceLock(pattern, pattern)))
		if result.WorkspaceLimit != 0 || len(result.Entries) != 0 {
			t.Errorf("%s: limit %d, entries %q, want the member unlisted", pattern, result.WorkspaceLimit, briefs(result))
		}
	}
	result := parseNPM([]byte(workspaceLock("packages/[[:alpha:]]", "packages/a")))
	if result.WorkspaceLimit != maxWorkspaceGlobs {
		t.Errorf("a POSIX class: limit %d, want %d", result.WorkspaceLimit, maxWorkspaceGlobs)
	}
	for pattern, want := range map[string]string{"packages/[a": `packages/\[a`, "a/[b/c]": `a/\[b/c]`,
		"[[[x": `\[\[\[x`, "[!a]": "[^a]", "[]a]": `[\]a]`, "[a]/[": `[a]/\[`} {
		if got := minimatchClasses(pattern); got != want {
			t.Errorf("minimatchClasses(%q) = %q, want %q", pattern, got, want)
		}
	}
}

// TestNPMLinkAndCopyOfOneDirectoryAreOneEntry: arborist writes a link's resolved as the target's
// path and a copied `file:` package's as `file:` and the same path, so one directory recorded both
// ways is one entry, and another directory is another.
func TestNPMLinkAndCopyOfOneDirectoryAreOneEntry(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {
	  "": {"dependencies": {"local": "file:vendor/local", "copy": "file:vendor/local", "other": "file:vendor/other"}},
	  "node_modules/local": {"resolved": "vendor/local", "link": true},
	  "vendor/local": {"name": "localpkg", "version": "1.2.3"},
	  "node_modules/copy": {"name": "localpkg", "version": "1.2.3", "resolved": "file:./vendor/local"},
	  "node_modules/other": {"name": "localpkg", "version": "1.2.3", "resolved": "file:vendor/other"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"localpkg@1.2.3 direct_root/prod local - -", "localpkg@1.2.3 direct_root/prod local - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestPnpmEmptyLockfileDocumentAfterSetup: pnpm 11 writes the setup document followed by an empty
// document when the project has no lockfile yet, so that file lists the setup packages at the
// setup document's version, and a document with keys and no lockfileVersion is still malformed.
func TestPnpmEmptyLockfileDocumentAfterSetup(t *testing.T) {
	setup := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n      my-hook:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  my-hook@1.0.0:\n" +
		"    resolution: {integrity: " + integrityA + "}\nsnapshots:\n  my-hook@1.0.0: {}\n"
	for _, rest := range []string{"---\n", "\n---\n", "---\n# no lockfile yet\n"} {
		result := parsePnpm([]byte(setup + rest))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, []string{"my-hook@1.0.0 direct_root/config remote - ++"}) ||
			result.Entries[0].LockfileVersion != "9.0" {
			t.Errorf("%q: entries = %q (%+v), want my-hook at 9.0", rest, got, result.Entries)
		}
	}
	if result := parsePnpm([]byte(setup + "---\nimporters:\n  .: {}\n")); !result.Malformed {
		t.Errorf("a lockfile document with keys and no version: %+v, want malformed", result)
	}
}

// TestPnpmSetupSnapshotExplicitKey: js-yaml writes a snapshot key longer than 1,024 characters as
// `? key` with `:` or `: <first field>` on the next line, so its dependencies still take the
// setup type, and a `? key` with no `:` line, or a `:` line with no `? key`, is malformed.
func TestPnpmSetupSnapshotExplicitKey(t *testing.T) {
	resolution := "    resolution: {integrity: " + integrityA + "}\n"
	head := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n      cfg:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  cfg@1.0.0:\n" + resolution +
		"  helper@2.0.0:\n" + resolution + "  other@3.0.0:\n" + resolution + "snapshots:\n"
	tail := "  helper@2.0.0: {}\n  other@3.0.0: {}\n---\nlockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: {}\n"
	want := []string{"cfg@1.0.0 direct_root/config remote - ++", "helper@2.0.0 indirect/config remote - ++",
		"other@3.0.0 indirect/config remote - ++"}
	for name, snapshot := range map[string]string{
		"compact": "  ? cfg@1.0.0\n  : dependencies:\n      helper: 2.0.0\n    optionalDependencies:\n      other: 3.0.0\n",
		"alone":   "  ? 'cfg@1.0.0'\n  :\n    dependencies:\n      helper: 2.0.0\n      other: 3.0.0\n",
	} {
		result := parsePnpm([]byte(head + snapshot + tail))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: entries = %q, want %q", name, got, want)
		}
	}
	for name, snapshot := range map[string]string{
		"no colon line":    "  ? cfg@1.0.0\n    dependencies:\n      helper: 2.0.0\n",
		"a stray colon":    "  cfg@1.0.0:\n  : dependencies:\n",
		"open at the end":  "  ? cfg@1.0.0\n",
		"another key next": "  ? cfg@1.0.0\n  helper@2.0.0: {}\n",
	} {
		data := head + snapshot
		if name != "open at the end" {
			data += tail
		}
		if result := parsePnpm([]byte(data)); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", name, result)
		}
	}
}

// TestPnpmRepeatedSnapshotKeyIsMalformed: js-yaml and pnpm refuse a repeated key in any mapping,
// so a repeated `snapshots:` key in either document, a `? key` that decodes to one read before, a
// repeated field of a setup snapshot and a repeated name in one of its dependency maps are each
// malformed at the repeat, and one name in both of a snapshot's maps is not a repeat.
func TestPnpmRepeatedSnapshotKeyIsMalformed(t *testing.T) {
	resolution := "    resolution: {integrity: " + integrityA + "}\n"
	lockfile := "lockfileVersion: '9.0'\npackages:\n  foo@1.0.0:\n" + resolution + "snapshots:\n"
	long := "foo@1.0.0(" + strings.Repeat("p", 1100) + "@1.0.0)"
	setup := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n      hook:\n" +
		"        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  hook@1.0.0:\n" + resolution +
		"  helper@2.0.0:\n" + resolution + "snapshots:\n"
	main := "---\nlockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: {}\n"
	for name, testCase := range map[string]struct {
		data string
		line int
	}{
		"a lockfile snapshot key":       {lockfile + "  foo@1.0.0: {}\n  foo@1.0.0: {}\n", 7},
		"a quoted repeat":               {lockfile + "  foo@1.0.0: {}\n  'foo@1.0.0': {}\n", 7},
		"a long key in both forms":      {lockfile + "  '" + long + "': {}\n  ? " + long + "\n  :\n", 7},
		"a setup snapshot key":          {setup + "  hook@1.0.0: {}\n  hook@1.0.0: {}\n" + main, 16},
		"a setup snapshot field":        {setup + "  hook@1.0.0:\n    dependencies:\n      helper: 2.0.0\n    dependencies: {}\n" + main, 18},
		"a setup snapshot dependency":   {setup + "  hook@1.0.0:\n    dependencies:\n      helper: 2.0.0\n      helper: 2.0.0\n" + main, 18},
		"a lockfile snapshot after one": {setup + "  hook@1.0.0: {}\n" + main + "snapshots:\n  a@1.0.0: {}\n  a@1.0.0: {}\n", 23},
	} {
		if result := parsePnpm([]byte(testCase.data)); !result.Malformed || result.ErrorLine != testCase.line {
			t.Errorf("%s: %+v, want malformed at line %d", name, result, testCase.line)
		}
	}
	data := setup + "  hook@1.0.0:\n    dependencies:\n      helper: 2.0.0\n    optionalDependencies:\n      helper: 2.0.0\n" +
		"  helper@2.0.0: {}\n---\nlockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: {}\nsnapshots:\n  hook@1.0.0: {}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"helper@2.0.0 indirect/config remote - ++",
		"hook@1.0.0 direct_root/config remote - ++"}) {
		t.Errorf("one name in two maps, and a key in each document: entries = %q", got)
	}
}

// TestNPMWorkspaceExclusionRemovesAnIncludingPattern: map-workspaces removes each including pattern
// that an exclusion left at the end matches as written, so `!packages/\*` and `!packages/?` remove
// `packages/*` and every member it names, while an including pattern after the exclusion that it
// matches cancels the exclusion first, and an exclusion that does not match the pattern's text
// excludes only what it matches.
func TestNPMWorkspaceExclusionRemovesAnIncludingPattern(t *testing.T) {
	lockfile := func(patterns string) string {
		return `{"lockfileVersion":3,"packages":{"":{"workspaces":[` + patterns + `]},` +
			`"node_modules/m":{"resolved":"packages/ab","link":true},` +
			`"packages/ab":{"name":"m","version":"1.0.0"}}}`
	}
	for patterns, listed := range map[string]bool{
		`"packages/*"`:                     false,
		`"packages/*", "!packages/\\*"`:    true,
		`"packages/*", "!packages/?"`:      true,
		`"!packages/\\*", "packages/*"`:    false,
		`"packages/*", "!packages/c"`:      false,
		`"packages/{ab,c}", "!packages/c"`: false,
		`"packages/*", "!packages/[*]"`:    true,
	} {
		result := parseNPM([]byte(lockfile(patterns)))
		clean(t, result)
		if got := briefs(result); (len(got) == 1) != listed || len(got) > 1 {
			t.Errorf("%s: entries = %q, want the link listed: %v", patterns, got, listed)
		}
	}
}

// TestParsePnpmUnderscoreIsAPeerSuffixOnlyIn5x: pnpm 5.x writes a peer suffix after `_` and 6.0
// and later write it in parentheses, so in 6.0 and 9.0 a `_` is part of a name, as in an alias of
// `1.2.3_tools`, or of a version outside the grammar, which is dropped and counted, and in 5.4 a
// version is cut at its first `_`, as pnpm's dependency-path parse cuts it.
func TestParsePnpmUnderscoreIsAPeerSuffixOnlyIn5x(t *testing.T) {
	alias := "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
		"      tools:\n        specifier: npm:1.2.3_tools@^2.0.0\n        version: 1.2.3_tools@2.0.0\n\n" +
		"packages:\n\n  1.2.3_tools@2.0.0:\n    resolution: {integrity: " + integrityA + "}\n"
	result := parsePnpm([]byte(alias))
	clean(t, result)
	if got, want := briefs(result), []string{"1.2.3_tools@2.0.0 direct_root/prod remote - ++"}; !reflect.DeepEqual(got, want) {
		t.Errorf("alias: entries = %q, want %q", got, want)
	}
	for name, data := range map[string]string{
		"9.0": "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0-alpha_1:\n    resolution: {integrity: " + integrityA + "}\n",
		"6.0": "lockfileVersion: '6.0'\n\npackages:\n\n  /foo@1.0.0-alpha_1:\n    resolution: {integrity: " + integrityA + "}\n",
	} {
		result := parsePnpm([]byte(data))
		if len(result.Entries) != 0 || result.Dropped != 1 {
			t.Errorf("%s: %+v, want the entry dropped and counted", name, result)
		}
	}
	legacy := "lockfileVersion: 5.4\n\npackages:\n\n  /foo/1.0.0-alpha_1:\n    resolution: {integrity: " + integrityA + "}\n"
	result = parsePnpm([]byte(legacy))
	clean(t, result)
	if got, want := briefs(result), []string{"foo@1.0.0-alpha -/prod remote - ++"}; !reflect.DeepEqual(got, want) {
		t.Errorf("5.4: entries = %q, want %q", got, want)
	}
	for value, want := range map[string]bool{"1.2.3_tools@2.0.0": false, "1.2.3(peer@2.0.0)": true,
		"1.0.0-alpha_1": false} {
		if got := pnpmVersionValue(value, false); got != want {
			t.Errorf("pnpmVersionValue(%q, false) = %v, want %v", value, got, want)
		}
	}
	for key, want := range map[string]string{"foo@1.0.0-alpha_1": "1.0.0-alpha_1",
		"/foo@1.0.0_x(react@18.2.0)": "1.0.0_x", "/foo/1.0.0_react@18.2.0": "1.0.0"} {
		if _, version := splitLockKey(key); version != want {
			t.Errorf("splitLockKey(%q) version = %q, want %q", key, version, want)
		}
	}
}

// TestParsePnpmGitSubdirectoriesAreTwoArtifacts: pnpm writes the subdirectory of a repository a
// package comes from as the resolution's `path`, so two packages of one repository and commit in
// different subdirectories are two rows, in a git resolution and in a hosted tarball one.
func TestParsePnpmGitSubdirectoriesAreTwoArtifacts(t *testing.T) {
	commit := "0123456789abcdef0123456789abcdef01234567"
	git := func(subdirectory string) string {
		return "  tool@git+https://example.com/o/r.git#" + commit + "&path:" + subdirectory + ":\n" +
			"    resolution: {type: git, repo: https://example.com/o/r.git, commit: " + commit +
			", path: " + subdirectory + "}\n    name: tool\n    version: 1.0.0\n\n"
	}
	tarball := func(subdirectory string) string {
		return "  tool@https://codeload.example.com/o/r/tar.gz/" + commit + "#path:" + subdirectory + ":\n" +
			"    resolution: {integrity: " + integrityA + ", tarball: https://codeload.example.com/o/r/tar.gz/" +
			commit + ", path: " + subdirectory + "}\n    name: tool\n    version: 1.0.0\n\n"
	}
	for name, packages := range map[string]string{"git": git("one") + git("two"),
		"tarball": tarball("one") + tarball("two")} {
		result := parsePnpm([]byte("lockfileVersion: '9.0'\n\npackages:\n\n" + packages))
		clean(t, result)
		if len(result.Entries) != 2 {
			t.Errorf("%s: entries = %q, want two", name, briefs(result))
		}
	}
}

// TestParseYarnBerryHeaderSplitsAtEachComma: Berry splits a key at each comma with any spaces
// around it, so descriptors written without a space are two.
func TestParseYarnBerryHeaderSplitsAtEachComma(t *testing.T) {
	for _, header := range []string{`"a@npm:1.0.0,b@npm:^1.0.0"`, `"a@npm:1.0.0 , b@npm:^1.0.0"`} {
		var budget recordBudget
		entry := yarnHeader(header, &budget, new(int), true)
		want := []yarnDeclaration{{descriptor: yarnDescriptor("a", "npm:1.0.0")},
			{descriptor: yarnDescriptor("b", "npm:^1.0.0")}}
		if entry.name != "a" || !reflect.DeepEqual(entry.descriptors, want) {
			t.Errorf("%s: name %q, descriptors %+v, want a and %+v", header, entry.name, entry.descriptors, want)
		}
	}
}

// TestParseYarnBerryDependencyQuoteMustClose: a Berry dependency whose quoted key or value does not
// close is malformed at its line, as js-yaml refuses it, and a closed quoted value is read.
func TestParseYarnBerryDependencyQuoteMustClose(t *testing.T) {
	lockfile := func(dependency string) string {
		return "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
			"  resolution: \"app@workspace:.\"\n  dependencies:\n    " + dependency + "\n\n" +
			"\"a@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	}
	result := parseYarn([]byte(lockfile(`a: "npm:^1.0.0"`)))
	clean(t, result)
	if got, want := briefs(result), []string{"a@1.0.0 direct_root/- remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	for _, dependency := range []string{`a: "npm:^1.0.0`, `"a: npm:^1.0.0`, `a: 'npm:^1.0.0`} {
		if result := parseYarn([]byte(lockfile(dependency))); !result.Malformed || result.ErrorLine != 8 {
			t.Errorf("%s: %+v, want malformed at line 8", dependency, result)
		}
	}
}

// TestParseBunOptionalPeersMustBeStrings: Bun's reader refuses a workspace's optionalPeers value
// that is not an array of strings, null included, so the file is malformed, and an array of
// strings is read.
func TestParseBunOptionalPeersMustBeStrings(t *testing.T) {
	lockfile := func(optionalPeers string) string {
		return `{"lockfileVersion": 2, "workspaces": {"": {"name": "app",
		  "peerDependencies": {"react": "^18"}` + optionalPeers + `}},
		  "packages": {"react": ["react@18.2.0", "", {}, "` + integrityA + `"]}}`
	}
	result := parseBun([]byte(lockfile(`, "optionalPeers": ["react"]`)))
	clean(t, result)
	if len(result.Entries) != 1 {
		t.Errorf("entries = %q, want react", briefs(result))
	}
	for _, optionalPeers := range []string{`, "optionalPeers": null`, `, "optionalPeers": "react"`,
		`, "optionalPeers": [1]`, `, "optionalPeers": [null]`} {
		if result := parseBun([]byte(lockfile(optionalPeers))); !result.Malformed {
			t.Errorf("%s: %+v, want malformed", optionalPeers, result)
		}
	}
}

// TestParseNPMResolvedFalse: npm 6 writes `"resolved": false` for some packages (npm/cli issue
// 1138), which records no location, so the package is listed without one, and in version 1 its
// nested dependencies are read, while `true` still fails the entry.
func TestParseNPMResolvedFalse(t *testing.T) {
	v1 := `{"lockfileVersion":1,"dependencies":{"foo":{"version":"1.0.0","resolved":false,` +
		`"dependencies":{"bar":{"version":"2.0.0","resolved":"https://registry.npmjs.org/bar/-/bar-2.0.0.tgz"}}}}}`
	result := parseNPM([]byte(v1))
	clean(t, result)
	want := []string{"bar@2.0.0 -/prod remote registry.npmjs.org -", "foo@1.0.0 -/prod - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("v1: entries = %q, want %q", got, want)
	}
	v3 := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"foo":"^1"}},` +
		`"node_modules/foo":{"version":"1.0.0","resolved":false}}}`
	result = parseNPM([]byte(v3))
	clean(t, result)
	if got := briefs(result); len(got) != 1 {
		t.Errorf("v3: entries = %q, want foo", got)
	}
	if result := parseNPM([]byte(strings.Replace(v3, "false", "true", 1))); result.Dropped != 1 {
		t.Errorf("resolved true: %+v, want the entry dropped", result)
	}
}

// TestParseNPMLinkToTheProjectRoot: arborist writes a dependency on the root package as a link
// whose resolved is the empty path, the project itself, which is skipped without a count, as a link
// to a workspace member is, and a link with no resolved is still counted.
func TestParseNPMLinkToTheProjectRoot(t *testing.T) {
	data := `{"lockfileVersion":3,"packages":{"":{"name":"root-pkg","version":"1.0.0","workspaces":["packages/*"]},` +
		`"node_modules/root-pkg":{"resolved":"","link":true},"node_modules/x":{"version":"1.0.0"}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"x@1.0.0 indirect/prod - - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	if result := parseNPM([]byte(strings.Replace(data, `"resolved":"",`, "", 1))); result.Dropped != 1 {
		t.Errorf("no resolved: %+v, want the link counted", result)
	}
}

// TestNPMWorkspaceClassDashAndExpandedPOSIXClass: minimatch reads a `-` first, last or after a range
// in a class as a character, so `packages/[a-z0-9-]*` names `packages/a-b`, and a POSIX class a
// brace group expands into is not read and has a finding, as one written out is.
func TestNPMWorkspaceClassDashAndExpandedPOSIXClass(t *testing.T) {
	for pattern, want := range map[string]bool{"packages/[a-z0-9-]*": true, "packages/[-a]-b": true,
		"packages/[a-]-?": true, "packages/[b-z]-b": false} {
		if got := globMatch(pattern, "packages/a-b"); got != want {
			t.Errorf("globMatch(%q, packages/a-b) = %v, want %v", pattern, got, want)
		}
	}
	lockfile := func(pattern string) string {
		return `{"lockfileVersion":3,"packages":{"":{"workspaces":["` + pattern + `"]},` +
			`"packages/a-b":{"name":"a-b","version":"1.0.0"},"node_modules/a-b":{"resolved":"packages/a-b","link":true}}}`
	}
	result := parseNPM([]byte(lockfile("packages/[a-z0-9-]*")))
	clean(t, result)
	if got := briefs(result); len(got) != 0 {
		t.Errorf("dash: entries = %q, want the member skipped", got)
	}
	result = parseNPM([]byte(lockfile("packages/[[{:alpha:,:digit:}]]")))
	if result.WorkspaceLimit != maxWorkspaceGlobs {
		t.Errorf("expanded POSIX class: limit %d, want %d", result.WorkspaceLimit, maxWorkspaceGlobs)
	}
}

// TestParsePnpmExplicitKeyAtTheRecordCap: a `? key` in `packages:` whose entry the record cap keeps
// out leaves no key open for `snapshots:`, and a `? key` left open at the end of `snapshots:` past
// the cap is still malformed.
func TestParsePnpmExplicitKeyAtTheRecordCap(t *testing.T) {
	var packages strings.Builder
	for index := range maxRecordsPerFile + 1 {
		packages.WriteString("  p" + strconv.Itoa(index) + "@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n")
	}
	head := "lockfileVersion: '9.0'\n\npackages:\n\n" + packages.String()
	long := "  ? long" + strings.Repeat("x", 1100) + "@1.0.0\n  :\n    resolution: {integrity: " + integrityA + "}\n"
	result := parsePnpm([]byte(head + long + "\nsnapshots:\n\n  p0@1.0.0: {}\n"))
	if result.Malformed || !result.Truncated {
		t.Errorf("open key in packages: malformed %v at line %d, truncated %v, want truncated",
			result.Malformed, result.ErrorLine, result.Truncated)
	}
	result = parsePnpm([]byte(head + "  extra@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
		"\nsnapshots:\n\n  ? dangling@1.0.0\n"))
	if !result.Malformed {
		t.Errorf("open key in snapshots: %+v, want malformed", result.Truncated)
	}
}

// TestParsePnpmQuotedResolutionIsRefused: a quoted resolution is a string, which js-yaml does not
// read as a mapping, so the file is malformed.
func TestParsePnpmQuotedResolutionIsRefused(t *testing.T) {
	for _, resolution := range []string{`""`, `"{integrity: ` + integrityA + `}"`, `'{integrity: ` + integrityA + `}'`} {
		data := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution: " + resolution + "\n"
		if result := parsePnpm([]byte(data)); !result.Malformed || result.ErrorLine != 6 {
			t.Errorf("%s: malformed %v at line %d, want line 6", resolution, result.Malformed, result.ErrorLine)
		}
	}
}

// TestParseYarnBerrySingleQuotedHeaderIsTheSameKey: js-yaml decodes a single-quoted header to the
// same key as a double-quoted one, so the later entry is the one listed.
func TestParseYarnBerrySingleQuotedHeaderIsTheSameKey(t *testing.T) {
	data := "__metadata:\n  version: 8\n\n'foo@npm:^1.0.0':\n  version: 1.0.0\n  resolution: \"foo@npm:1.0.0\"\n\n" +
		"\"foo@npm:^1.0.0\":\n  version: 2.0.0\n  resolution: \"foo@npm:2.0.0\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	if got, want := briefs(result), []string{"foo@2.0.0 -/- remote - -"}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestPnpmSetupDocumentKeepsItsOwnVersion: pnpm 11 keeps the lockfile document after its setup
// document as an earlier pnpm wrote it, so each entry has its own document's lockfileVersion and
// that version's rules, and an artifact both documents list reports the lockfile document's.
func TestPnpmSetupDocumentKeepsItsOwnVersion(t *testing.T) {
	setup := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n" +
		"      pnpm:\n        specifier: 11.29.0\n        version: 11.29.0\n" +
		"packages:\n  pnpm@11.29.0:\n    resolution: {integrity: " + integrityA + "}\n" +
		"snapshots:\n  pnpm@11.29.0: {}\n"
	project := "---\nlockfileVersion: '6.0'\ndependencies:\n  lodash:\n    specifier: ^4.17.21\n" +
		"    version: 4.17.21\npackages:\n  /lodash@4.17.21:\n    resolution: {integrity: " +
		integrityB + "}\n    dev: false\n"
	brief := func(entry lockEntry) string {
		return strings.Join([]string{entry.Name, entry.Version, entry.LockfileVersion,
			entry.Relationship, entry.DependencyType, entry.InstallScript}, " ")
	}
	result := parsePnpm([]byte(setup + project))
	clean(t, result)
	var got []string
	for _, entry := range result.Entries {
		got = append(got, brief(entry))
	}
	want := []string{"lodash 4.17.21 6.0 direct_root prod 0", "pnpm 11.29.0 9.0 direct_root package_manager "}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
	shared := project + "  /pnpm@11.29.0:\n    resolution: {integrity: " + integrityA + "}\n    dev: true\n"
	result = parsePnpm([]byte(setup + shared))
	clean(t, result)
	got = nil
	for _, entry := range result.Entries {
		got = append(got, brief(entry))
	}
	want = []string{"lodash 4.17.21 6.0 direct_root prod 0", "pnpm 11.29.0 6.0 direct_root dev 0"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("shared: entries = %q, want %q", got, want)
	}
}

// TestYarnBerryRepeatedDependencyKeepsTheLastRange: js-yaml's `json: true` keeps the last value
// of a key a workspace's `dependencies` repeat, so only the last range makes its entry direct.
func TestYarnBerryRepeatedDependencyKeepsTheLastRange(t *testing.T) {
	data := "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
		"  resolution: \"app@workspace:.\"\n  dependencies:\n    foo: \"npm:^1\"\n    foo: \"npm:^2\"\n\n" +
		"\"foo@npm:^1\":\n  version: 1.0.0\n  resolution: \"foo@npm:1.0.0\"\n\n" +
		"\"foo@npm:^2\":\n  version: 2.0.0\n  resolution: \"foo@npm:2.0.0\"\n"
	result := parseYarn([]byte(data))
	want := []string{"foo@1.0.0 indirect/- remote - -", "foo@2.0.0 direct_root/- remote - -"}
	if got := briefs(result); result.Malformed || result.Truncated || !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q (%+v), want %q", got, result, want)
	}
}

// TestNPMBundledDependencyIsListed: a dependency bundled in its parent's tarball, `inBundle` in
// versions 2 and 3 and `bundled` in version 1, is on disk and runs, so it is listed like any other
// package, with no location, kind or integrity record, as npm writes none of them for it.
func TestNPMBundledDependencyIsListed(t *testing.T) {
	parent := `"resolved": "https://registry.npmjs.org/parent/-/parent-1.0.0.tgz", "integrity": "` + integrityA + `"`
	for name, data := range map[string]string{
		"version 3": `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"parent": "^1.0.0"}},` +
			`"node_modules/parent": {"version": "1.0.0", ` + parent + `},` +
			`"node_modules/parent/node_modules/inner": {"version": "2.0.0", "inBundle": true}}}`,
		"version 1": `{"lockfileVersion": 1, "dependencies": {"parent": {"version": "1.0.0", ` + parent + `,` +
			`"dependencies": {"inner": {"version": "2.0.0", "bundled": true}}}}}`,
	} {
		result := parseNPM([]byte(data))
		got := briefs(result)
		if result.Malformed || result.Dropped != 0 || len(got) != 2 || !strings.HasPrefix(got[0], "inner@2.0.0 ") ||
			!strings.HasSuffix(got[0], "/prod - - -") {
			t.Errorf("%s: entries = %q (%+v)", name, got, result)
		}
	}
}

// TestParseBunSharedWorkspaceNameDecodesOnce: many workspaces with the name of one long top-level
// identifier decode that identifier once, so the parse allocates about the file's size rather than
// the identifier's size for each workspace.
func TestParseBunSharedWorkspaceNameDecodesOnce(t *testing.T) {
	var data strings.Builder
	data.WriteString(`{"lockfileVersion": 1, "workspaces": {"": {"name": "app"}`)
	for index := range 2000 {
		data.WriteString(`,"w` + strconv.Itoa(index) + `":{"name":"x"}`)
	}
	data.WriteString(`}, "packages": {"x": ["x@` + strings.Repeat("a", 1<<20) + `", "", {}, ""]}}`)
	result, allocated := allocatedBy(parseBun, []byte(data.String()))
	if result.Malformed || result.Unsupported {
		t.Errorf("result = %+v, want read", result)
	}
	if !raceEnabled && allocated > 64<<20 {
		t.Errorf("allocated %d bytes, want at most 64 MiB", allocated)
	}
}

// TestMinimatchClassesAfterARange: a class reads on after a range, so a `-` after one is a
// character, and a `]` first in a class can start a range, as minimatch's parseClass reads them.
func TestMinimatchClassesAfterARange(t *testing.T) {
	for pattern, want := range map[string]string{"packages/[0-9-a]": `packages/[0-9\-a]`,
		"[a-z-0]": `[a-z\-0]`, "[]-z]": `[\]-z]`, `[a-\]]`: `[a-\]]`, "[a-cx-z]": "[a-cx-z]"} {
		if got := minimatchClasses(pattern); got != want {
			t.Errorf("minimatchClasses(%q) = %q, want %q", pattern, got, want)
		}
	}
	for target, want := range map[string]bool{"packages/-": true, "packages/5": true, "packages/a": true,
		"packages/A": false, "packages/9": true} {
		if got, _ := path.Match(minimatchClasses("packages/[0-9-a]"), target); got != want {
			t.Errorf("[0-9-a] against %q = %v, want %v", target, got, want)
		}
	}
	if got, _ := path.Match(minimatchClasses("[]-z]"), "a"); !got {
		t.Errorf("[]-z] does not match a")
	}
}

// TestNPMManyExactExclusionsAreIndexed: an including pattern is checked only against the
// exclusions that expand into it or into a pattern with a wildcard, so 19,990 exact exclusions and
// 19,990 exact inclusions need no match work, and the file is not truncated.
func TestNPMManyExactExclusionsAreIndexed(t *testing.T) {
	var patterns []string
	for index := range 19990 {
		patterns = append(patterns, `"!e`+strconv.Itoa(index)+`"`)
	}
	for index := range 19990 {
		patterns = append(patterns, `"i`+strconv.Itoa(index)+`"`)
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": [` + strings.Join(patterns, ",") +
		`, "!i1", "e5", "!x*"]}, "node_modules/a": {"version": "1.0.0"}}}`
	start := time.Now()
	result := parseNPM([]byte(data))
	if elapsed := time.Since(start); !raceEnabled && elapsed > time.Second {
		t.Errorf("parse took %v, want under a second", elapsed)
	}
	if result.WorkspaceLimit != 0 || result.Truncated || len(result.Entries) != 1 {
		t.Errorf("limit %d, truncated %v, entries %q", result.WorkspaceLimit, result.Truncated, briefs(result))
	}
	var budget recordBudget
	workspaces := npmWorkspacePatterns([]byte(`["!e0", "!e1", "!p/*", "e0", "i0", "i1", "!i1", "p/a"]`), &budget)
	for target, want := range map[string]bool{"e0": true, "e1": false, "i0": true, "i1": false, "p/a": true} {
		if got := workspaces.match(target); got != want {
			t.Errorf("match(%q) = %v, want %v", target, got, want)
		}
	}
}

// TestQuoteChecksSkipLeadingSpaces: js-yaml and Classic's tokenizer read a value after any number
// of spaces, so a quoted pnpm resolution or an unclosed Yarn value is refused however many spaces
// come before it.
func TestQuoteChecksSkipLeadingSpaces(t *testing.T) {
	pnpm := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution:  \"{integrity: " + integrityA + "}\"\n"
	if result := parsePnpm([]byte(pnpm)); !result.Malformed || result.ErrorLine != 6 {
		t.Errorf("pnpm: %+v, want malformed at line 6", result)
	}
	berry := "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version:  \"1.0.0\n  resolution: \"a@npm:1.0.0\"\n"
	if result := parseYarn([]byte(berry)); !result.Malformed || result.ErrorLine != 5 {
		t.Errorf("berry: %+v, want malformed at line 5", result)
	}
	classic := "# yarn lockfile v1\n\n\na@^1.0.0:\n  version  \"1.0.0\n"
	if result := parseYarn([]byte(classic)); !result.Malformed || result.ErrorLine != 5 {
		t.Errorf("classic: %+v, want malformed at line 5", result)
	}
	dependency := "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
		"  resolution: \"app@workspace:.\"\n  dependencies:\n    a:  \"npm:^1.0.0\n"
	if result := parseYarn([]byte(dependency)); !result.Malformed || result.ErrorLine != 8 {
		t.Errorf("berry dependency: %+v, want malformed at line 8", result)
	}
}

// TestYarnClassicNameField: Classic writes an entry's `name` when the package's own name is not
// the one its descriptor names (implodeEntry in yarnpkg/yarn), and the entry is listed by it.
func TestYarnClassicNameField(t *testing.T) {
	data := "# yarn lockfile v1\n\n\n\"alias@https://example.com/real-1.0.0.tgz\":\n  name real\n  version \"1.0.0\"\n" +
		"  resolved \"https://example.com/real-1.0.0.tgz#0123456789abcdef0123456789abcdef01234567\"\n"
	result := parseYarn([]byte(data))
	if got := briefs(result); result.Malformed || !reflect.DeepEqual(got, []string{"real@1.0.0 -/- remote example.com -"}) {
		t.Errorf("entries = %q (%+v)", got, result)
	}
}

// TestNPMCancelledGlobExclusionsAreNotRevisited: an exclusion an including pattern cancels leaves
// the exclusions later patterns visit, so 19,990 wildcard exclusions, each cancelled by the exact
// path after it, cost linear time, and an exclusion not cancelled still applies, in its order.
func TestNPMCancelledGlobExclusionsAreNotRevisited(t *testing.T) {
	var patterns []string
	for index := range 19990 {
		prefix := "p" + strconv.Itoa(index)
		patterns = append(patterns, `"!`+prefix+`*"`, `"`+prefix+`"`)
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": [` + strings.Join(patterns, ",") +
		`]}, "node_modules/a": {"version": "1.0.0"}}}`
	start := time.Now()
	result := parseNPM([]byte(data))
	if elapsed := time.Since(start); !raceEnabled && elapsed > time.Second {
		t.Errorf("parse took %v, want under a second", elapsed)
	}
	if result.WorkspaceLimit != 0 || result.Truncated || len(result.Entries) != 1 {
		t.Errorf("limit %d, truncated %v, entries %q", result.WorkspaceLimit, result.Truncated, briefs(result))
	}
	var budget recordBudget
	workspaces := npmWorkspacePatterns([]byte(`["!a*", "!b*", "a1", "!c*", "b1", "x/*", "c1", "a2", "b2"]`), &budget)
	if got := workspaces.globExclusions; len(got) != 0 {
		t.Errorf("globExclusions = %v, want none left", got)
	}
	workspaces = npmWorkspacePatterns([]byte(`["!a*", "!b*", "!c*", "b1", "a1/x", "c9"]`), &budget)
	if got := workspaces.globExclusions; !reflect.DeepEqual(got, []int{0}) {
		t.Errorf("globExclusions = %v, want [0]", got)
	}
	for target, want := range map[string]bool{"a1": false, "a1/x": true, "b1": true, "c9": true} {
		if got := workspaces.match(target); got != want {
			t.Errorf("match(%q) = %v, want %v", target, got, want)
		}
	}
}

// TestBunVersionlessEntryWithoutMetadataIsDropped: Bun's reader refuses a git, tarball, path or root
// entry without an object as its second element (bun.lock.rs at bun-v1.4.5), so it is counted,
// and a workspace member, which needs none, and a well-formed path entry are skipped uncounted.
func TestBunVersionlessEntryWithoutMetadataIsDropped(t *testing.T) {
	for entry, dropped := range map[string]int{
		`["a@file:../a", false]`: 1, `["a@file:../a"]`: 1, `["a@github:o/r#abc"]`: 1,
		`["a@https://example.com/a.tgz", "x"]`: 1, `["a@file:../a", {}]`: 0,
		`["a@workspace:packages/a"]`: 0, `["a@github:o/r#abc", {}, "o-r-abc"]`: 0,
	} {
		data := `{"lockfileVersion": 1, "workspaces": {"": {"name": "app"}}, "packages": {"a": ` + entry + `}}`
		result := parseBun([]byte(data))
		if result.Malformed || result.Dropped != dropped || len(result.Entries) != 0 {
			t.Errorf("%s: %+v, want %d dropped and no rows", entry, result, dropped)
		}
	}
}

// TestYarnBerryRepeatedDependenciesMap: js-yaml with `json: true`, which Berry's parseSyml uses,
// keeps the last value of a repeated key, so a workspace's second `dependencies` map replaces
// its first and only what the second lists is declared.
func TestYarnBerryRepeatedDependenciesMap(t *testing.T) {
	data := "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n\n" +
		"\"b@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"b@npm:1.0.0\"\n\n" +
		"\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n" +
		"  dependencies:\n    a: \"npm:^1.0.0\"\n  languageName: unknown\n  dependencies:\n    b: \"npm:^1.0.0\"\n"
	result := parseYarn([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 indirect/- remote - -", "b@1.0.0 direct_root/- remote - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestPnpmResolutionWithoutAColonIsMalformed: js-yaml refuses a field line with no colon, so a bare
// `resolution` line is malformed at its line rather than read as the start of a mapping, and
// `resolution:` followed by an indented mapping is still read.
func TestPnpmResolutionWithoutAColonIsMalformed(t *testing.T) {
	bare := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution\n      integrity: " + integrityA + "\n"
	if result := parsePnpm([]byte(bare)); !result.Malformed || result.ErrorLine != 6 {
		t.Errorf("bare resolution: %+v, want malformed at line 6", result)
	}
	block := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution:\n      integrity: " + integrityA + "\n"
	result := parsePnpm([]byte(block))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"foo@1.0.0 -/- remote - ++"}) {
		t.Errorf("block resolution: entries = %q", got)
	}
}

// TestEntriesTruncatedSentenceCoversTheClassicKeyCap: the Yarn Classic key cap reports
// entries_truncated, whose consequence there is an entry still listed that a later entry
// replaces, so the sentence says so.
func TestEntriesTruncatedSentenceCoversTheClassicKeyCap(t *testing.T) {
	if sentence := warnSentences[warnEntriesTruncated]; !strings.Contains(sentence,
		"in a Yarn Classic file, an entry that a later entry replaces can still be listed") {
		t.Errorf("entries_truncated sentence = %q", sentence)
	}
}

// TestNPMExclusionCandidatesAreNotCopied: an inclusion's candidate exclusions are read where they
// are kept, so one wildcard exclusion, 19,999 copies of `a` and 19,999 of `!a`, 180 KB, allocate
// in proportion to the file rather than a copy of every `!a` for every `a`.
func TestNPMExclusionCandidatesAreNotCopied(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts differ under -race")
	}
	patterns := []string{`"!*x*"`}
	for range 19999 {
		patterns = append(patterns, `"a"`)
	}
	for range 19999 {
		patterns = append(patterns, `"!a"`)
	}
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": [` + strings.Join(patterns, ",") +
		`]}, "node_modules/b": {"version": "1.0.0"}}}`
	result, allocated := allocatedBy(parseNPM, []byte(data))
	if allocated > 64<<20 {
		t.Errorf("allocated %d MiB, want under 64 MiB", allocated>>20)
	}
	if result.WorkspaceLimit != 0 || result.Truncated || len(result.Entries) != 1 {
		t.Errorf("limit %d, truncated %v, entries %q", result.WorkspaceLimit, result.Truncated, briefs(result))
	}
}

// TestQuotedKeyNeedsASpaceAfterItsColon: js-yaml refuses a value right after a block mapping's
// colon (`a whitespace character is expected after the key-value separator`), so a quoted key
// written `'key':value` makes pnpm-lock.yaml and a Berry yarn.lock malformed at its line, and the
// same lines with a space are read.
func TestQuotedKeyNeedsASpaceAfterItsColon(t *testing.T) {
	pnpm := func(field string) string {
		return "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    " + field + "\n"
	}
	for _, field := range []string{`'resolution':"{integrity: ` + integrityA + `}"`,
		`'resolution':{integrity: ` + integrityA + `}`, `'version':1.0.0`} {
		if result := parsePnpm([]byte(pnpm(field))); !result.Malformed || result.ErrorLine != 6 {
			t.Errorf("pnpm %s: %+v, want malformed at line 6", field, result)
		}
	}
	nested := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    resolution:\n      'integrity':" + integrityA + "\n"
	if result := parsePnpm([]byte(nested)); !result.Malformed || result.ErrorLine != 7 {
		t.Errorf("pnpm nested: %+v, want malformed at line 7", result)
	}
	result := parsePnpm([]byte(pnpm(`'resolution': {integrity: ` + integrityA + `}`)))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"foo@1.0.0 -/- remote - ++"}) {
		t.Errorf("pnpm spaced: entries = %q", got)
	}
	berry := func(dependency string) string {
		return "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
			"  resolution: \"app@workspace:.\"\n  dependencies:\n    " + dependency + "\n"
	}
	for _, dependency := range []string{`"foo":"^1.0.0`, `"foo":"^1.0.0"`} {
		if result := parseYarn([]byte(berry(dependency))); !result.Malformed || result.ErrorLine != 8 {
			t.Errorf("berry %s: %+v, want malformed at line 8", dependency, result)
		}
	}
	for _, dependency := range []string{`"foo": "^1.0.0"`, `"foo" : "^1.0.0"`} {
		if result := parseYarn([]byte(berry(dependency))); result.Malformed {
			t.Errorf("berry %s: %+v, want read", dependency, result)
		}
	}
}

// TestPnpmVersionFieldIsNotRegistryQualified: only a version from a `packages:` key can name a
// registry, so a `version` field with a `<word>:` prefix is not rewritten: a tarball entry with one
// is skipped without a count, and a registry entry with one is counted in entries_dropped.
func TestPnpmVersionFieldIsNotRegistryQualified(t *testing.T) {
	data := "lockfileVersion: '9.0'\n\npackages:\n\n  foo@https://example.com/foo.tgz:\n" +
		"    resolution: {tarball: https://example.com/foo.tgz}\n    version: custom:1.0.0\n\n" +
		"  bar@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n    version: custom:2.0.0\n\n" +
		"  baz@work:3.0.0:\n    resolution: {integrity: " + integrityB + "}\n"
	result := parsePnpm([]byte(data))
	if got := briefs(result); result.Malformed || result.Dropped != 1 || !reflect.DeepEqual(got, []string{"baz@3.0.0 -/- remote - ++"}) {
		t.Errorf("entries = %q, dropped %d, want baz alone and one dropped", got, result.Dropped)
	}
}

// TestKeySeparatorTabAndUnclosedQuotedKey: js-yaml takes a tab after a block mapping's colon as
// it takes a space, so a field written with one is read, its value checked as written, and a
// quoted key that does not close is not a key, in pnpm-lock.yaml and in a Berry dependency.
func TestKeySeparatorTabAndUnclosedQuotedKey(t *testing.T) {
	pnpm := func(field string) string {
		return "lockfileVersion: '9.0'\n\npackages:\n\n  foo@1.0.0:\n    " + field + "\n"
	}
	for _, field := range []string{"'resolution':\t\"{integrity: " + integrityA + "}\"",
		"resolution:\t\"{integrity: " + integrityA + "}\"", "'version: 1.0.0", "'resolution:\t{integrity: " + integrityA + "}"} {
		if result := parsePnpm([]byte(pnpm(field))); !result.Malformed || result.ErrorLine != 6 {
			t.Errorf("pnpm %q: %+v, want malformed at line 6", field, result)
		}
	}
	for _, field := range []string{"'resolution':\t{integrity: " + integrityA + "}", "resolution:\t{integrity: " + integrityA + "}"} {
		result := parsePnpm([]byte(pnpm(field)))
		clean(t, result)
		if got := briefs(result); !reflect.DeepEqual(got, []string{"foo@1.0.0 -/- remote - ++"}) {
			t.Errorf("pnpm %q: entries = %q", field, got)
		}
	}
	berry := func(dependency string) string {
		return "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n" +
			"  resolution: \"app@workspace:.\"\n  dependencies:\n    " + dependency + "\n"
	}
	for _, dependency := range []string{"\"foo\":\t\"^1.0.0", "foo:\t\"^1.0.0", "\"foo: \"^1.0.0\""} {
		if result := parseYarn([]byte(berry(dependency))); !result.Malformed || result.ErrorLine != 8 {
			t.Errorf("berry %q: %+v, want malformed at line 8", dependency, result)
		}
	}
	if result := parseYarn([]byte(berry("\"foo\":\t\"^1.0.0\""))); result.Malformed {
		t.Errorf("berry with a tab: %+v, want read", result)
	}
}

// TestPnpmSetupSnapshotQuotedDependenciesKey: a setup snapshot's `'dependencies':` is compared
// decoded, as importers' keys are, so what it lists is config.
func TestPnpmSetupSnapshotQuotedDependenciesKey(t *testing.T) {
	data := "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies:\n" +
		"      cfg:\n        specifier: 1.0.0\n        version: 1.0.0\n" +
		"packages:\n  cfg@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n" +
		"  sub@1.0.0:\n    resolution: {integrity: " + integrityB + "}\n" +
		"snapshots:\n  cfg@1.0.0:\n    'dependencies':\n      sub: 1.0.0\n  sub@1.0.0: {}\n" +
		"---\nlockfileVersion: '9.0'\nimporters:\n  .: {}\n"
	result := parsePnpm([]byte(data))
	clean(t, result)
	want := []string{"cfg@1.0.0 direct_root/config remote - ++", "sub@1.0.0 indirect/config remote - ++"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %q, want %q", got, want)
	}
}

// TestNPMExclusionWithAnEscapedSlashIsNotRead: minimatch and globMatch match a pattern a segment
// at a time, and `\/` leaves a segment ending in `\`, which path.Match refuses, so such an
// exclusion is reported with js_workspace_patterns_truncated rather than matching nothing, and a
// class does not close past a `/`.
func TestNPMExclusionWithAnEscapedSlashIsNotRead(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {"": {"workspaces": ["packages/**", "!packages/a\\/b*"]},
	  "node_modules/m": {"resolved": "packages/a/bx", "link": true},
	  "packages/a/bx": {"name": "m", "version": "1.0.0"}}}`
	result := parseNPM([]byte(data))
	if result.WorkspaceLimit != maxWorkspaceGlobs || len(result.Entries) != 0 {
		t.Errorf("limit %d, entries %q, want limit %d and no rows", result.WorkspaceLimit,
			briefs(result), maxWorkspaceGlobs)
	}
	if classCloses(`[a\/]`) {
		t.Errorf(`classCloses("[a\/]") = true, want false`)
	}
	if !classCloses(`[a\]]`) {
		t.Errorf(`classCloses("[a\]]") = false, want true`)
	}
}

// TestNPMRepeatedKeysKeepTheLast: npm's JSON reader keeps the last value of a repeated key, so a
// second `dependencies` map in a project entry replaces the first, and of a name a version 1 level
// repeats only the last entry is listed.
func TestNPMRepeatedKeysKeepTheLast(t *testing.T) {
	data := `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "1.0.0"}, "devDependencies": {"b": "1.0.0"},
	  "dependencies": {}}, "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0", "dev": true}}}`
	result := parseNPM([]byte(data))
	clean(t, result)
	want := []string{"a@1.0.0 indirect/prod - - -", "b@1.0.0 direct_root/dev - - -"}
	if got := briefs(result); !reflect.DeepEqual(got, want) {
		t.Errorf("v3 entries = %q, want %q", got, want)
	}
	replaced := `{"lockfileVersion": 3, "packages": {"": {"dependencies": "x", "dependencies": {"a": "1.0.0"}},
	  "node_modules/a": {"version": "1.0.0"}}}`
	result = parseNPM([]byte(replaced))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"a@1.0.0 direct_root/prod - - -"}) {
		t.Errorf("replaced map: entries = %q", got)
	}
	legacy := `{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}, "b": {"version": "1.0.0"},
	  "a": {"version": "2.0.0"}}}`
	result = parseNPM([]byte(legacy))
	clean(t, result)
	if got := briefs(result); !reflect.DeepEqual(got, []string{"a@2.0.0 -/prod - - -", "b@1.0.0 -/prod - - -"}) {
		t.Errorf("v1 entries = %q", got)
	}
	// A name repeated after the members a level indexes can replace one already read, so the file
	// is truncated rather than read as complete.
	var long strings.Builder
	long.WriteString(`{"lockfileVersion": 1, "dependencies": {`)
	for range maxRecordsPerFile - 1 {
		long.WriteString(`"a": {"version": "1.0.0"},`)
	}
	long.WriteString(`"b": {"version": "1.0.0"}, "a": {"version": "2.0.0"}}}`)
	result = parseNPM([]byte(long.String()))
	if !result.Truncated || !result.RecordCapReached || result.Malformed {
		t.Errorf("a repeat past the indexed members: %+v, want truncated", result)
	}
}
